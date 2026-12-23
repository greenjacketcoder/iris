//! Read a short launch chain only when the user inspects a process.
use iris_core::AppId;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, FILETIME};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(serde::Serialize)]
pub struct Parent {
    pid: u32,
    path: String,
}

fn image(pid: u32) -> Option<(String, u64)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let mut start = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let result = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
            .and_then(|_| GetProcessTimes(handle, &mut start, &mut exit, &mut kernel, &mut user));
        let _ = CloseHandle(handle);
        result.ok()?;
        let created = (u64::from(start.dwHighDateTime) << 32) | u64::from(start.dwLowDateTime);
        Some((String::from_utf16_lossy(&buf[..len as usize]), created))
    }
}

/// None when no process with this PID runs `path` any more
pub fn parents(mut pid: u32, path: String) -> Option<Vec<Parent>> {
    let mut chain = Vec::new();
    let (actual, mut start) = image(pid)?;
    if AppId::from_path(&actual) != AppId::from_path(&path) {
        return None;
    }
    let mut ids = std::collections::HashMap::new();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return Some(chain) };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut more = Process32FirstW(snapshot, &mut entry).is_ok();
        while more {
            ids.insert(entry.th32ProcessID, entry.th32ParentProcessID);
            more = Process32NextW(snapshot, &mut entry).is_ok();
        }
        let _ = CloseHandle(snapshot);
    }
    // Windows reuses PIDs. Reject a changed target and any newer parent.
    if image(pid) != Some((actual, start)) {
        return None;
    }
    for _ in 0..3 {
        let Some(&parent) = ids.get(&pid) else { break };
        let Some((path, created)) = image(parent) else { break };
        if created >= start {
            break;
        }
        chain.push(Parent { pid: parent, path });
        pid = parent;
        start = created;
    }
    Some(chain)
}

#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(tag = "status")]
pub enum SignatureStatus {
    Verified { publisher: Option<String> },
    NoEmbeddedSignature,
    Unverified,
    Unavailable,
}

/// The file `pid` runs, null-terminated, when it is still `path` and on a fixed drive.
fn local_image(pid: u32, path: &str) -> Option<Vec<u16>> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;

    let (actual, _) = image(pid)?;
    if AppId::from_path(&actual) != AppId::from_path(path) {
        return None;
    }
    if !matches!(actual.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()) {
        return None;
    }
    let wide: Vec<_> = actual.encode_utf16().chain([0]).collect();
    let root = [wide[0], wide[1], wide[2], 0];
    (unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } == 3).then_some(wide)
}

pub fn signature(pid: u32, path: String) -> SignatureStatus {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HWND, TRUST_E_NOSIGNATURE};
    use windows::Win32::Security::WinTrust::*;

    let Some(wide) = local_image(pid, &path) else { return SignatureStatus::Unavailable };
    unsafe {
        // Never ask Windows to fetch certificates or revocation lists.
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide.as_ptr()),
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let result = WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast());
        let status = if result == 0 {
            SignatureStatus::Verified { publisher: publisher(data.hWVTStateData) }
        } else if result == TRUST_E_NOSIGNATURE.0 {
            SignatureStatus::NoEmbeddedSignature
        } else {
            SignatureStatus::Unverified
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast());
        status
    }
}

// The provider owns this chain until WTD_STATEACTION_CLOSE.
unsafe fn publisher(state: windows::Win32::Foundation::HANDLE) -> Option<String> {
    use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
    use windows::Win32::Security::WinTrust::{WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData};
    let provider = WTHelperProvDataFromStateData(state);
    if provider.is_null() { return None }
    let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0).as_ref()?;
    if signer.csCertChain == 0 { return None }
    let cert = signer.pasCertChain.as_ref()?.pCert.as_ref()?;
    let mut buf = [0u16; 512];
    let len = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf)) as usize;
    (len > 1 && len < buf.len()).then(|| String::from_utf16_lossy(&buf[..len - 1]))
}

/// What a file says about itself. Anyone can write this, so it proves nothing.
#[derive(serde::Serialize, Debug, Default, PartialEq)]
pub struct Product {
    name: Option<String>,
    version: Option<String>,
}

pub fn product(pid: u32, path: String) -> Product {
    local_image(pid, &path).and_then(|file| product_of(&file)).unwrap_or_default()
}

/// Windows maps the null-terminated `file` as data to find its version resource;
/// no code in it runs.
fn product_of(file: &[u16]) -> Option<Product> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetFileVersionInfoExW, GetFileVersionInfoSizeExW, FILE_VER_GET_NEUTRAL};

    // The format caps a resource at 64 KiB; Windows adds room of its own.
    const MAX_BYTES: u32 = 256 * 1024;
    let file = PCWSTR(file.as_ptr());
    unsafe {
        let size = GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, file, &mut 0);
        if !(1..=MAX_BYTES).contains(&size) {
            return None;
        }
        let mut block = vec![0u16; size.div_ceil(2) as usize];
        GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL, file, None, size, block.as_mut_ptr().cast()).ok()?;
        Some(Product {
            name: version_string(&block, "ProductName"),
            version: version_string(&block, "ProductVersion"),
        })
    }
}

/// The string `name` in a version resource, from the first language that has it.
fn version_string(block: &[u16], name: &str) -> Option<String> {
    let is = |key: &[u16], name: &str| key.iter().copied().eq(name.encode_utf16());
    let (_, body) = version_node(block)?;
    let fixed_info = usize::from(block[1]).div_ceil(4) * 2;
    version_nodes(body.get(fixed_info..)?)
        .filter(|(key, _)| is(key, "StringFileInfo"))
        .flat_map(|(_, languages)| version_nodes(languages))
        .flat_map(|(_, strings)| version_nodes(strings))
        .filter(|(key, _)| is(key, name))
        .find_map(|(_, value)| shown(&String::from_utf16_lossy(value.split(|&unit| unit == 0).next()?)))
}

/// One node of a version resource: its key, and its value with any nodes under
/// it. The file states every length, so none is trusted past the slice's end.
fn version_node(words: &[u16]) -> Option<(&[u16], &[u16])> {
    let node = words.get(..usize::from(*words.first()?).div_ceil(2))?;
    // a length, a value length and a type come before the key
    let key = node.get(3..)?.split(|&unit| unit == 0).next()?;
    let body = (3 + key.len() + 1).next_multiple_of(2);
    Some((key, node.get(body..).unwrap_or_default()))
}

fn version_nodes(mut words: &[u16]) -> impl Iterator<Item = (&[u16], &[u16])> {
    std::iter::from_fn(move || {
        let node = version_node(words)?;
        let len = usize::from(words[0]).div_ceil(4) * 2;
        words = words.get(len..).unwrap_or_default();
        Some(node)
    })
}

/// Text another program wrote, made safe to show on one line: nothing that
/// breaks the line or reorders it, and not too long. None when nothing is left.
fn shown(text: &str) -> Option<String> {
    const MAX_CHARS: usize = 100;
    let hidden = |c: char| c.is_control() || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{e0000}'..='\u{e007f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    let text: String = text.trim().chars().filter(|&c| !hidden(c)).take(MAX_CHARS).collect();
    (!text.is_empty()).then_some(text)
}

/// Which script a shared runtime (Node, Python or Java) is running, as "file in
/// folder". None when `pid` no longer runs `path`; empty when there is no telling.
///
/// Command lines carry passwords, so nothing but this answer leaves here: the
/// line goes to no log, error or page.
pub fn script(pid: u32, path: String) -> Option<String> {
    let before = image(pid)?;
    if AppId::from_path(&before.0) != AppId::from_path(&path) {
        return None;
    }
    let app = AppId::from_path(&path);
    let found = Runtime::of(app.file_name()).and_then(|runtime| runtime.script(&arguments(pid)?));
    // Windows reuses PIDs.
    (image(pid)? == before).then(|| found.unwrap_or_default())
}

struct Runtime {
    extensions: &'static [&'static str],
    /// options whose value is the next argument
    valued: &'static [&'static str],
    /// whether an option runs code or a module named on the line, not a file
    inline: fn(&str) -> bool,
}

impl Runtime {
    fn of(exe: &str) -> Option<Runtime> {
        fn short(arg: &str, letters: [char; 2]) -> bool {
            !arg.starts_with("--") && arg.contains(letters)
        }
        Some(match exe {
            "node.exe" => Runtime {
                extensions: &["js", "mjs", "cjs", "ts", "mts", "cts"],
                valued: &["-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file", "-C", "--conditions", "--title"],
                inline: |arg| short(arg, ['e', 'p']) || arg.starts_with("--eval") || arg.starts_with("--print"),
            },
            "java.exe" | "javaw.exe" => Runtime {
                extensions: &["jar"],
                valued: &["-cp", "-classpath", "--class-path", "-p", "--module-path", "--add-modules", "--add-opens", "--add-exports", "--add-reads"],
                inline: |arg| arg == "-m" || arg == "--module",
            },
            _ if exe.starts_with("python") => Runtime {
                extensions: &["py", "pyw", "pyz"],
                valued: &["-W", "-X"],
                inline: |arg| short(arg, ['c', 'm']),
            },
            _ => return None,
        })
    }

    /// Only the script's own position on the line is read, and only a name with a
    /// script's extension is shown, so a value that landed there stays hidden.
    fn script(&self, args: &[String]) -> Option<String> {
        let mut args = args.iter().skip(1);
        let script = loop {
            let arg = args.next()?;
            if !arg.starts_with('-') {
                break arg;
            }
            if (self.inline)(arg) {
                return None;
            }
            if self.valued.contains(&arg.as_str()) {
                args.next();
            }
        };
        // a URL can hold a password, and is no file here
        if script.char_indices().any(|(at, c)| (c == ':' && at != 1) || c.is_control() || r#"*?"<>|"#.contains(c)) {
            return None;
        }
        let (folders, file) = script.rsplit_once(['\\', '/']).unwrap_or(("", script));
        let (_, extension) = file.rsplit_once('.')?;
        if !self.extensions.iter().any(|known| extension.eq_ignore_ascii_case(known)) {
            return None;
        }
        let file = shown(file)?;
        Some(match project(folders) {
            Some(folder) => format!("{file} in {folder}"),
            None => file,
        })
    }
}

/// The folder most likely named after the project a script belongs to.
fn project(folders: &str) -> Option<String> {
    const LAYOUT: [&str; 9] = ["src", "dist", "build", "out", "lib", "bin", "scripts", ".", ".."];
    let parts: Vec<&str> = folders.split(['\\', '/']).filter(|part| !part.is_empty() && !part.ends_with(':')).collect();
    let end = parts.iter().position(|part| part.eq_ignore_ascii_case("node_modules")).unwrap_or(parts.len());
    let folder = parts[..end].iter().rev().find(|part| !LAYOUT.iter().any(|name| part.eq_ignore_ascii_case(name)))?;
    shown(folder)
}

/// The command line of `pid`, split into arguments. Windows hands it over with the
/// same limited right that reads the file's path; no other access is asked for.
fn arguments(pid: u32) -> Option<Vec<String>> {
    use windows::core::PCWSTR;
    use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
    use windows::Win32::Foundation::{LocalFree, HLOCAL, UNICODE_STRING};
    use windows::Win32::UI::Shell::CommandLineToArgvW;

    // The line follows its header, and a UNICODE_STRING holds 64 KiB at most. The
    // spare zeroes end it.
    const HEADER: usize = std::mem::size_of::<UNICODE_STRING>();
    let mut buf = vec![0u64; (HEADER + 65536 + 8) / 8];
    let size = (buf.len() * 8 - 8) as u32;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let status = NtQueryInformationProcess(handle, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), size, &mut 0);
        let _ = CloseHandle(handle);
        status.ok().ok()?;
        let line = buf.as_ptr().cast::<u8>().add(HEADER).cast::<u16>();
        // Asked to split nothing, Windows answers with this program's own path.
        if *line == 0 {
            return None;
        }
        let mut count = 0;
        let argv = CommandLineToArgvW(PCWSTR(line), &mut count);
        if argv.is_null() {
            return None;
        }
        let args = std::slice::from_raw_parts(argv, count as usize).iter().map(|arg| String::from_utf16_lossy(arg.as_wide())).collect();
        LocalFree(Some(HLOCAL(argv.cast())));
        Some(args)
    }
}

#[test]
#[ignore = "requires a running signed process specified by IRIS_SIGNED_PID"]
fn signed_process_publisher() {
    let pid = std::env::var("IRIS_SIGNED_PID").unwrap().parse().unwrap();
    let (path, _) = image(pid).unwrap();
    let status = signature(pid, path);
    println!("{status:?}");
    assert!(matches!(status, SignatureStatus::Verified { publisher: Some(_) }));
}

#[test]
fn checks_image_before_tracing_a_live_process() {
    let pid = std::process::id();
    let (path, _) = image(pid).unwrap();
    assert!(parents(pid, "different.exe".into()).is_none());
    assert_eq!(signature(pid, "different.exe".into()), SignatureStatus::Unavailable);
    assert_eq!(signature(pid, path.clone()), SignatureStatus::NoEmbeddedSignature);
    assert!(!parents(pid, path.to_lowercase()).unwrap().is_empty());
    assert_eq!(product(pid, "different.exe".into()), Product::default());
    assert_eq!(script(pid, "different.exe".into()), None);
    assert_eq!(script(pid, path.clone()).as_deref(), Some(""), "only shared runtimes are asked");
    assert_eq!(arguments(pid).unwrap(), std::env::args().collect::<Vec<_>>());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(key: &str, value: &[u16], children: &[Vec<u16>]) -> Vec<u16> {
        let mut words = vec![0, value.len() as u16, 1];
        words.extend(key.encode_utf16().chain([0]));
        for part in std::iter::once(value).chain(children.iter().map(Vec::as_slice)) {
            words.resize(words.len().next_multiple_of(2), 0);
            words.extend(part);
        }
        words[0] = words.len() as u16 * 2;
        words
    }

    fn text(key: &str, value: &str) -> Vec<u16> {
        node(key, &value.encode_utf16().chain([0]).collect::<Vec<_>>(), &[])
    }

    fn resource(strings: &[Vec<u16>]) -> Vec<u16> {
        let mut root = node("VS_VERSION_INFO", &[0xfeef; 26], &[
            node("VarFileInfo", &[], &[node("Translation", &[0x409, 0x4b0], &[])]),
            node("StringFileInfo", &[], &[node("040904b0", &[], strings)]),
        ]);
        // the fixed part's length is in bytes, unlike a string's
        root[1] = 52;
        root
    }

    #[test]
    fn a_version_resource_names_its_product() {
        let block = resource(&[text("CompanyName", "Example Ltd"), text("ProductName", "Example Editor"), text("ProductVersion", " 4.2.1 ")]);
        assert_eq!(version_string(&block, "ProductName").as_deref(), Some("Example Editor"));
        assert_eq!(version_string(&block, "ProductVersion").as_deref(), Some("4.2.1"));
        assert_eq!(version_string(&block, "Comments"), None);
        let hostile = resource(&[text("ProductName", "safe\u{202e}\u{61c}\u{ad}\u{e0041}exe\r\n.txt"), text("ProductVersion", &"9".repeat(5000))]);
        assert_eq!(version_string(&hostile, "ProductName").as_deref(), Some("safeexe.txt"));
        assert_eq!(version_string(&hostile, "ProductVersion").unwrap().len(), 100);
        assert_eq!(version_string(&resource(&[text("ProductName", "")]), "ProductName"), None);
    }

    #[test]
    fn a_damaged_version_resource_is_read_no_further_than_it_goes() {
        let whole = resource(&[text("ProductName", "Example Editor"), text("ProductVersion", "4.2.1")]);
        for len in 0..whole.len() {
            version_string(&whole[..len], "ProductVersion");
        }
        for at in 0..whole.len() {
            for wrong in [0, 1, 5, 6, 7, 8, 0x7fff, 0xffff] {
                let mut block = whole.clone();
                block[at] = wrong;
                version_string(&block, "ProductVersion");
            }
        }
    }

    #[test]
    fn a_windows_program_states_its_product() {
        let path = r"C:\Windows\System32\svchost.exe";
        let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let product = product_of(&wide).unwrap();
        assert!(product.name.is_some() && product.version.is_some(), "{product:?}");
    }

    fn script_of(exe: &str, line: &[&str]) -> Option<String> {
        let args: Vec<String> = std::iter::once(&exe).chain(line).map(|arg| arg.to_string()).collect();
        Runtime::of(exe)?.script(&args)
    }

    #[test]
    fn a_shared_runtime_is_named_by_its_script_and_project() {
        for (exe, line, shown) in [
            ("node.exe", &[r"C:\work\shop-api\server.js", "--port", "80"][..], "server.js in shop-api"),
            ("node.exe", &["--max-old-space-size=4096", "-r", "./hook.js", "C:/work/shop-api/dist/index.mjs"], "index.mjs in shop-api"),
            ("node.exe", &[r"C:\work\shop-api\node_modules\bundler\bin\cli.js", "dev"], "cli.js in shop-api"),
            ("node.exe", &["server.js"], "server.js"),
            ("node.exe", &[r".\src\server.js"], "server.js"),
            ("python.exe", &["-u", "-X", "dev", r"D:\jobs\nightly-report\run.py", "--full"], "run.py in nightly-report"),
            ("python3.12.exe", &[r"C:\run.py"], "run.py"),
            ("java.exe", &["-Xmx2g", "-cp", "libs.jar", "-jar", r"C:\games\block-server\server.jar", "nogui"], "server.jar in block-server"),
        ] {
            assert_eq!(script_of(exe, line).as_deref(), Some(shown), "{line:?}");
        }
    }

    #[test]
    fn no_argument_or_inline_code_is_ever_shown() {
        for (exe, line) in [
            ("node.exe", &["-e", "login('hunter2.js')", "hunter2.js"][..]),
            ("node.exe", &["-pe", "hunter2.js"]),
            ("node.exe", &["--eval=hunter2.js", "hunter2.js"]),
            ("node.exe", &["hunter2", "app.js"]),
            ("node.exe", &["--title", "hunter2.js"]),
            ("node.exe", &["https://user:hunter2@example.com/app.js"]),
            ("node.exe", &["--inspect"]),
            ("python.exe", &["-c", "password = 'hunter2.py'", "hunter2.py"]),
            ("python.exe", &["-uc", "hunter2.py"]),
            ("python.exe", &["-m", "hunter2.py"]),
            ("java.exe", &["-Dpassword=hunter2.jar", "com.example.Main", "hunter2.jar"]),
            ("java.exe", &["-m", "hunter2.jar"]),
            ("editor.exe", &["hunter2.js"]),
        ] {
            assert_eq!(script_of(exe, line), None, "{line:?}");
        }
        let hidden = script_of("node.exe", &[r"C:\work\shop-api\server.js", "--token=hunter2", "hunter2.js"]).unwrap();
        assert!(!hidden.contains("hunter2"));
    }
}
