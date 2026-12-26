//! run the bundled engine binary with elevation and wait for it to finish. this
//! is how the unprivileged UI performs the privileged operations (installing the
//! service, mutating rules): it launches the engine elevated, which relays the
//! change to the running service over the admin endpoint. elevation is a UAC
//! prompt via ShellExecute "runas". reporting success only after the elevated
//! run actually exits zero keeps the UI honest when the prompt is declined or
//! the operation fails.

/// the bundled engine binary's path beside the app's own
#[cfg(windows)]
const ENGINE_RESOURCE: &str = "engine/iris-engine.exe";

/// what `run_engine` answers when the UAC prompt was declined or timed out
pub(crate) const DECLINED: &str = "Windows approval was declined";

/// how long an elevated run may take. past the engine client's own longest
/// wait, five minutes for a restore, so it is never cut short
const RUN_WAIT_MS: u32 = 330_000;

/// resolve the bundled engine, then run it elevated with `args`, blocking until
/// it exits
pub(crate) async fn run_engine(args: Vec<String>) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("engine binary not found: {e}"))?
        .with_file_name(ENGINE_RESOURCE);

    crate::runtime().spawn_blocking(move || elevate_and_wait(&exe, &args))
        .await
        .map_err(|e| format!("elevation task failed: {e}"))?
}


#[cfg(windows)]
fn elevate_and_wait(exe: &std::path::Path, args: &[String]) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let params = join_windows(args)?;
    let verb = wide("runas");
    let file = wide(&exe.to_string_lossy());
    let params = wide(&params);
    unsafe {
        let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = PCWSTR(verb.as_ptr());
        sei.lpFile = PCWSTR(file.as_ptr());
        sei.lpParameters = PCWSTR(params.as_ptr());
        sei.nShow = SW_HIDE.0;

        ShellExecuteExW(&mut sei).map_err(|error| {
            if error.code() == ERROR_CANCELLED.to_hresult() {
                DECLINED.to_string()
            } else {
                format!("could not start the engine as administrator: {error}")
            }
        })?;

        let proc = sei.hProcess;
        if proc.is_invalid() {
            return Err("the elevated process did not start".into());
        }
        let wait = WaitForSingleObject(proc, RUN_WAIT_MS);
        let mut code: u32 = 0;
        let got_code = GetExitCodeProcess(proc, &mut code).is_ok();
        let _ = CloseHandle(proc);

        if wait != WAIT_OBJECT_0 {
            return Err("the service operation timed out".into());
        }
        if got_code && code == 0 {
            Ok(())
        } else {
            Err(format!("the engine reported failure (exit code {code})"))
        }
    }
}

/// join argv into a single command-line string for ShellExecute, quoting each
/// argument and escaping quotes and backslashes per the CommandLineToArgvW
/// rules so the engine's argv parser reads it back unchanged
#[cfg(windows)]
fn join_windows(args: &[String]) -> Result<String, String> {
    let mut out = String::new();
    for (i, arg) in args.iter().enumerate() {
        if arg.contains('\0') {
            return Err("invalid argument".into());
        }
        if i > 0 {
            out.push(' ');
        }
        if !arg.is_empty() && !arg.contains(|c: char| c.is_whitespace() || c == '"') {
            out.push_str(arg);
            continue;
        }
        out.push('"');
        let mut slashes = 0;
        for c in arg.chars() {
            match c {
                '\\' => slashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                    out.push('"');
                    slashes = 0;
                }
                _ => {
                    out.extend(std::iter::repeat_n('\\', slashes));
                    out.push(c);
                    slashes = 0;
                }
            }
        }
        out.extend(std::iter::repeat_n('\\', slashes * 2));
        out.push('"');
    }
    Ok(out)
}

#[cfg(windows)]
use iris_core::wide;

#[cfg(all(test, windows))]
mod tests {
    use super::join_windows;

    fn parse(line: &str) -> Vec<String> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        use windows::Win32::UI::Shell::CommandLineToArgvW;
        let wide: Vec<u16> = line.encode_utf16().chain(Some(0)).collect();
        let mut count = 0;
        unsafe {
            let argv = CommandLineToArgvW(PCWSTR(wide.as_ptr()), &mut count);
            let out = (0..count as usize)
                .map(|i| (*argv.add(i)).to_string().unwrap())
                .collect();
            let _ = LocalFree(Some(HLOCAL(argv as _)));
            out
        }
    }

    #[test]
    fn arguments_survive_the_command_line() {
        let args: Vec<String> = [
            "--rule-add-json",
            r#"{"app":"C:\\Program Files\\x.exe","scope":{"remote":null}}"#,
            "C:\\My Apps\\",
            "",
            "plain",
            r#"ends with quote""#,
            r#"a\\"b"#,
        ]
        .map(String::from)
        .to_vec();
        let line = format!("iris-engine.exe {}", join_windows(&args).unwrap());
        assert_eq!(parse(&line)[1..], args[..]);
    }

    #[test]
    fn a_nul_is_refused() {
        assert!(join_windows(&["a\0b".to_string()]).is_err());
    }
}
