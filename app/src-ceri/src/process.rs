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

pub fn signature(pid: u32, path: String) -> SignatureStatus {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HWND, TRUST_E_NOSIGNATURE};
    use windows::Win32::Security::WinTrust::*;
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;

    let Some((actual, _)) = image(pid) else { return SignatureStatus::Unavailable };
    if AppId::from_path(&actual) != AppId::from_path(&path) {
        return SignatureStatus::Unavailable;
    }
    let wide: Vec<_> = actual.encode_utf16().chain([0]).collect();
    if !matches!(actual.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()) {
        return SignatureStatus::Unavailable;
    }
    let root = [wide[0], wide[1], wide[2], 0];
    unsafe {
        // Only fixed drives. Never ask Windows to fetch certificates or revocation lists.
        if GetDriveTypeW(PCWSTR(root.as_ptr())) != 3 {
            return SignatureStatus::Unavailable;
        }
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
}
