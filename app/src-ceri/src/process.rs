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

pub fn parents(mut pid: u32, path: String) -> Vec<Parent> {
    let mut chain = Vec::new();
    let Some((actual, mut start)) = image(pid) else { return chain };
    if AppId::from_path(&actual) != AppId::from_path(&path) {
        return chain;
    }
    let mut ids = std::collections::HashMap::new();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return chain };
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
        return chain;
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
    chain
}

#[test]
fn checks_image_before_tracing_a_live_process() {
    let pid = std::process::id();
    let (path, _) = image(pid).unwrap();
    assert!(parents(pid, "different.exe".into()).is_empty());
    assert!(!parents(pid, path.to_lowercase()).is_empty());
}
