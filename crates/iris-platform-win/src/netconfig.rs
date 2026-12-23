//! the network settings that quietly redirect traffic when changed: each
//! adapter's DNS servers, the WinHTTP proxy, and the desktop user's proxy.
//! the readers return labelled values; the watches block on registry change
//! notifications, so nothing polls.

use std::collections::BTreeMap;
use std::time::Duration;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Registry::{
    RegCloseKey, RegGetValueW, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS,
    KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, REG_NOTIFY_THREAD_AGNOSTIC, RRF_RT_REG_DWORD,
    RRF_RT_REG_SZ,
};
use windows::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE};

/// labelled values, compared label by label between two reads
pub type Settings = BTreeMap<String, String>;

const DNS_KEYS: [&str; 2] = [
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
    r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces",
];
const WINHTTP_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";
const USER_PROXY_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// a registry key that signals its event when it, or a key under it, changes
struct RegWatch {
    key: HKEY,
    event: HANDLE,
    subtree: bool,
}

// the handles are plain kernel handles, used from the one watcher thread
unsafe impl Send for RegWatch {}

impl RegWatch {
    fn open(root: HKEY, path: &str, subtree: bool) -> Option<Self> {
        let mut key = HKEY::default();
        let path = HSTRING::from(path);
        if unsafe { RegOpenKeyExW(root, PCWSTR(path.as_ptr()), None, KEY_NOTIFY, &mut key) }.is_err() {
            return None;
        }
        let Ok(event) = (unsafe { CreateEventW(None, false, false, PCWSTR::null()) }) else {
            unsafe {
                let _ = RegCloseKey(key);
            }
            return None;
        };
        let watch = RegWatch { key, event, subtree };
        watch.arm().then_some(watch)
    }

    /// a notification fires once; this asks for the next one
    fn arm(&self) -> bool {
        let filter = REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_THREAD_AGNOSTIC;
        unsafe { RegNotifyChangeKeyValue(self.key, self.subtree, filter, Some(self.event), true) }.is_ok()
    }
}

impl Drop for RegWatch {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.key);
            let _ = CloseHandle(self.event);
        }
    }
}

/// block until one of `events` is signalled or `timeout` passes: the index of
/// the one that fired, None on a timeout or when the wait itself fails
fn wait_events(events: &[HANDLE], timeout: Option<Duration>) -> Option<usize> {
    let millis = timeout.map_or(INFINITE, |timeout| timeout.as_millis().min(u128::from(INFINITE - 1)) as u32);
    let result = unsafe { WaitForMultipleObjects(events, false, millis) };
    let fired = result.0.wrapping_sub(WAIT_OBJECT_0.0) as usize;
    (fired < events.len()).then_some(fired)
}

/// block until a watch fires or `timeout` passes, re-arming the one that
/// fired. false on a timeout, or when the wait itself fails
fn wait_any(watches: &[&RegWatch], timeout: Option<Duration>) -> bool {
    let events: Vec<HANDLE> = watches.iter().map(|watch| watch.event).collect();
    wait_events(&events, timeout).is_some_and(|fired| watches[fired].arm())
}

/// every connected adapter's DNS servers, keyed by its name
pub fn dns_servers() -> Settings {
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IF_TYPE_SOFTWARE_LOOPBACK,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    let mut settings = Settings::new();
    let Some(buf) = crate::adapters::query(GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST) else {
        return settings;
    };
    unsafe {
        let mut adapter = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !adapter.is_null() {
            let a = &*adapter;
            adapter = a.Next;
            if a.OperStatus != IfOperStatusUp || a.IfType == IF_TYPE_SOFTWARE_LOOPBACK || a.FriendlyName.is_null() {
                continue;
            }
            let mut servers = Vec::new();
            let mut server = a.FirstDnsServerAddress;
            while !server.is_null() {
                if let Some(ip) = crate::adapters::sockaddr_ip((*server).Address.lpSockaddr) {
                    servers.push(ip.to_string());
                }
                server = (*server).Next;
            }
            if let Ok(name) = a.FriendlyName.to_string() {
                settings.insert(format!("{name} DNS servers"), servers.join(", "));
            }
        }
    }
    settings
}

/// wakes on any change under the TCP/IP interface keys, where both static and
/// DHCP-assigned DNS servers are written
pub struct DnsWatch {
    watches: Vec<RegWatch>,
}

impl DnsWatch {
    pub fn new() -> Option<Self> {
        let watches: Vec<RegWatch> = DNS_KEYS
            .iter()
            .filter_map(|path| RegWatch::open(HKEY_LOCAL_MACHINE, path, true))
            .collect();
        (!watches.is_empty()).then_some(DnsWatch { watches })
    }

    pub fn wait(&mut self, timeout: Option<Duration>) -> bool {
        wait_any(&self.watches.iter().collect::<Vec<_>>(), timeout)
    }

    pub fn read(&mut self) -> (String, Settings) {
        (String::new(), dns_servers())
    }
}

fn reg_string(root: HKEY, path: &str, name: &str) -> Option<String> {
    let (path, name) = (HSTRING::from(path), HSTRING::from(name));
    let mut buffer = [0u16; 2048];
    let mut size = std::mem::size_of_val(&buffer) as u32;
    let found = unsafe {
        RegGetValueW(
            root,
            PCWSTR(path.as_ptr()),
            PCWSTR(name.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buffer.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if found.is_err() {
        return None;
    }
    let text = String::from_utf16_lossy(&buffer[..size as usize / 2]);
    Some(text.trim_end_matches('\0').to_string())
}

fn reg_dword(root: HKEY, path: &str, name: &str) -> Option<u32> {
    let (path, name) = (HSTRING::from(path), HSTRING::from(name));
    let mut value = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    let found = unsafe {
        RegGetValueW(
            root,
            PCWSTR(path.as_ptr()),
            PCWSTR(name.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut value as *mut u32).cast()),
            Some(&mut size),
        )
    };
    found.is_ok().then_some(value)
}

/// the machine-wide WinHTTP proxy services use, as `netsh winhttp show proxy` reports it
pub fn winhttp_proxy() -> String {
    use windows::Win32::Foundation::{GlobalFree, HGLOBAL};
    use windows::Win32::Networking::WinHttp::{
        WinHttpGetDefaultProxyConfiguration, WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_PROXY_INFO,
    };

    let mut info = WINHTTP_PROXY_INFO::default();
    if unsafe { WinHttpGetDefaultProxyConfiguration(&mut info) }.is_err() {
        return "unknown".into();
    }
    let text = |text: windows::core::PWSTR| unsafe {
        let value = if text.is_null() { String::new() } else { text.to_string().unwrap_or_default() };
        if !text.is_null() {
            let _ = GlobalFree(Some(HGLOBAL(text.0.cast())));
        }
        value
    };
    let (proxy, bypass) = (text(info.lpszProxy), text(info.lpszProxyBypass));
    match (info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY, bypass.is_empty()) {
        (false, _) => "direct".into(),
        (true, true) => proxy,
        (true, false) => format!("{proxy} (except {bypass})"),
    }
}

/// a desktop user's Internet Settings proxy, from their loaded registry hive
pub fn user_proxy(sid: &str) -> Settings {
    let path = format!(r"{sid}\{USER_PROXY_KEY}");
    let value = |name| reg_string(HKEY_USERS, &path, name).filter(|text| !text.is_empty()).unwrap_or_else(|| "none".into());
    let enabled = reg_dword(HKEY_USERS, &path, "ProxyEnable").unwrap_or(0) != 0;
    Settings::from([
        ("Proxy".to_string(), if enabled { "on" } else { "off" }.to_string()),
        ("Proxy server".to_string(), value("ProxyServer")),
        ("Proxy setup script".to_string(), value("AutoConfigURL")),
    ])
}

/// the event [`release_user_hive`] signals, set once the proxy watch exists
static RELEASE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// let go of the watched user's registry hive: the service calls this when
/// a user starts signing out, since an open key under
/// HKEY_USERS\<sid> holds up the profile unload
pub fn release_user_hive() {
    if let Some(event) = RELEASE.get() {
        unsafe {
            let _ = SetEvent(HANDLE(*event as *mut _));
        }
    }
}

/// wakes when the WinHTTP proxy, the desktop user's proxy, or the set of
/// loaded user hives changes. a new hive under HKEY_USERS is how a sign-in or
/// a user switch shows, so the user being watched follows the desktop
pub struct ProxyWatch {
    user: fn() -> Option<String>,
    machine: RegWatch,
    hives: RegWatch,
    current: Option<(String, RegWatch)>,
    /// whoever was watched last. a disconnected Remote Desktop user is still
    /// the one to watch, since reconnecting loads no hive to wake on
    last: Option<String>,
    /// a user signing out: not watched again until a hive loads or unloads
    released: Option<String>,
}

impl ProxyWatch {
    /// `user` names the SID of whoever is using the desktop, if anyone
    pub fn new(user: fn() -> Option<String>) -> Option<Self> {
        let release = *RELEASE.get_or_init(|| {
            unsafe { CreateEventW(None, false, false, PCWSTR::null()) }.map_or(0, |event| event.0 as usize)
        });
        if release == 0 {
            return None;
        }
        Some(ProxyWatch {
            user,
            machine: RegWatch::open(HKEY_LOCAL_MACHINE, WINHTTP_KEY, false)?,
            hives: RegWatch::open(HKEY_USERS, "", false)?,
            current: None,
            last: None,
            released: None,
        })
    }

    /// false only when the machine-wide watches fail. the user's own key going
    /// away (a sign-out unloading the hive) is a change to read, not the end
    pub fn wait(&mut self, timeout: Option<Duration>) -> bool {
        // set before any ProxyWatch exists, and never closed
        let release = HANDLE(RELEASE.get().copied().unwrap_or_default() as *mut _);
        let mut events = vec![self.machine.event, self.hives.event, release];
        events.extend(self.current.as_ref().map(|(_, watch)| watch.event));
        match wait_events(&events, timeout) {
            Some(0) => self.machine.arm(),
            Some(1) => {
                self.released = None;
                self.hives.arm()
            }
            Some(2) => {
                // a second sign-out must not undo the first
                self.released = self.current.take().map(|(sid, _)| sid).or(self.released.take());
                true
            }
            Some(_) => {
                if self.current.as_ref().is_some_and(|(_, watch)| !watch.arm()) {
                    self.current = None;
                }
                true
            }
            None => false,
        }
    }

    /// the settings and the SID they belong to, empty with nobody to watch
    pub fn read(&mut self) -> (String, Settings) {
        let at_desktop = (self.user)();
        let sid = at_desktop.clone().or_else(|| self.last.clone());
        let watched = sid.as_ref().filter(|sid| self.released.as_ref() != Some(*sid));
        if self.current.as_ref().map(|(current, _)| current) != watched {
            self.current = watched.and_then(|sid| {
                let watch = RegWatch::open(HKEY_USERS, &format!(r"{sid}\{USER_PROXY_KEY}"), false)?;
                Some((sid.clone(), watch))
            });
        }
        // a last user whose hive will not open has signed out
        let sid = at_desktop.or_else(|| self.current.as_ref().map(|(sid, _)| sid.clone()));
        if self.released.is_none() || sid.is_some() {
            self.last = sid.clone();
        }
        let mut settings = sid.as_deref().map(user_proxy).unwrap_or_default();
        settings.insert("WinHTTP proxy".into(), winhttp_proxy());
        (sid.unwrap_or_default(), settings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_current_settings_without_privilege() {
        // labels only: the values depend on the machine running the test
        for (label, _) in dns_servers() {
            assert!(label.ends_with(" DNS servers"));
        }
        assert!(!winhttp_proxy().is_empty());
        let user = user_proxy("S-1-5-21-0-0-0-0");
        assert_eq!(user.get("Proxy").map(String::as_str), Some("off"), "a hive that is not loaded reads as off");
        assert!(DnsWatch::new().is_some(), "the interface keys open for notify");
    }

    #[test]
    fn a_released_hive_is_a_change_to_read_not_the_end_of_the_watch() {
        let mut watch = ProxyWatch::new(|| None).expect("the machine keys open for notify");
        // any program on this PC can load a hive mid-test, which ends the release
        watch.hives = RegWatch::open(HKEY_LOCAL_MACHINE, WINHTTP_KEY, false).expect("a quiet key opens for notify");
        release_user_hive();
        assert!(watch.wait(Some(Duration::from_secs(5))), "the release wakes the watch and keeps it going");
        assert_eq!(watch.read().0, "", "nobody at the desktop in this test");

        watch.released = Some("S-1-5-21-0-0-0-0".into());
        release_user_hive();
        assert!(watch.wait(Some(Duration::from_secs(5))));
        assert!(watch.released.is_some(), "a second sign-out does not undo the first");
    }

    #[test]
    fn a_disconnected_user_is_still_the_one_watched() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static CONNECTED: AtomicBool = AtomicBool::new(true);
        // .DEFAULT is a hive every account can open
        let user = || CONNECTED.load(Ordering::Relaxed).then(|| ".DEFAULT".to_string());
        let mut watch = ProxyWatch::new(user).expect("the machine keys open for notify");
        assert_eq!(watch.read().0, ".DEFAULT");
        CONNECTED.store(false, Ordering::Relaxed);
        assert_eq!(watch.read().0, ".DEFAULT");

        // someone else signs out: let go until their hive has unloaded
        watch.current = None;
        watch.released = Some(".DEFAULT".into());
        assert_eq!(watch.read().0, "", "a released hive stays closed");
        watch.released = None;
        assert_eq!(watch.read().0, ".DEFAULT", "the disconnected user is watched again");

        // the user themselves signs out, so their hive is gone
        watch.current = None;
        watch.last = Some("S-1-5-21-0-0-0-0".into());
        assert_eq!(watch.read().0, "");
        assert_eq!(watch.last, None);
    }
}
