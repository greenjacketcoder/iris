//! watchers for the settings that redirect traffic when changed: each
//! adapter's DNS servers and the system and user proxy. each runs on a thread
//! of its own that blocks on OS change notifications, waits for the burst a
//! change arrives in to settle, and alerts on what differs from the last
//! settled read.

use crate::engine::Engine;
use iris_core::{AlertKind, WatchReason};
use iris_ipc::ServerMessage;
use iris_store::Store;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// DHCP renewals and VPN connects write in bursts; a change is read once
/// nothing has moved for this long
const QUIET: Duration = Duration::from_secs(5);
/// a burst that never settles is still read after this many quiet windows
const MAX_WAITS: usize = 12;
/// the threads only wait and read a few registry values
const STACK: usize = 256 * 1024;

/// labelled values, compared label by label between two reads
pub type Settings = BTreeMap<String, String>;

pub trait Source {
    /// block until the OS reports a change, or until `timeout` passes. false
    /// on a timeout, or when the wait itself failed
    fn wait(&mut self, timeout: Option<Duration>) -> bool;
    /// the current values, and whose they are
    fn read(&mut self) -> (String, Settings);
}

/// wait for a change, then for its burst to settle. false once the watch fails
fn settle(source: &mut impl Source) -> bool {
    if !source.wait(None) {
        return false;
    }
    for _ in 0..MAX_WAITS {
        if !source.wait(Some(QUIET)) {
            break;
        }
    }
    true
}

/// one line per label whose value changed. a label that appears, disappears
/// or goes empty is an adapter connecting or dropping, which is no change
fn changes(before: &Settings, after: &Settings) -> Vec<String> {
    after
        .iter()
        .filter_map(|(label, new)| {
            let old = before.get(label)?;
            (old != new && !old.is_empty() && !new.is_empty()).then(|| format!("{label} changed from {old} to {new}"))
        })
        .collect()
}

/// raise a message for each settled change until the watch fails. the first
/// read is the baseline, so start-up is quiet, and a read that belongs to
/// someone else (another user at the console) starts a new baseline
pub fn run(source: &mut impl Source, mut raise: impl FnMut(String)) {
    let mut last = source.read();
    while settle(source) {
        let next = source.read();
        if next.0 == last.0 {
            let lines = changes(&last.1, &next.1);
            if !lines.is_empty() {
                raise(format!("{}.", lines.join(". ")));
            }
        }
        last = next;
    }
}

/// start the DNS and proxy watchers
pub fn spawn(engine: Engine, store: Arc<Mutex<Store>>) {
    #[cfg(has_platform)]
    {
        start("dns", crate::platform::DnsWatch::new(), WatchReason::DnsChanged, engine.clone(), store.clone());
        let user = || crate::grant::calling_account().ok();
        start("proxy", crate::platform::ProxyWatch::new(user), WatchReason::ProxyChanged, engine, store);
    }
    #[cfg(not(has_platform))]
    let _ = (engine, store);
}

#[cfg_attr(not(has_platform), allow(dead_code))]
fn start<S: Source + Send + 'static>(
    name: &'static str,
    source: Option<S>,
    reason: WatchReason,
    engine: Engine,
    store: Arc<Mutex<Store>>,
) {
    let Some(mut source) = source else {
        tracing::warn!("could not watch {name} settings");
        return;
    };
    let spawned = std::thread::Builder::new().name(format!("{name}-watch")).stack_size(STACK).spawn(move || {
        run(&mut source, |message| {
            let kind = AlertKind::Watch { reason, app: None, message, detail: None };
            let alert = store.lock().unwrap_or_else(|e| e.into_inner()).insert_alert(&kind, now_ms());
            engine.publish(ServerMessage::Alert(alert));
        });
        tracing::warn!("stopped watching {name} settings");
    });
    if let Err(error) = spawned {
        tracing::warn!("could not start the {name} watcher: {error}");
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

#[cfg(has_platform)]
impl Source for crate::platform::DnsWatch {
    fn wait(&mut self, timeout: Option<Duration>) -> bool {
        crate::platform::DnsWatch::wait(self, timeout)
    }
    fn read(&mut self) -> (String, Settings) {
        crate::platform::DnsWatch::read(self)
    }
}

#[cfg(has_platform)]
impl Source for crate::platform::ProxyWatch {
    fn wait(&mut self, timeout: Option<Duration>) -> bool {
        crate::platform::ProxyWatch::wait(self, timeout)
    }
    fn read(&mut self) -> (String, Settings) {
        crate::platform::ProxyWatch::read(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// scripted waits (true: a change) and reads; a wait past the script fails
    struct Script {
        waits: VecDeque<bool>,
        reads: VecDeque<(String, Settings)>,
        timed_waits: usize,
    }

    impl Source for Script {
        fn wait(&mut self, timeout: Option<Duration>) -> bool {
            self.timed_waits += usize::from(timeout.is_some());
            self.waits.pop_front().unwrap_or(false)
        }
        fn read(&mut self) -> (String, Settings) {
            self.reads.pop_front().expect("no more reads scripted")
        }
    }

    fn settings(pairs: &[(&str, &str)]) -> Settings {
        pairs.iter().map(|(label, value)| (label.to_string(), value.to_string())).collect()
    }

    fn read(owner: &str, pairs: &[(&str, &str)]) -> (String, Settings) {
        (owner.to_string(), settings(pairs))
    }

    fn raised(waits: &[bool], reads: Vec<(String, Settings)>) -> (Vec<String>, usize) {
        let mut script = Script { waits: waits.iter().copied().collect(), reads: reads.into(), timed_waits: 0 };
        let mut messages = Vec::new();
        run(&mut script, |message| messages.push(message));
        (messages, script.timed_waits)
    }

    #[test]
    fn says_what_changed_and_ignores_adapters_coming_and_going() {
        let before = settings(&[("Wi-Fi DNS servers", "192.168.1.1"), ("VPN DNS servers", "10.0.0.1"), ("Ethernet DNS servers", "")]);
        let after = settings(&[("Wi-Fi DNS servers", "1.1.1.1, 8.8.8.8"), ("Ethernet DNS servers", "192.168.1.1"), ("Hotspot DNS servers", "172.20.10.1")]);
        assert_eq!(changes(&before, &after), vec!["Wi-Fi DNS servers changed from 192.168.1.1 to 1.1.1.1, 8.8.8.8"]);
        assert!(changes(&before, &before).is_empty());
    }

    #[test]
    fn start_up_is_quiet_and_a_burst_alerts_once() {
        // a change, two more inside the quiet window, then quiet; then the watch fails
        let (messages, timed) = raised(
            &[true, true, true, false],
            vec![
                read("", &[("Wi-Fi DNS servers", "192.168.1.1")]),
                read("", &[("Wi-Fi DNS servers", "203.0.113.53")]),
            ],
        );
        assert_eq!(messages, vec!["Wi-Fi DNS servers changed from 192.168.1.1 to 203.0.113.53."]);
        assert_eq!(timed, 3, "each event inside the window waits out another one");
    }

    #[test]
    fn a_burst_that_never_settles_is_still_read() {
        let mut waits = vec![true; MAX_WAITS + 1];
        waits.push(false);
        let (messages, timed) = raised(
            &waits,
            vec![read("", &[("Proxy", "off")]), read("", &[("Proxy", "on")])],
        );
        assert_eq!(messages, vec!["Proxy changed from off to on."]);
        assert_eq!(timed, MAX_WAITS, "read after the cap, though changes kept coming");
    }

    #[test]
    fn a_change_that_settles_back_says_nothing() {
        let (messages, _) = raised(
            &[true, false, true, false],
            vec![
                read("", &[("WinHTTP proxy", "direct")]),
                read("", &[("WinHTTP proxy", "direct")]),
                read("", &[("WinHTTP proxy", "127.0.0.1:8080")]),
            ],
        );
        assert_eq!(messages, vec!["WinHTTP proxy changed from direct to 127.0.0.1:8080."]);
    }

    #[test]
    fn another_user_at_the_console_is_a_new_baseline() {
        let (messages, _) = raised(
            &[true, false, true, false],
            vec![
                read("S-1-5-21-1", &[("Proxy server", "none")]),
                read("S-1-5-21-2", &[("Proxy server", "proxy.example:3128")]),
                read("S-1-5-21-2", &[("Proxy server", "127.0.0.1:8888")]),
            ],
        );
        assert_eq!(messages, vec!["Proxy server changed from proxy.example:3128 to 127.0.0.1:8888."]);
    }
}
