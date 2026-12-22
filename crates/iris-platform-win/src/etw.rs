use crate::adapters::AdapterMap;
use crate::dns::{self, DnsMap};
use crate::proc::PidCache;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{TraceProperties, UserTrace};
use ferrisetw::EventRecord;
use iris_core::{AdapterKind, Aggregator};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use windows::core::PCWSTR;
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES,
    WNODE_FLAG_TRACED_GUID,
};

// Microsoft-Windows-Kernel-Network: per-app byte counts. manifest provider, so
// it enables in a normal user-mode trace given admin rights.
const KERNEL_NETWORK_GUID: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
// Microsoft-Windows-DNS-Client: the names processes resolve, for host labels.
const DNS_CLIENT_GUID: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";
// DNS query-completed event that carries QueryName + resolved addresses
const DNS_QUERY_COMPLETE: u16 = 3008;
const KERNEL_PROCESS_GUID: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const PROCESS_START: u16 = 1;
const PROCESS_STOP: u16 = 2;

use iris_core::now_ms;

#[derive(Clone, Copy)]
enum Dir {
    Sent,
    Recv,
}

// KERNEL_NETWORK_TASK send/recv ids: TCP v4 10/11, TCP v6 26/27, UDP v4 42/43,
// UDP v6 58/59. the session asks for these alone, so the others (connect,
// accept, retransmit) never wake the callback
const BYTE_EVENTS: [u16; 8] = [10, 11, 26, 27, 42, 43, 58, 59];

fn direction(event_id: u16) -> Option<Dir> {
    match event_id {
        10 | 26 | 42 | 58 => Some(Dir::Sent),
        11 | 27 | 43 | 59 => Some(Dir::Recv),
        _ => None,
    }
}

/// a running ETW monitor: attributes network bytes to processes and records the
/// DNS names they resolve. the two providers run in separate sessions so a DNS
/// session that fails to start never takes byte capture down with it. dropping
/// (or `stop`) ends both.
pub struct Monitor {
    net_trace: Option<UserTrace>,
    dns_trace: Option<UserTrace>,
    cache: Arc<Mutex<PidCache>>,
    adapters: Arc<AdapterMap>,
    /// millisecond timestamp of the last byte event the network callback saw.
    /// the service samples this on a slow cadence; a silent ETW session death
    /// (controller stopped the trace out from under us) shows up as an old stamp
    /// while connections keep flowing, which is the one symptom we can act on.
    last_event_ms: Arc<AtomicU64>,
}

impl Monitor {
    pub fn start(agg: Arc<Mutex<Aggregator>>, dns_map: DnsMap) -> anyhow::Result<Monitor> {
        let cache = Arc::new(Mutex::new(PidCache::new()));
        let adapters = Arc::new(AdapterMap::new());
        let last_event_ms = Arc::new(AtomicU64::new(now_ms()));

        // byte counts, required
        let net_agg = agg.clone();
        let net_cache = cache.clone();
        let net_adapters = adapters.clone();
        let net_stamp = last_event_ms.clone();
        let net_cb = move |record: &EventRecord, locator: &SchemaLocator| {
            net_stamp.store(now_ms(), Ordering::Relaxed);
            on_net_event(record, locator, &net_agg, &net_cache, &net_adapters);
        };
        let net_provider = Provider::by_guid(KERNEL_NETWORK_GUID)
            .add_filter(EventFilter::ByEventIds(BYTE_EVENTS.to_vec()))
            .add_callback(net_cb)
            .build();
        // stop any leaked session from a previous ungraceful exit, else the
        // create fails with AlreadyExist and byte capture silently dies
        stop_stale_session("iris-net");
        stop_stale_session("iris-dns");

        let net_trace = UserTrace::new()
            .named("iris-net".to_string())
            .enable(net_provider)
            .start_and_process()
            .map_err(|e| {
                anyhow::anyhow!("failed to start ETW network trace (admin required): {e:?}")
            })?;
        tracing::info!("ETW network trace running");

        // DNS names, best effort; the connection view still works on raw ip
        let dns_trace = start_dns("iris-dns", agg.clone(), dns_map.clone(), true)
            .or_else(|e| {
                tracing::warn!("retrying DNS capture without process events: {e:?}");
                stop_stale_session("iris-dns");
                start_dns("iris-dns", agg, dns_map, false)
            })
            .map_err(|e| tracing::warn!("DNS name capture unavailable: {e:?}"))
            .ok();

        Ok(Monitor {
            net_trace: Some(net_trace),
            dns_trace,
            cache,
            adapters,
            last_event_ms,
        })
    }

    /// milliseconds since the last captured byte event. large values mean the
    /// trace stopped delivering (or traffic genuinely went quiet); the caller
    /// compares against its own connection view to tell those apart.
    pub fn ms_since_last_event(&self) -> u64 {
        now_ms().saturating_sub(self.last_event_ms.load(Ordering::Relaxed))
    }

    /// stop leaked ETW sessions by name, for a caller restarting capture after
    /// a stalled session. same cleanup `start` runs before creating its traces.
    pub fn stop_leaked_sessions() {
        stop_stale_session("iris-net");
        stop_stale_session("iris-dns");
    }

    /// clear the PID->path cache; called periodically to bound PID-reuse staleness
    pub fn clear_cache(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
    }

    /// rebuild the address-to-adapter table; called on a slow cadence so an
    /// adapter change is picked up even without a lookup miss
    pub fn refresh_adapters(&self) {
        self.adapters.refresh();
    }

    pub fn stop(mut self) {
        if let Some(t) = self.net_trace.take() {
            let _ = t.stop();
        }
        if let Some(t) = self.dns_trace.take() {
            let _ = t.stop();
        }
    }
}

// stop a real-time ETW session by name if it leaked from an ungraceful exit,
// ignoring the "not found" case, so the fresh trace can be created
fn stop_stale_session(name: &str) {
    unsafe {
        let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        const NAME_ROOM: usize = 1024;
        let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + 2 * NAME_ROOM;
        // EVENT_TRACE_PROPERTIES holds 64-bit fields and needs 8-byte alignment,
        // which a Vec<u8> does not guarantee; back the blob with u64 storage so
        // the cast pointer is properly aligned
        let mut buf = vec![0u64; size.div_ceil(std::mem::size_of::<u64>())];
        let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        (*props).Wnode.BufferSize = size as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        (*props).LogFileNameOffset =
            (std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + NAME_ROOM) as u32;
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name_w.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

fn on_net_event(
    record: &EventRecord,
    locator: &SchemaLocator,
    agg: &Arc<Mutex<Aggregator>>,
    cache: &Arc<Mutex<PidCache>>,
    adapters: &Arc<AdapterMap>,
) {
    let Some(dir) = direction(record.event_id()) else {
        return;
    };
    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);

    let pid: u32 = match parser.try_parse("PID") {
        Ok(p) => p,
        Err(_) => return,
    };
    let size: u32 = match parser.try_parse("size") {
        Ok(s) => s,
        Err(_) => return,
    };
    if pid == 0 || size == 0 {
        return;
    }

    let path = cache.lock().ok().and_then(|mut c| c.resolve(pid));
    let Some(path) = path else {
        return;
    };

    // the event stamps the packet's addresses; hand the end expected to be
    // local first, and the map falls back to the other end on a miss
    let (kind, remote) = match (
        parser.try_parse::<IpAddr>("saddr"),
        parser.try_parse::<IpAddr>("daddr"),
    ) {
        (Ok(s), Ok(d)) => match dir {
            Dir::Sent => (adapters.kind_for(s, d), Some(d)),
            Dir::Recv => (adapters.kind_for(d, s), Some(s)),
        },
        _ => (AdapterKind::Other, None),
    };
    let (sent, recv) = match dir {
        Dir::Sent => (size as u64, 0),
        Dir::Recv => (0, size as u64),
    };
    // the kernel stamps ports in network byte order
    let local_port = parser
        .try_parse::<u16>(match dir {
            Dir::Sent => "sport",
            Dir::Recv => "dport",
        })
        .map_or(0, u16::from_be);

    if let Ok(mut a) = agg.lock() {
        a.record(pid, &path, None, kind, sent, recv);
        if let Some(remote) = remote.filter(|remote| !remote.is_loopback()) {
            a.record_remote(&path, remote, local_port, sent, recv);
        }
    }
}

// ETW buffers events. A process can already be gone when its DNS event arrives.
// Keep lifecycle events on the same trace so they share the DNS event timeline.
struct DnsImage {
    start: i64,
    end: i64,
    path: String,
}

#[derive(Default)]
struct DnsProcesses(HashMap<u32, DnsImage>);

impl DnsProcesses {
    fn update(&mut self, pid: u32, at: i64, image: Option<String>) {
        if let Some(current) = self.0.get_mut(&pid) {
            if current.start > at {
                return;
            }
            // A buffered DNS event can arrive after the stop callback.
            if image.is_none() {
                current.end = current.end.min(at);
                return;
            }
        }
        if let Some(path) = image {
            // ETW system timestamps count 100 ns intervals.
            const THIRTY_SECONDS: i64 = 30 * 10_000_000;
            if self.0.len() >= 4096 {
                self.0.retain(|_, entry| entry.end.saturating_add(THIRTY_SECONDS) >= at);
                if self.0.len() >= 4096 {
                    self.0.clear();
                }
            }
            self.0.insert(pid, DnsImage { start: at, end: i64::MAX, path });
        }
    }

    fn lookup(&self, pid: u32, at: i64) -> Option<String> {
        let entry = self.0.get(&pid)?;
        (entry.start..entry.end).contains(&at).then(|| entry.path.clone())
    }
}

fn start_dns(name: &str, agg: Arc<Mutex<Aggregator>>, map: DnsMap, lifecycle: bool) -> anyhow::Result<UserTrace> {
    let processes = Arc::new(Mutex::new(DnsProcesses::default()));
    let buffers = TraceProperties { buffer_size: 16, min_buffer: 2, max_buffer: 8, ..TraceProperties::default() };
    let mut trace = UserTrace::new().named(name.to_string()).set_trace_properties(buffers);
    if lifecycle {
        let cache = processes.clone();
        let provider = Provider::by_guid(KERNEL_PROCESS_GUID)
            .any(0x10) // WINEVENT_KEYWORD_PROCESS
            .add_filter(EventFilter::ByEventIds(vec![PROCESS_START, PROCESS_STOP]))
            .add_callback(move |record, locator| {
                if !matches!(record.event_id(), PROCESS_START | PROCESS_STOP) {
                    return;
                }
                let Ok(schema) = locator.event_schema(record) else { return };
                let parser = Parser::create(record, &schema);
                // The header PID may be the parent creating the child.
                let Ok(pid): Result<u32, _> = parser.try_parse("ProcessID") else { return };
                let image = if record.event_id() == PROCESS_START {
                    let path: Result<String, _> = parser.try_parse("ImageName");
                    path.map(|p| crate::netevent::to_drive_path(&p)).ok().filter(|p| std::path::Path::new(p).is_absolute())
                } else {
                    None
                };
                if let Ok(mut cache) = cache.lock() {
                    cache.update(pid, record.raw_timestamp(), image);
                }
            })
            .build();
        trace = trace.enable(provider);
    }
    let dns = Provider::by_guid(DNS_CLIENT_GUID)
        .add_filter(EventFilter::ByEventIds(vec![DNS_QUERY_COMPLETE]))
        .add_callback(move |record, locator| on_dns_event(record, locator, &map, &agg, &processes))
        .build();
    trace.enable(dns).start_and_process().map_err(|e| anyhow::anyhow!("{e:?}"))
}

fn on_dns_event(
    record: &EventRecord,
    locator: &SchemaLocator,
    map: &DnsMap,
    agg: &Arc<Mutex<Aggregator>>,
    cache: &Mutex<DnsProcesses>,
) {
    if record.event_id() != DNS_QUERY_COMPLETE {
        return;
    }
    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let host: String = match parser.try_parse("QueryName") {
        Ok(h) => h,
        Err(_) => return,
    };
    let results: String = parser.try_parse("QueryResults").unwrap_or_default();
    dns::record_results(map, &host, &results);
    // the event is written by the asking process, so its pid names the app
    let pid = record.process_id();
    let at = record.raw_timestamp();
    // Ask Windows first: it knows the PID's current owner even if ETW dropped the events.
    let path = crate::proc::image_at(pid, at)
        .or_else(|| cache.lock().ok().and_then(|c| c.lookup(pid, at)));
    if let (Some(path), Ok(mut a)) = (path, agg.lock()) {
        a.record_lookup(&path, &host);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_events_follow_the_process_alive_at_the_event_time() {
        let mut cache = DnsProcesses::default();
        cache.update(42, 10, Some("first.exe".into()));
        assert_eq!(cache.lookup(42, 11).as_deref(), Some("first.exe"));
        cache.update(42, 12, None);
        assert_eq!(cache.lookup(42, 11).as_deref(), Some("first.exe"));
        assert!(cache.lookup(42, 12).is_none());
        assert!(cache.lookup(42, 13).is_none());
        cache.update(42, 20, Some("next.exe".into()));
        cache.update(42, 12, None);
        assert!(cache.lookup(42, 11).is_none());
        assert_eq!(cache.lookup(42, 21).as_deref(), Some("next.exe"));
    }

    #[test]
    fn a_long_running_app_keeps_its_last_lookup_after_it_exits() {
        const SECOND: i64 = 10_000_000;
        let mut cache = DnsProcesses::default();
        cache.update(42, 0, Some("app.exe".into()));
        cache.update(42, 3600 * SECOND + 1, None);
        assert_eq!(cache.lookup(42, 3600 * SECOND).as_deref(), Some("app.exe"));
        assert!(cache.lookup(42, 3601 * SECOND).is_none());
    }

    #[test]
    fn a_full_cache_drops_exited_apps_and_keeps_running_ones() {
        const MINUTE: i64 = 60 * 10_000_000;
        let mut cache = DnsProcesses::default();
        cache.update(0, 0, Some("running.exe".into()));
        for pid in 1..4096 {
            cache.update(pid, 0, Some("done.exe".into()));
            cache.update(pid, 1, None);
        }
        cache.update(5000, MINUTE, Some("new.exe".into()));
        assert_eq!(cache.0.len(), 2);
        assert_eq!(cache.lookup(0, MINUTE).as_deref(), Some("running.exe"));
    }

    #[test]
    fn reused_pid_without_a_readable_image_ends_the_old_mapping() {
        let mut cache = DnsProcesses::default();
        cache.update(42, 10, Some("first.exe".into()));
        // The original stop event was lost and the next image could not be parsed.
        cache.update(42, 20, None);
        assert!(cache.lookup(42, 21).is_none());
        assert_eq!(cache.lookup(42, 19).as_deref(), Some("first.exe"));
    }

    #[test]
    fn live_image_rejects_events_before_process_creation() {
        let pid = std::process::id();
        assert!(crate::proc::image_at(pid, 0).is_none());
        let path = crate::proc::image_at(pid, i64::MAX).unwrap();
        assert_eq!(std::fs::canonicalize(path).unwrap(), std::env::current_exe().unwrap().canonicalize().unwrap());
    }

    #[test]
    #[ignore = "requires ETW permissions, Node and DNS access"]
    fn live_short_lived_dns() {
        let agg = Arc::new(Mutex::new(Aggregator::new(std::time::Instant::now())));
        let name = format!("iris-test-dns-{}", std::process::id());
        let trace = start_dns(&name, agg.clone(), dns::new_map(), true).unwrap();
        let status = std::process::Command::new("node")
            .args(["-e", "require('dns').lookup('www.example.org', e => { if (e) throw e })"])
            .status().unwrap();
        assert!(status.success());
        std::thread::sleep(std::time::Duration::from_secs(3));
        trace.stop().unwrap();
        let rows = agg.lock().unwrap().take_lookups();
        assert!(rows.iter().any(|(path, host, _)|
            path.to_lowercase().ends_with(r"\node.exe") && host == "www.example.org"
        ), "short-lived Node lookup not attributed");
    }

    #[test]
    fn the_session_filter_lets_through_exactly_the_byte_events() {
        for id in 0..=u16::MAX {
            assert_eq!(direction(id).is_some(), BYTE_EVENTS.contains(&id), "event {id}");
        }
    }
}
