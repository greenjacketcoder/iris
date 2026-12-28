use serde::de::DeserializeOwned;
use serde::Serialize;
use std::io::{self, Read, Write};
use thiserror::Error;

/// hard cap on a single frame so a corrupt or hostile length prefix can't drive
/// an unbounded allocation. real frames (a stats tick, a rule list) are kilobytes.
pub const MAX_FRAME_LEN: u32 = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("encode/decode: {0}")]
    Bincode(#[from] bincode::Error),
    #[error("frame length {0} exceeds max {MAX_FRAME_LEN}")]
    FrameTooLarge(u32),
}

/// serialize a message into a length-prefixed frame: a 4-byte little-endian
/// length followed by the bincode payload.
pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, CodecError> {
    let payload = bincode::serialize(msg)?;
    let len = payload.len();
    if len as u64 > MAX_FRAME_LEN as u64 {
        return Err(CodecError::FrameTooLarge(len as u32));
    }
    let mut buf = Vec::with_capacity(4 + len);
    buf.extend_from_slice(&(len as u32).to_le_bytes());
    buf.extend_from_slice(&payload);
    Ok(buf)
}

/// write one framed message to a sync stream
pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> Result<(), CodecError> {
    let frame = encode(msg)?;
    w.write_all(&frame)?;
    w.flush()?;
    Ok(())
}

/// read one framed message from a sync stream. returns `Ok(None)` on a clean EOF
/// at a frame boundary (peer closed the pipe).
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> Result<Option<T>, CodecError> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes(len_buf);
    if len > MAX_FRAME_LEN {
        return Err(CodecError::FrameTooLarge(len));
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload)?;
    let msg = bincode::deserialize(&payload)?;
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{ClientMessage, ServerMessage, PROTOCOL_VERSION};
    use iris_core::{Alert, AlertKind, AppId, Direction, Endpoint, Protocol};
    use std::io::Cursor;

    #[test]
    fn frame_roundtrips_through_a_cursor() {
        let msg = ClientMessage::Hello {
            protocol: PROTOCOL_VERSION,
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &msg).unwrap();

        let mut cur = Cursor::new(buf);
        let got: ClientMessage = read_frame(&mut cur).unwrap().unwrap();
        assert_eq!(got, msg);
        // second read hits clean EOF
        let none: Option<ClientMessage> = read_frame(&mut cur).unwrap();
        assert!(none.is_none());
    }

    #[test]
    fn two_frames_read_back_in_order() {
        let a = ClientMessage::Subscribe;
        let b = ClientMessage::Ping { req: 7 };
        let mut buf = Vec::new();
        write_frame(&mut buf, &a).unwrap();
        write_frame(&mut buf, &b).unwrap();

        let mut cur = Cursor::new(buf);
        let ra: ClientMessage = read_frame(&mut cur).unwrap().unwrap();
        let rb: ClientMessage = read_frame(&mut cur).unwrap().unwrap();
        assert_eq!(ra, a);
        assert_eq!(rb, b);
    }

    #[test]
    fn totals_subscription_and_frame_read_back_in_order() {
        let a = ClientMessage::SubscribeTotals;
        let b = ServerMessage::Totals {
            at_ms: 42,
            total_rate_sent: 7,
            total_rate_recv: 9,
            mode: iris_core::FirewallMode::Notify,
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &a).unwrap();
        write_frame(&mut buf, &b).unwrap();

        let mut cur = Cursor::new(buf);
        let ra = read_frame::<_, ClientMessage>(&mut cur).unwrap().unwrap();
        let rb = read_frame::<_, ServerMessage>(&mut cur).unwrap().unwrap();
        assert_eq!(ra, a);
        assert_eq!(rb, b);
    }

    #[test]
    fn alert_roundtrips_through_a_binary_frame() {
        let msg = ServerMessage::Alert(Alert {
            id: 9,
            at_ms: 42,
            kind: AlertKind::NewApp {
                app: AppId::from_path("/usr/bin/browser"),
                remote: Some(Endpoint {
                    addr: "203.0.113.7".parse().unwrap(),
                    port: 443,
                    protocol: Protocol::Tcp,
                }),
                direction: Some(Direction::Outbound),
            },
            acknowledged: false,
            triage: iris_core::AlertTriage::New,
        });
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &msg).unwrap();

        let decoded: ServerMessage = read_frame(&mut Cursor::new(buffer)).unwrap().unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn watch_alert_keeps_its_variant_positions_and_appends_the_detail() {
        let kind = AlertKind::Watch {
            reason: iris_core::WatchReason::Quota,
            app: None,
            message: "limit".into(),
            detail: None,
        };
        // Watch and Quota stay variants 3 and 4; the detail is appended last
        let bytes = bincode::serialize(&(3_u32, 4_u32, None::<AppId>, "limit", None::<iris_core::Flagged>)).unwrap();
        assert_eq!(bincode::serialize(&kind).unwrap(), bytes);
        assert_eq!(bincode::deserialize::<AlertKind>(&bytes).unwrap(), kind);
    }

    #[test]
    fn a_flagged_threat_feed_alert_and_its_messages_survive_a_binary_frame() {
        use crate::message::Reply;
        use iris_core::{Fine, Flagged, Heuristics, WatchReason};
        let alert = ServerMessage::Alert(Alert {
            id: 3,
            at_ms: 7,
            kind: AlertKind::Watch {
                reason: WatchReason::ThreatFeed,
                app: Some(AppId::from_path("/usr/bin/bot")),
                message: "m".into(),
                detail: Some(Flagged {
                    addr: Some("198.51.100.7".parse().unwrap()),
                    remote_port: Some(4444),
                    local_port: Some(50_000),
                    host: None,
                    isolated_until: Some(3_600_007),
                    not_isolated: None,
                }),
            },
            acknowledged: false,
            triage: iris_core::AlertTriage::New,
        });
        let heuristics = Heuristics {
            fine: vec![Fine { app: AppId::from_path("/usr/bin/sync"), check: WatchReason::Beaconing }],
            isolate_bad_port: true,
            ..Heuristics::default()
        };
        let reply = ServerMessage::Reply { req: 4, result: Reply::Heuristics(heuristics) };
        for msg in [alert, reply] {
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &msg).unwrap();
            assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap().unwrap(), msg);
        }
        for msg in [
            ClientMessage::SetAddressBlock { req: 5, entry: "198.51.100.7".into(), blocked: true },
            ClientMessage::SetRuleNote { req: 6, id: 3, note: Some("printer".into()) },
            ClientMessage::SetRuleNote { req: 7, id: 3, note: None },
        ] {
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &msg).unwrap();
            assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap().unwrap(), msg);
        }
    }

    #[test]
    fn tick_carries_the_firewall_mode_through_a_binary_frame() {
        use iris_core::{FirewallMode, StatsTick};
        let msg = ServerMessage::Tick(StatsTick {
            at_ms: 1,
            total_rate_sent: 0,
            total_rate_recv: 0,
            apps: Vec::new(),
            adapters: Vec::new(),
            mode: FirewallMode::Lockdown,
        });
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &msg).unwrap();

        let decoded: ServerMessage = read_frame(&mut Cursor::new(buffer)).unwrap().unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn oversize_length_prefix_is_rejected() {
        let mut framed = (MAX_FRAME_LEN + 1).to_le_bytes().to_vec();
        framed.extend_from_slice(&[0u8; 8]);
        let mut cur = Cursor::new(framed);
        let r: Result<Option<ClientMessage>, _> = read_frame(&mut cur);
        assert!(matches!(r, Err(CodecError::FrameTooLarge(_))));
    }

    #[test]
    fn scoped_timed_rules_and_profiles_survive_a_binary_frame() {
        use crate::message::Reply;
        use iris_core::{FirewallMode, PortRange, Profile, ProfileState, Rule, RuleLifetime, RuleScope};
        let mut timed = Rule::block_outbound(AppId::from_path("/usr/bin/a"));
        timed.lifetime = RuleLifetime::Until { at_ms: 5 };
        timed.scope = RuleScope { ports: Some(PortRange { start: 0, end: 65535 }), ..Default::default() };
        let plain = Rule::block_outbound(AppId::from_path("/usr/bin/b"));
        let profile = |mode| Profile { name: "home".into(), networks: Vec::new(), mode };
        let messages = [
            ServerMessage::Reply { req: 1, result: Reply::Ok },
            ServerMessage::Reply {
                req: 2,
                result: Reply::Profiles(ProfileState {
                    profiles: vec![profile(None), profile(Some(FirewallMode::Lockdown))],
                    ..Default::default()
                }),
            },
        ];
        for rule in [timed, plain] {
            let msg = ClientMessage::AddRule { req: 1, rule };
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &msg).unwrap();
            assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(msg));
        }
        for msg in messages {
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &msg).unwrap();
            assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(msg));
        }
    }

    #[test]
    fn quotas_survive_a_binary_frame() {
        use crate::message::Reply;
        use iris_core::{Quota, QuotaAction, QuotaLimit, QuotaPeriod};
        let limit = QuotaLimit {
            period: QuotaPeriod::Month,
            bytes: 5_000_000_000,
            reset_day: 3,
            action: QuotaAction::Throttle { bytes_per_sec: 50_000 },
        };
        let set = ClientMessage::SetQuota { req: 1, app: Some(AppId::from_path("/usr/bin/a")), limit: Some(limit) };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &set).unwrap();
        assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(set));
        let quota = Quota { app: None, limit, used: 7, period_start_ms: 1, period_end_ms: 2 };
        let listed = ServerMessage::Reply { req: 2, result: Reply::Quotas(vec![quota]) };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &listed).unwrap();
        assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(listed));
    }

    #[test]
    fn threat_feeds_survive_a_binary_frame() {
        use crate::message::Reply;
        use iris_core::{FeedInfo, FeedState};
        let import = ClientMessage::ImportFeed { req: 1, id: "feodo".into(), text: "# list\n198.51.100.7\n".into() };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &import).unwrap();
        assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(import));
        let triage = ClientMessage::SetAlertTriage { req: 4, id: 9, triage: iris_core::AlertTriage::Ignored };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &triage).unwrap();
        assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(triage));
        let found = ServerMessage::Reply {
            req: 5,
            result: Reply::FeedLookup(iris_core::FeedLookup { feeds: vec!["cins".into()], exception: Some("203.0.113.0/24".into()) }),
        };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &found).unwrap();
        assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(found));
        let allow = ClientMessage::AddFeedException { req: 3, entry: "203.0.113.7".into() };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &allow).unwrap();
        assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(allow));
        let feed = FeedInfo {
            id: "feodo".into(),
            name: "abuse.ch Feodo Tracker".into(),
            kind: iris_core::FeedKind::Ip,
            url: Some("https://feodotracker.abuse.ch/downloads/ipblocklist.txt".into()),
            enabled: true,
            entries: 5,
            updated_ms: Some(1),
            error: None,
            custom: false,
            skipped: 2,
        };
        let listed = ServerMessage::Reply { req: 2, result: Reply::Feeds(FeedState { feeds: vec![feed], auto_refresh: false, exceptions: vec!["203.0.113.0/24".into()], blocked: vec!["198.51.100.7/32".into()] }) };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &listed).unwrap();
        assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(listed));
    }

    #[test]
    fn batch_lookups_and_custom_feeds_survive_a_binary_frame() {
        use crate::message::Reply;
        let messages = [
            ClientMessage::LookupFeedsBatch { req: 1, queries: vec!["198.51.100.7".into(), "https://evil.example.com/x".into()] },
            ClientMessage::AddCustomFeed { req: 2, url: "https://lists.example.com/bad.txt".into(), kind: iris_core::FeedKind::Domain },
            ClientMessage::RemoveCustomFeed { req: 3, id: "custom-1".into() },
            ClientMessage::ListAlertsBetween { req: 4, from_ms: 60_000, to_ms: 120_000 },
            ClientMessage::GetHostHistory { req: 5, app: iris_core::AppId::from_path("c:/a.exe") },
        ];
        for message in messages {
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &message).unwrap();
            assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(message));
        }
        let hit = iris_core::FeedLookup { feeds: vec!["feodo".into()], exception: None };
        let found = ServerMessage::Reply { req: 1, result: Reply::FeedLookups(vec![Ok(hit), Err("not an address".into())]) };
        let history = ServerMessage::Reply {
            req: 5,
            result: Reply::HostHistory(vec![iris_core::HostHistory {
                host: "cdn.example".into(),
                first_ms: 3_600_000,
                last_ms: 7_200_000,
                bytes: iris_core::ByteCounts { sent: 1, recv: 2 },
            }]),
        };
        for reply in [found, history] {
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &reply).unwrap();
            assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(reply));
        }
    }

    #[test]
    fn history_retention_and_diagnostics_survive_a_binary_frame() {
        use crate::message::{Diagnostics, Reply};
        use iris_core::{Alert, AlertKind, AlertTriage, AppId, DnsLookup, HistoryEntry, HistoryKind, HistoryPage, HistoryQuery, HostTraffic, LoggedConnection, Retention};
        let query = HistoryQuery { text: "c:\\apps".into(), kind: Some(HistoryKind::Alert), from_ms: Some(1), to_ms: None, offset: 200, limit: 50 };
        let messages = [
            ClientMessage::SearchHistory { req: 1, query },
            ClientMessage::GetRetention { req: 2 },
            ClientMessage::SetRetention { req: 3, retention: Retention::default() },
            ClientMessage::GetDiagnostics { req: 4 },
            ClientMessage::ClearConnectionLog { req: 5 },
        ];
        for message in messages {
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &message).unwrap();
            assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(message));
        }
        let alert = Alert {
            id: 7,
            at_ms: 9,
            kind: AlertKind::NewApp { app: AppId::from_path("c:\\a.exe"), remote: None, direction: None },
            acknowledged: true,
            triage: AlertTriage::Resolved,
        };
        let dns = DnsLookup { app: AppId::from_path("c:\\a.exe"), host: "example.com".into(), first_ms: 1, last_ms: 2, count: 3 };
        let bytes = iris_core::ByteCounts { sent: 1, recv: 2 };
        let connection = LoggedConnection {
            id: 1,
            app: AppId::from_path("c:\\a.exe"),
            remote: Some(iris_core::Endpoint { addr: "203.0.113.7".parse().unwrap(), port: 443, protocol: iris_core::Protocol::Tcp }),
            host: None,
            local_port: Some(3389),
            direction: iris_core::Direction::Inbound,
            country: Some("Canada".into()),
            first_ms: 1,
            last_ms: 2,
            count: 3,
            bytes,
        };
        let traffic = HostTraffic { app: AppId::from_path("c:\\a.exe"), host: "example.com".into(), first_ms: 1, last_ms: 2, bytes };
        let replies = [
            Reply::History(HistoryPage { entries: vec![HistoryEntry::Alert(alert), HistoryEntry::Dns(dns)], more: true }),
            Reply::History(HistoryPage { entries: vec![HistoryEntry::Connection(connection), HistoryEntry::Traffic(traffic)], more: false }),
            Reply::Retention(Retention { days: 30, max_db_mb: 100, log_connections: false }),
            Reply::Diagnostics(Diagnostics { db_bytes: 4096, rows: vec![("alerts".into(), 2)], log_tail: "line\n".into() }),
        ];
        for result in replies {
            let reply = ServerMessage::Reply { req: 1, result };
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &reply).unwrap();
            assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(reply));
        }
    }

    #[test]
    fn a_backup_and_its_preview_survive_a_binary_frame() {
        use crate::message::Reply;
        use iris_core::{BackupChange, BackupPreview, BackupSection};
        for asked in [
            ClientMessage::PreviewBackup { req: 4, json: "{\"iris_settings\":1}".into() },
            ClientMessage::PreviewGroup { req: 4, name: "Games".into(), action: None },
        ] {
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &asked).unwrap();
            assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(asked));
        }
        let line = BackupChange { what: "Mode".into(), path: None, before: Some("Ask".into()), after: None };
        let preview = BackupPreview { id: 7, sections: vec![BackupSection { title: "Firewall mode".into(), changes: vec![line] }], notes: vec!["note".into()] };
        let reply = ServerMessage::Reply { req: 4, result: Reply::BackupPreview(preview) };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &reply).unwrap();
        assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(reply));
    }

    #[test]
    fn traffic_by_place_survives_a_binary_frame() {
        use crate::message::Reply;
        use iris_core::{AppId, ByteCounts, PlaceUsage};
        let asked = ClientMessage::GetPlaceUsage { req: 4, from_ms: 1, to_ms: 2 };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &asked).unwrap();
        assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(asked));
        let line = |place: Option<&str>| PlaceUsage {
            place: place.map(String::from),
            app: AppId("c:/a.exe".into()),
            host: "a.example".into(),
            bytes: ByteCounts { sent: 1, recv: 2 },
        };
        let reply = ServerMessage::Reply { req: 4, result: Reply::PlaceUsage(vec![line(Some("Canada")), line(None)]) };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &reply).unwrap();
        assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(reply));
    }

    #[test]
    fn host_names_and_the_new_watchers_survive_a_binary_frame() {
        use crate::message::Reply;
        let asked = ClientMessage::HostNames { req: 4, asked: vec![(Some(iris_core::AppId::from_path("c:/a.exe")), "192.0.2.7".parse().unwrap()), (None, "::1".parse().unwrap())] };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &asked).unwrap();
        assert_eq!(read_frame::<_, ClientMessage>(&mut Cursor::new(buffer)).unwrap(), Some(asked));
        let named = ServerMessage::Reply { req: 4, result: Reply::HostNames(vec![Some("updates.example".into()), None]) };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &named).unwrap();
        assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(named));
        let settled = ServerMessage::Reply { req: 5, result: Reply::NotPending };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &settled).unwrap();
        assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(settled));
        for reason in [iris_core::WatchReason::DnsChanged, iris_core::WatchReason::ProxyChanged] {
            let alert = ServerMessage::Alert(iris_core::Alert {
                id: 1,
                at_ms: 0,
                kind: iris_core::AlertKind::Watch { reason, app: None, message: "m".into(), detail: None },
                acknowledged: false,
                triage: iris_core::AlertTriage::New,
            });
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &alert).unwrap();
            assert_eq!(read_frame::<_, ServerMessage>(&mut Cursor::new(buffer)).unwrap(), Some(alert));
        }
    }
}
