#![cfg(all(windows, feature = "transport"))]

use iris_core::{HistoryEntry, HistoryKind, HistoryQuery};
use iris_ipc::message::{ClientMessage, Reply, ServerMessage, PROTOCOL_VERSION};
use iris_ipc::transport::{connect, read_frame, split, write_frame};

#[tokio::test]
#[ignore = "requires the installed Iris Engine service and an active Windows desktop session"]
async fn live_engine_read_only() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        for attempt in 0..3 {
            let (mut recv, mut send) = split(connect().await.unwrap());
            write_frame(&mut send, &ClientMessage::Hello { protocol: PROTOCOL_VERSION }).await.unwrap();
            let Some(ServerMessage::Welcome { protocol, engine_version }) =
                read_frame(&mut recv).await.unwrap() else { panic!("missing welcome") };
            assert_eq!(protocol, PROTOCOL_VERSION);
            println!("Engine {engine_version}");
            for (index, message) in [
                ClientMessage::Ping { req: 1 },
                ClientMessage::GetFirewallMode { req: 2 },
                ClientMessage::GetHealth { req: 3 },
            ].into_iter().enumerate() {
                write_frame(&mut send, &message).await.unwrap();
                match (index, read_frame(&mut recv).await.unwrap()) {
                    (0, Some(ServerMessage::Reply { req: 1, result: Reply::Pong })) => {}
                    (1, Some(ServerMessage::Reply { req: 2, result: Reply::FirewallMode(mode) })) => println!("{mode:?}"),
                    (2, Some(ServerMessage::Reply { req: 3, result: Reply::Health(health) })) => {
                        println!("{health:?}");
                        assert!(!health.history_in_memory);
                    }
                    _ => panic!("unexpected engine response"),
                }
            }
            if attempt == 0 {
                check_data(&mut recv, &mut send).await;
            }
        }
    }).await.expect("engine timed out");
}

async fn check_data(recv: &mut iris_ipc::transport::RecvHalf, send: &mut iris_ipc::transport::SendHalf) {
    let since = std::env::var("IRIS_DNS_SINCE_MS").ok().map(|s| s.parse().unwrap());
    let query = match since {
        Some(ms) => HistoryQuery {
            text: "www.example.".into(),
            kind: Some(HistoryKind::Dns),
            from_ms: Some(ms),
            to_ms: std::env::var("IRIS_DNS_BEFORE_MS").ok().map(|s| s.parse().unwrap()),
            limit: 20,
            ..Default::default()
        },
        None => HistoryQuery { limit: 10, ..Default::default() },
    };
    let (limit, before) = (query.limit, query.to_ms);
    for (index, message) in [
        ClientMessage::GetRetention { req: 4 },
        ClientMessage::GetDiagnostics { req: 5 },
        ClientMessage::ListFeeds { req: 6 },
        ClientMessage::LookupFeedsBatch {
            req: 7,
            queries: vec!["192.0.2.1".into(), "example.org".into(), "bad input".into()],
        },
        ClientMessage::SearchHistory { req: 8, query },
    ].into_iter().enumerate() {
        write_frame(send, &message).await.unwrap();
        let Some(ServerMessage::Reply { req, result }) = read_frame(recv).await.unwrap() else {
            panic!("missing reply");
        };
        assert_eq!(req, 4 + index as u64);
        match (req, result) {
            (4, Reply::Retention(r)) => assert_eq!(r, r.clamped()),
            (5, Reply::Diagnostics(d)) => {
                assert!(d.db_bytes > 0 && !d.rows.is_empty());
                assert!(!d.log_tail.is_empty() && !d.log_tail.starts_with("The engine log could not be read"));
                let profile = std::env::var("USERPROFILE").unwrap().to_lowercase();
                assert!(!d.log_tail.to_lowercase().contains(&profile));
            }
            (6, Reply::Feeds(state)) => println!("{} feeds", state.feeds.len()),
            (7, Reply::FeedLookups(results)) => {
                assert_eq!(results.len(), 3);
                assert!(results[0].is_ok() && results[1].is_ok() && results[2].is_err());
            }
            (8, Reply::History(page)) => {
                assert!(page.entries.len() <= limit as usize);
                assert!(page.entries.windows(2).all(|w| w[0].at_ms() >= w[1].at_ms()));
                if let Some(ms) = since {
                    assert!(page.entries.iter().all(|e| before.is_none_or(|end| e.at_ms() < end)));
                    for (host, exe) in [("www.example.com", "powershell.exe"), ("www.example.org", "node.exe")] {
                        assert!(page.entries.iter().any(|entry| matches!(entry,
                            HistoryEntry::Dns(row) if row.last_ms >= ms && row.host == host
                                && row.app.0.to_lowercase().ends_with(&format!("\\{exe}"))
                        )), "missing DNS attribution for {exe}");
                    }
                }
            }
            _ => panic!("unexpected reply for request {req}"),
        }
    }
}
