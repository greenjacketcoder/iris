#![cfg(all(windows, feature = "transport"))]

use iris_ipc::message::{ClientMessage, Reply, ServerMessage, PROTOCOL_VERSION};
use iris_ipc::transport::{connect, read_frame, split, write_frame};

#[tokio::test]
#[ignore = "requires the installed Iris Engine service and an active Windows desktop session"]
async fn live_engine_read_only() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        for _ in 0..3 {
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
        }
    }).await.expect("engine timed out");
}
