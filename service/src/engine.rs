use iris_ipc::ServerMessage;
use std::sync::Arc;
use tokio::sync::broadcast;

const EVENT_CAPACITY: usize = 512;

/// shared engine state. the fan-out channel every subscribed client reads ticks
/// and alerts from: the monitor publishes samples here, connected UIs subscribe.
/// cheap to clone (the sender is an `Arc` internally).
#[derive(Clone)]
pub struct Engine {
    // broadcast clones once per receiver. Share the immutable event, not a
    // fresh copy of the full connection tree for every tray and plugin.
    events: broadcast::Sender<Arc<ServerMessage>>,
    /// the host names the monitor learned from DNS, which clients can query
    #[cfg(has_platform)]
    pub dns: crate::platform::DnsMap,
}

impl Engine {
    pub fn new() -> Self {
        // a generous buffer so a briefly-busy client that falls behind drops old
        // ticks (Lagged) rather than stalling the publisher
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Engine {
            events,
            #[cfg(has_platform)]
            dns: crate::platform::new_map(),
        }
    }

    /// a receiver for a newly connected client
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<ServerMessage>> {
        self.events.subscribe()
    }

    /// publish a sample tick or alert to every subscriber. drops silently when
    /// nobody is listening.
    pub fn publish(&self, msg: ServerMessage) {
        if self.events.receiver_count() != 0 {
            let _ = self.events.send(Arc::new(msg));
        }
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}
