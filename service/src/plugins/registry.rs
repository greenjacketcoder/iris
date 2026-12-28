//! the in-service enrichment registry. holds the compiled-in enrichers, runs
//! them off the tick path, and caches results per target so a repeat lookup is
//! free. out-of-process plugins will later register here through a proxy that
//! implements the same [`Enricher`] trait, so this code will not need to know
//! whether an enricher is built in or a plugin.

use hashlink::LinkedHashMap;
use iris_core::{Annotation, AnnotationValue, EnrichTarget, Enricher, TargetKind};
use std::collections::hash_map::RandomState;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// annotations for an endpoint or app change rarely, so a generous TTL keeps
/// repeat lookups (a drawer reopened, the same host seen again) off the enrichers
const TTL: Duration = Duration::from_secs(3600);

/// cap the cache so a long-running engine on a host that talks to many distinct
/// endpoints does not accumulate one entry per remote ever seen; annotations are
/// cheap to recompute, so bounding memory beats unbounded retention
const MAX_CACHE: usize = 4096;
const MAX_SEEN: usize = 8192;
/// a stalled plugin takes seconds per target, so a client's request stops
/// asking the enrichers after this long and gets what is cached for the rest
const ANSWER_BUDGET: Duration = Duration::from_secs(1);
// A long pause can expire the whole cache. Bound cleanup under the lock;
// lookups already ignore stale entries that have not yet been removed.
const EXPIRY_BATCH: usize = 8;

// Nearby endpoints often have identical scope and country annotations.
// identical annotation sets share one Arc; a set seen once stays a plain Vec
enum Payload {
    Unique(Vec<Annotation>),
    Shared(Arc<[Annotation]>),
}

impl Payload {
    fn as_slice(&self) -> &[Annotation] {
        match self {
            Self::Unique(rows) => rows,
            Self::Shared(rows) => rows,
        }
    }

    fn share_if_equal(&mut self, annotations: &[Annotation]) -> Option<Self> {
        // Compare country before the usually identical scope. All fields,
        // including order, labels, links and severity, still have to match.
        let rows = self.as_slice();
        if rows.len() != annotations.len() || !rows.iter().rev().eq(annotations.iter().rev()) {
            return None;
        }
        let shared = match self {
            Self::Shared(rows) => Arc::clone(rows),
            Self::Unique(rows) => {
                let shared: Arc<[Annotation]> = std::mem::take(rows).into();
                *self = Self::Shared(Arc::clone(&shared));
                shared
            }
        };
        Some(Self::Shared(shared))
    }
}

struct Cached {
    annotations: Payload,
    at: Instant,
}

// Entries are ordered by resolution time, not by reads. Replacing a key
// moves it to the back, so all expired entries form one prefix.
type Cache = LinkedHashMap<EnrichTarget, Cached, RandomState>;

fn store(cache: &mut Cache, target: EnrichTarget, annotations: &[Annotation], now: Instant) {
    for _ in 0..EXPIRY_BATCH {
        if cache.front().is_none_or(|(_, c)| now.duration_since(c.at) < TTL) {
            break;
        }
        cache.pop_front();
    }
    // only one- and two-annotation replies are deduplicated, which bounds the
    // comparisons under the lock; empty ones need no allocation
    let shared = if (1..=2).contains(&annotations.len()) {
        cache
            .iter_mut()
            .rev()
            .take(8)
            .find_map(|(_, entry)| entry.annotations.share_if_equal(annotations))
    } else {
        None
    };
    let annotations = shared.unwrap_or_else(|| Payload::Unique(annotations.to_vec()));
    cache.insert(target, Cached { annotations, at: now });
    if cache.len() > MAX_CACHE {
        cache.pop_front();
    }
}

pub struct EnrichmentRegistry {
    enrichers: Vec<Box<dyn Enricher>>,
    cache: Mutex<Cache>,
    /// remote addresses this machine's connections have reached
    seen: Mutex<HashSet<IpAddr>>,
}

impl EnrichmentRegistry {
    pub fn new() -> Self {
        EnrichmentRegistry {
            enrichers: Vec::new(),
            cache: Mutex::new(Cache::with_hasher(RandomState::new())),
            seen: Mutex::default(),
        }
    }

    pub fn register(&mut self, enricher: Box<dyn Enricher>) {
        tracing::info!(enricher = enricher.id(), "enricher registered");
        self.enrichers.push(enricher);
    }

    /// the addresses not returned here before, so each is resolved and pushed
    /// once rather than every tick it stays connected
    pub fn unseen(&self, ips: impl IntoIterator<Item = IpAddr>) -> Vec<EnrichTarget> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let new = ips.into_iter().filter(|ip| seen.insert(*ip)).map(EnrichTarget::Endpoint).collect();
        // bound the set over a long session; a re-resolve after a clear is
        // usually a cache hit, so clearing is cheap
        if seen.len() > MAX_SEEN {
            seen.clear();
        }
        new
    }

    /// let [`Self::unseen`] return these again
    pub fn forget(&self, targets: &[EnrichTarget]) {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        for target in targets {
            if let EnrichTarget::Endpoint(ip) = target {
                seen.remove(ip);
            }
        }
    }

    fn has_seen(&self, target: &EnrichTarget) -> bool {
        matches!(target, EnrichTarget::Endpoint(ip)
            if self.seen.lock().unwrap_or_else(|e| e.into_inner()).contains(ip))
    }

    /// annotations for the targets a client asked about. the monitor offers each
    /// address once, so an expired entry has to be resolved here. only addresses
    /// the machine really reached are: a client must not pick what a plugin looks up.
    pub fn answer(&self, targets: &[EnrichTarget]) -> Vec<(EnrichTarget, Vec<Annotation>)> {
        let started = Instant::now();
        targets
            .iter()
            .filter_map(|t| {
                if started.elapsed() < ANSWER_BUDGET && self.has_seen(t) {
                    Some((t.clone(), self.resolve(t)))
                } else {
                    self.cached_for(std::slice::from_ref(t)).pop()
                }
            })
            .collect()
    }

    /// an address's country from the built-in local database. plugins are never
    /// asked, so this does no more than one lookup in memory
    pub fn country(&self, addr: IpAddr) -> Option<String> {
        let geo = self.enrichers.iter().find(|enricher| enricher.id() == super::builtin::GEO_ID)?;
        geo.enrich(&EnrichTarget::Endpoint(addr)).into_iter().find_map(|annotation| match annotation.value {
            AnnotationValue::Text(name) => Some(name),
            _ => None,
        })
    }

    /// return already-cached annotations for these targets, skipping any that are
    /// missing or stale.
    fn cached_for(&self, targets: &[EnrichTarget]) -> Vec<(EnrichTarget, Vec<Annotation>)> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        targets
            .iter()
            .filter_map(|t| {
                cache
                    .get(t)
                    .filter(|c| c.at.elapsed() < TTL)
                    .map(|c| (t.clone(), c.annotations.as_slice().to_vec()))
            })
            .collect()
    }

    /// run every enricher that handles this target's kind, cache the result, and
    /// return it. synchronous, so callers run it off the hot path. a fresh cache
    /// entry short-circuits the enrichers.
    pub fn resolve(&self, target: &EnrichTarget) -> Vec<Annotation> {
        if let Some(hit) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(target)
            .filter(|c| c.at.elapsed() < TTL)
        {
            return hit.annotations.as_slice().to_vec();
        }

        let kind = match target {
            EnrichTarget::Endpoint(_) => TargetKind::Endpoint,
            EnrichTarget::App(_) => TargetKind::App,
        };
        let mut annotations = Vec::new();
        for enricher in &self.enrichers {
            if enricher.targets().contains(&kind) {
                annotations.extend(enricher.enrich(target));
            }
        }

        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        store(&mut cache, target.clone(), &annotations, Instant::now());
        drop(cache);
        annotations
    }
}

impl Default for EnrichmentRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{AppId, Severity};

    fn key(index: usize) -> EnrichTarget {
        EnrichTarget::App(AppId(format!("test-{index}")))
    }

    fn sample() -> Vec<Annotation> {
        vec![Annotation::text("test", "example", "cached", Severity::Info)]
    }

    struct Sample;

    impl Enricher for Sample {
        fn id(&self) -> &str {
            "sample"
        }
        fn targets(&self) -> &[TargetKind] {
            &[TargetKind::Endpoint]
        }
        fn enrich(&self, _: &EnrichTarget) -> Vec<Annotation> {
            sample()
        }
    }

    fn ip(last: u8) -> IpAddr {
        [192, 0, 2, last].into()
    }

    #[test]
    fn an_expired_address_is_resolved_again_when_a_client_asks() {
        let mut registry = EnrichmentRegistry::new();
        registry.register(Box::new(Sample));
        // a PC that started within the last hour has no moment that long ago
        let Some(expired) = Instant::now().checked_sub(TTL) else { return };
        let targets = registry.unseen([ip(1), ip(2)]);
        store(&mut registry.cache.lock().unwrap(), targets[0].clone(), &sample(), expired);
        assert!(registry.cached_for(&targets).is_empty());
        // one at a time: on a stalled pc the first could use up the time for both
        for target in targets {
            assert_eq!(registry.answer(std::slice::from_ref(&target)), [(target, sample())]);
        }
    }

    #[test]
    fn a_stalled_plugin_does_not_hold_up_cached_answers() {
        struct Stalled;
        impl Enricher for Stalled {
            fn id(&self) -> &str {
                "stalled"
            }
            fn targets(&self) -> &[TargetKind] {
                &[TargetKind::Endpoint]
            }
            fn enrich(&self, _: &EnrichTarget) -> Vec<Annotation> {
                std::thread::sleep(ANSWER_BUDGET);
                sample()
            }
        }
        let mut registry = EnrichmentRegistry::new();
        registry.register(Box::new(Stalled));
        let targets = registry.unseen([ip(1), ip(2), ip(3)]);
        store(&mut registry.cache.lock().unwrap(), targets[2].clone(), &sample(), Instant::now());
        // the first uses up the time: the second is skipped, the third is cached
        assert_eq!(registry.answer(&targets), [(targets[0].clone(), sample()), (targets[2].clone(), sample())]);
    }

    #[test]
    fn a_client_cannot_have_an_address_looked_up_that_was_never_reached() {
        let mut registry = EnrichmentRegistry::new();
        registry.register(Box::new(Sample));
        let target = EnrichTarget::Endpoint(ip(1));
        assert!(registry.answer(&[target.clone(), key(1)]).is_empty());
        assert!(registry.cache.lock().unwrap().is_empty());
        registry.resolve(&target);
        assert_eq!(registry.answer(std::slice::from_ref(&target)), vec![(target, sample())]);
    }

    #[test]
    fn an_address_is_offered_once_until_it_is_forgotten() {
        let registry = EnrichmentRegistry::new();
        let first = registry.unseen([ip(1), ip(1), ip(2)]);
        assert_eq!(first, [EnrichTarget::Endpoint(ip(1)), EnrichTarget::Endpoint(ip(2))]);
        assert!(registry.unseen([ip(1), ip(2)]).is_empty());
        registry.forget(&first[..1]);
        assert_eq!(registry.unseen([ip(1), ip(2)]), first[..1]);
    }

    #[test]
    fn results_that_differ_only_in_severity_are_not_shared() {
        let registry = EnrichmentRegistry::new();
        let flagged = vec![Annotation::text("test", "example", "cached", Severity::Danger)];
        let rows = [(key(0), sample()), (key(1), sample()), (key(2), flagged)];
        for (target, annotations) in &rows {
            store(&mut registry.cache.lock().unwrap(), target.clone(), annotations, Instant::now());
        }
        assert_eq!(registry.cached_for(&[key(0), key(1), key(2)]), rows);
    }

    #[test]
    fn a_full_cache_evicts_in_resolution_order_not_read_order() {
        let registry = EnrichmentRegistry::new();
        // the last one reads the first again
        for index in (0..MAX_CACHE).chain([0]) {
            registry.resolve(&key(index));
        }
        registry.resolve(&key(MAX_CACHE));
        let cache = registry.cache.lock().unwrap();
        assert_eq!(cache.len(), MAX_CACHE);
        assert!(!cache.contains_key(&key(0)));
        assert!(cache.contains_key(&key(MAX_CACHE)));
    }
}
