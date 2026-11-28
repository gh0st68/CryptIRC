//! Guest Chat admission, pacing and telemetry. Everything here is in memory,
//! bounded, and owned by the guest service: nothing is shared with account
//! auth, so guest traffic can never evict or reset a login rate-limit bucket.
//!
//! * `Limits`: operator-tunable values read once from the environment and
//!   clamped to safe ranges.
//! * `Admission`: layered slot accounting (global cap, per address bucket and
//!   per wider network prefix) so one address range cannot take every slot.
//! * `PrefixLimiter`: a bounded fixed-window limiter for guest connect attempts,
//!   prefix first, with per-prefix address tables so prefixes stay isolated.
//! * `UpstreamBudget`: the shared new-IRC-connection allowance, spent only at the
//!   dial boundary, with a bounded share per address and prefix.
//! * `Pacer`: one token bucket shared by every guest session (aggregate IRC
//!   egress from the web host), with a fair-share rule under contention.
//! * `Telemetry`: counters without any address or nickname.
use serde_json::json;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

/// Per-address-bucket cap (IPv4 address, IPv6 /64, or the shared "noip" key).
pub(crate) const MAX_PER_ADDRESS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Limits {
    /// Concurrent guest sessions on this host.
    pub(crate) max_sessions: usize,
    /// Concurrent sessions per IPv4 /24 or IPv6 /48.
    pub(crate) max_per_prefix: usize,
    /// A joined guest that sends nothing for this long is disconnected.
    pub(crate) idle: Duration,
    /// Aggregate channel lines all guests together may send upstream per minute.
    pub(crate) lines_per_minute: u32,
    /// Aggregate new upstream IRC connections per minute.
    pub(crate) connects_per_minute: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_sessions: 64,
            max_per_prefix: 8,
            idle: Duration::from_secs(30 * 60),
            lines_per_minute: 60,
            connects_per_minute: 12,
        }
    }
}

impl Limits {
    pub(crate) fn from_env() -> Self {
        Self::parse(|name| std::env::var(name).ok())
    }

    /// Unset or invalid values keep the default; valid values are clamped to a
    /// range that keeps every limit meaningful.
    pub(crate) fn parse(get: impl Fn(&str) -> Option<String>) -> Self {
        let d = Self::default();
        let num = |name: &str, default: u64, min: u64, max: u64| -> u64 {
            match get(name).map(|v| v.trim().parse::<u64>()) {
                None => default,
                Some(Ok(v)) => v.clamp(min, max),
                Some(Err(_)) => {
                    tracing::warn!("{name} is not a whole number; using {default}");
                    default
                }
            }
        };
        let max_sessions = num("CRYPTIRC_GUEST_MAX_SESSIONS", d.max_sessions as u64, 1, 256) as usize;
        Self {
            max_sessions,
            max_per_prefix: (num("CRYPTIRC_GUEST_MAX_PER_PREFIX", d.max_per_prefix as u64, 1, 64) as usize)
                .min(max_sessions),
            idle: Duration::from_secs(60 * num("CRYPTIRC_GUEST_IDLE_MINUTES", 30, 5, 120)),
            lines_per_minute: num("CRYPTIRC_GUEST_LINES_PER_MINUTE", d.lines_per_minute as u64, 1, 600) as u32,
            connects_per_minute: num("CRYPTIRC_GUEST_CONNECTS_PER_MINUTE", d.connects_per_minute as u64, 1, 120)
                as u32,
        }
    }
}

/// The wider network an address bucket belongs to: IPv4 /24, IPv6 /48. Keys
/// that are not addresses (the shared unresolved bucket) are their own prefix.
pub(crate) fn admission_prefix(key: &str) -> String {
    if let Some(v6) = key.strip_suffix("/64").and_then(|a| a.parse::<Ipv6Addr>().ok()) {
        let net = u128::from(v6) & (u128::MAX << 80);
        return format!("{}/48", Ipv6Addr::from(net));
    }
    if let Ok(v6) = key.parse::<Ipv6Addr>() {
        let net = u128::from(v6) & (u128::MAX << 80);
        return format!("{}/48", Ipv6Addr::from(net));
    }
    if let Ok(v4) = key.parse::<Ipv4Addr>() {
        let net = u32::from(v4) & (u32::MAX << 8);
        return format!("{}/24", Ipv4Addr::from(net));
    }
    key.to_owned()
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub(crate) enum Refusal {
    Capacity,
    Address,
    Prefix,
}

#[derive(Default)]
struct Slots {
    total: usize,
    address: HashMap<String, usize>,
    prefix: HashMap<String, usize>,
}

pub(crate) struct Admission {
    limits: Limits,
    slots: Mutex<Slots>,
}

/// A held guest slot; dropping it releases every layer.
pub(crate) struct Slot {
    admission: Arc<Admission>,
    pub(crate) key: String,
    prefix: String,
}

impl Admission {
    pub(crate) fn new(limits: Limits) -> Arc<Self> {
        Arc::new(Self { limits, slots: Mutex::new(Slots::default()) })
    }

    pub(crate) fn acquire(self: &Arc<Self>, key: &str) -> Result<Slot, Refusal> {
        let prefix = admission_prefix(key);
        let mut s = self.slots.lock().unwrap();
        if s.total >= self.limits.max_sessions {
            return Err(Refusal::Capacity);
        }
        if s.address.get(key).copied().unwrap_or(0) >= MAX_PER_ADDRESS {
            return Err(Refusal::Address);
        }
        if s.prefix.get(&prefix).copied().unwrap_or(0) >= self.limits.max_per_prefix {
            return Err(Refusal::Prefix);
        }
        s.total += 1;
        *s.address.entry(key.to_owned()).or_insert(0) += 1;
        *s.prefix.entry(prefix.clone()).or_insert(0) += 1;
        Ok(Slot { admission: self.clone(), key: key.to_owned(), prefix })
    }

    pub(crate) fn in_use(&self) -> usize {
        self.slots.lock().unwrap().total
    }
    pub(crate) fn limits(&self) -> Limits {
        self.limits
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut guard = self.admission.slots.lock().unwrap();
        let s = &mut *guard;
        s.total = s.total.saturating_sub(1);
        for (map, key) in [(&mut s.address, &self.key), (&mut s.prefix, &self.prefix)] {
            if let Some(n) = map.get_mut(key) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    map.remove(key);
                }
            }
        }
    }
}

/// Why a `PrefixLimiter` refused an attempt.
#[derive(Debug, PartialEq, Clone, Copy)]
pub(crate) enum Limited {
    /// The wider network (IPv4 /24, IPv6 /48) used its quota for this window.
    Prefix,
    /// This address bucket used its quota for this window.
    Address,
    /// Every prefix slot holds a live window; only new prefixes are refused.
    Table,
    /// The caller's own shared budget (e.g. the aggregate pacer) said no.
    Shared,
}

struct PrefixWindow {
    start: Instant,
    count: u32,
    /// Address buckets of this prefix only. Entries are created solely by
    /// admitted attempts, so a prefix never holds more than `per_prefix`.
    addresses: HashMap<String, u32>,
}

/// A bounded fixed-window limiter owned by Guest Chat, keyed by network prefix
/// first and address second.
///
/// * The prefix quota is checked before anything is stored, so attempts refused
///   for their prefix (e.g. rotating IPv6 /64s inside one /48) allocate nothing.
/// * Each prefix owns its own address table, bounded by its own quota: one
///   prefix can never fill a table other prefixes depend on.
/// * The prefix table is bounded; when every slot holds a live window, only
///   unseen prefixes are refused. Live windows are never evicted, since that
///   would reset someone's limit.
///
/// Total stored keys are at most `capacity * (1 + per_prefix)`.
pub(crate) struct PrefixLimiter {
    window: Duration,
    per_prefix: u32,
    per_address: u32,
    capacity: usize,
    table: Mutex<HashMap<String, PrefixWindow>>,
}

impl PrefixLimiter {
    pub(crate) fn new(window: Duration, per_prefix: u32, per_address: u32, capacity: usize) -> Self {
        let per_prefix = per_prefix.max(1);
        Self {
            window,
            per_prefix,
            per_address: per_address.clamp(1, per_prefix),
            capacity: capacity.max(1),
            table: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn check(&self, address: &str, now: Instant) -> Result<(), Limited> {
        self.admit(address, now, || true)
    }

    /// Admit one attempt for `address`. `shared` runs only when both quotas
    /// have room, and nothing is counted unless it also returns true.
    pub(crate) fn admit(
        &self,
        address: &str,
        now: Instant,
        shared: impl FnOnce() -> bool,
    ) -> Result<(), Limited> {
        let address: String = address.chars().take(64).collect();
        let prefix = admission_prefix(&address);
        let mut table = self.table.lock().unwrap();
        let window = self.window;
        let live = |w: &PrefixWindow| now.saturating_duration_since(w.start) < window;
        let mut fresh_prefix = false;
        match table.get(&prefix) {
            Some(w) if live(w) => {
                if w.count >= self.per_prefix {
                    return Err(Limited::Prefix);
                }
                if w.addresses.get(&address).copied().unwrap_or(0) >= self.per_address {
                    return Err(Limited::Address);
                }
            }
            Some(_) => fresh_prefix = true,
            None => {
                if table.len() >= self.capacity {
                    table.retain(|_, w| live(w));
                    if table.len() >= self.capacity {
                        return Err(Limited::Table);
                    }
                }
                fresh_prefix = true;
            }
        }
        if !shared() {
            return Err(Limited::Shared);
        }
        let w = table.entry(prefix).or_insert_with(|| PrefixWindow {
            start: now,
            count: 0,
            addresses: HashMap::new(),
        });
        if fresh_prefix {
            *w = PrefixWindow { start: now, count: 0, addresses: HashMap::new() };
        }
        w.count += 1;
        *w.addresses.entry(address).or_insert(0) += 1;
        Ok(())
    }

    /// (prefix entries, address entries) currently stored.
    #[cfg(test)]
    pub(crate) fn sizes(&self) -> (usize, usize) {
        let table = self.table.lock().unwrap();
        (table.len(), table.values().map(|w| w.addresses.len()).sum())
    }
}

/// The shared allowance for new upstream IRC connections. It is spent only at
/// the dial boundary (after a valid guest connect request), and each address
/// bucket and prefix may only spend a bounded share of it per minute.
pub(crate) struct UpstreamBudget {
    shares: PrefixLimiter,
    pacer: Pacer,
}

impl UpstreamBudget {
    pub(crate) fn new(connects_per_minute: u32) -> Self {
        let cpm = connects_per_minute.max(1);
        Self {
            // Default 12/min: a prefix may spend 3, an address 2.
            shares: PrefixLimiter::new(Duration::from_secs(60), (cpm / 4).max(2), (cpm / 6).max(1), 4096),
            pacer: Pacer::new(cpm, (cpm / 3).clamp(2, 10)),
        }
    }

    /// Spend one connection from `address`'s share and the shared pace. A refusal
    /// of either spends neither.
    pub(crate) fn take(&self, address: &str, now: Instant) -> Result<(), Limited> {
        self.shares.admit(address, now, || self.pacer.take(None, 1, now))
    }
}

/// One token bucket for all guest sessions. Under contention (less than half
/// the burst left) a session that sent within its fair share of the interval
/// waits, so a single busy guest cannot starve quieter ones.
pub(crate) struct Pacer {
    per_minute: u32,
    burst: f64,
    state: Mutex<(f64, Instant)>,
}

impl Pacer {
    pub(crate) fn new(per_minute: u32, burst: u32) -> Self {
        let burst = f64::from(burst.max(1));
        Self { per_minute: per_minute.max(1), burst, state: Mutex::new((burst, Instant::now())) }
    }

    /// The fair spacing per session when `active` sessions share the rate.
    pub(crate) fn fair_gap(&self, active: usize) -> Duration {
        Duration::from_secs(60).mul_f64(active.max(1) as f64 / f64::from(self.per_minute))
    }

    pub(crate) fn take(&self, last_sent: Option<Instant>, active: usize, now: Instant) -> bool {
        let mut s = self.state.lock().unwrap();
        let elapsed = now.saturating_duration_since(s.1).as_secs_f64();
        s.0 = (s.0 + elapsed * f64::from(self.per_minute) / 60.0).min(self.burst);
        s.1 = s.1.max(now);
        if s.0 < 1.0 {
            return false;
        }
        if s.0 < self.burst / 2.0
            && last_sent.is_some_and(|t| now.saturating_duration_since(t) < self.fair_gap(active))
        {
            return false;
        }
        s.0 -= 1.0;
        true
    }
}

/// Slot and pacing counters. No address, nickname or channel is recorded.
#[derive(Default)]
pub(crate) struct Telemetry {
    pub(crate) admitted: AtomicU64,
    pub(crate) refused_capacity: AtomicU64,
    pub(crate) refused_address: AtomicU64,
    pub(crate) refused_prefix: AtomicU64,
    pub(crate) refused_rate: AtomicU64,
    pub(crate) refused_upstream_rate: AtomicU64,
    pub(crate) refused_upstream_share: AtomicU64,
    pub(crate) refused_ambiguous: AtomicU64,
    pub(crate) lines_deferred: AtomicU64,
    pub(crate) ended_idle: AtomicU64,
    pub(crate) ended_nick: AtomicU64,
    last_warn: Mutex<Option<Instant>>,
}

impl Telemetry {
    pub(crate) fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn refusal(&self, why: Refusal) {
        Self::bump(match why {
            Refusal::Capacity => &self.refused_capacity,
            Refusal::Address => &self.refused_address,
            Refusal::Prefix => &self.refused_prefix,
        });
        if why == Refusal::Capacity {
            self.warn_once_per_minute("Guest Chat is at capacity; new guests are being refused");
        }
    }

    pub(crate) fn warn_once_per_minute(&self, message: &str) {
        let mut last = self.last_warn.lock().unwrap();
        if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
            *last = Some(Instant::now());
            tracing::warn!("{message}");
        }
    }

    pub(crate) fn snapshot(&self, admission: &Admission) -> serde_json::Value {
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let limits = admission.limits();
        json!({
            "in_use": admission.in_use(),
            "max_sessions": limits.max_sessions,
            "max_per_address": MAX_PER_ADDRESS,
            "max_per_prefix": limits.max_per_prefix,
            "idle_minutes": limits.idle.as_secs() / 60,
            "lines_per_minute": limits.lines_per_minute,
            "connects_per_minute": limits.connects_per_minute,
            "admitted": n(&self.admitted),
            "refused_capacity": n(&self.refused_capacity),
            "refused_address": n(&self.refused_address),
            "refused_prefix": n(&self.refused_prefix),
            "refused_rate": n(&self.refused_rate),
            "refused_upstream_rate": n(&self.refused_upstream_rate),
            "refused_upstream_share": n(&self.refused_upstream_share),
            "refused_ambiguous": n(&self.refused_ambiguous),
            "lines_deferred": n(&self.lines_deferred),
            "ended_idle": n(&self.ended_idle),
            "ended_nick": n(&self.ended_nick),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_default_and_clamp() {
        assert_eq!(Limits::parse(|_| None), Limits::default());
        let l = Limits::parse(|name| match name {
            "CRYPTIRC_GUEST_MAX_SESSIONS" => Some("4".into()),
            "CRYPTIRC_GUEST_MAX_PER_PREFIX" => Some("50".into()),
            "CRYPTIRC_GUEST_IDLE_MINUTES" => Some("1".into()),
            "CRYPTIRC_GUEST_LINES_PER_MINUTE" => Some("100000".into()),
            "CRYPTIRC_GUEST_CONNECTS_PER_MINUTE" => Some("not a number".into()),
            _ => None,
        });
        assert_eq!(l.max_sessions, 4);
        assert_eq!(l.max_per_prefix, 4, "a prefix never exceeds the global cap");
        assert_eq!(l.idle, Duration::from_secs(5 * 60));
        assert_eq!(l.lines_per_minute, 600);
        assert_eq!(l.connects_per_minute, Limits::default().connects_per_minute);
    }

    #[test]
    fn prefixes_group_ipv4_24_and_ipv6_48() {
        assert_eq!(admission_prefix("192.0.2.77"), "192.0.2.0/24");
        assert_eq!(admission_prefix("2001:db8:1:2::/64"), "2001:db8:1::/48");
        assert_eq!(admission_prefix("2001:db8:1:ffff::/64"), "2001:db8:1::/48");
        assert_eq!(admission_prefix("noip"), "noip");
    }

    #[test]
    fn layered_admission_keeps_room_for_other_networks_and_releases_on_drop() {
        let admission = Admission::new(Limits { max_sessions: 10, max_per_prefix: 4, ..Limits::default() });
        let mut held = Vec::new();
        for n in 0..MAX_PER_ADDRESS {
            held.push(admission.acquire("2001:db8:7:1::/64").unwrap_or_else(|_| panic!("slot {n}")));
        }
        assert_eq!(admission.acquire("2001:db8:7:1::/64").err(), Some(Refusal::Address));
        held.push(admission.acquire("2001:db8:7:2::/64").unwrap());
        assert_eq!(
            admission.acquire("2001:db8:7:3::/64").err(),
            Some(Refusal::Prefix),
            "rotating /64s inside one /48 shares the prefix cap"
        );
        // A different network still gets in.
        held.push(admission.acquire("198.51.100.4").unwrap());
        assert_eq!(admission.in_use(), 5);
        held.clear();
        assert_eq!(admission.in_use(), 0);
        assert!(admission.slots.lock().unwrap().address.is_empty());
        assert!(admission.slots.lock().unwrap().prefix.is_empty());
        let mut all = Vec::new();
        for n in 0..10 {
            all.push(admission.acquire(&format!("203.0.{n}.1")).unwrap());
        }
        assert_eq!(admission.acquire("192.0.2.1").err(), Some(Refusal::Capacity));
    }

    #[test]
    fn refused_prefix_attempts_allocate_no_address_entries() {
        let limiter = PrefixLimiter::new(Duration::from_secs(60), 4, 2, 16);
        let t0 = Instant::now();
        for n in 0..4 {
            assert_eq!(limiter.check(&format!("2001:db8:9:{n:x}::/64"), t0), Ok(()));
        }
        assert_eq!(limiter.sizes(), (1, 4));
        // Rotating /64s inside the same /48 is refused before anything is stored.
        for n in 4..1000 {
            assert_eq!(limiter.check(&format!("2001:db8:9:{n:x}::/64"), t0), Err(Limited::Prefix));
        }
        assert_eq!(limiter.sizes(), (1, 4), "refusals must not grow the table");
        // Address quota is checked before storing too.
        let l2 = PrefixLimiter::new(Duration::from_secs(60), 10, 2, 16);
        assert!(l2.check("192.0.2.1", t0).is_ok() && l2.check("192.0.2.1", t0).is_ok());
        assert_eq!(l2.check("192.0.2.1", t0), Err(Limited::Address));
        assert_eq!(l2.sizes(), (1, 1));
    }

    #[test]
    fn one_prefix_cannot_lock_out_other_prefixes() {
        let limiter = PrefixLimiter::new(Duration::from_secs(60), 30, 10, 8);
        let t0 = Instant::now();
        let admitted = (0..100_000u32)
            .filter(|n| limiter.check(&format!("2001:db8:5:{:x}::/64", n % 0x10000), t0).is_ok())
            .count();
        assert_eq!(admitted, 30, "one /48 gets its own quota only");
        // Every other network still gets its full, independent quota.
        for net in 0..7 {
            for _ in 0..10 {
                assert_eq!(limiter.check(&format!("198.51.{net}.9"), t0), Ok(()));
            }
        }
        let (prefixes, addresses) = limiter.sizes();
        assert!(prefixes <= 8 && addresses <= 8 * 30, "bounded: {prefixes} / {addresses}");
    }

    #[test]
    fn full_prefix_table_refuses_only_new_prefixes_and_prunes_expired() {
        let limiter = PrefixLimiter::new(Duration::from_secs(60), 3, 3, 2);
        let t0 = Instant::now();
        assert!(limiter.check("192.0.2.1", t0).is_ok());
        assert!(limiter.check("198.51.100.1", t0).is_ok());
        assert_eq!(limiter.check("203.0.113.1", t0), Err(Limited::Table));
        assert_eq!(limiter.sizes(), (2, 2));
        // Existing prefixes keep their window and remaining quota.
        assert!(limiter.check("192.0.2.2", t0).is_ok());
        assert!(limiter.check("192.0.2.3", t0).is_ok());
        assert_eq!(limiter.check("192.0.2.4", t0), Err(Limited::Prefix));
        // After the window expires, stale prefixes make room and quotas reset.
        let later = t0 + Duration::from_secs(61);
        assert!(limiter.check("203.0.113.1", later).is_ok());
        assert!(limiter.check("192.0.2.4", later).is_ok());
        assert_eq!(limiter.sizes(), (2, 2));
    }

    #[test]
    fn shared_refusal_counts_nothing() {
        let limiter = PrefixLimiter::new(Duration::from_secs(60), 1, 1, 4);
        let t0 = Instant::now();
        assert_eq!(limiter.admit("192.0.2.1", t0, || false), Err(Limited::Shared));
        assert_eq!(limiter.sizes(), (0, 0));
        assert_eq!(limiter.admit("192.0.2.1", t0, || true), Ok(()));
        let mut called = false;
        assert_eq!(
            limiter.admit("192.0.2.1", t0, || { called = true; true }),
            Err(Limited::Prefix)
        );
        assert!(!called, "the shared budget is not consulted when a quota is spent");
    }

    #[test]
    fn upstream_budget_bounds_each_share_and_spends_nothing_on_refusal() {
        let budget = UpstreamBudget::new(12);
        let t0 = Instant::now();
        // One address: 2 per minute; a second address in the same /24 adds 1 (prefix 3).
        assert_eq!(budget.take("192.0.2.1", t0), Ok(()));
        assert_eq!(budget.take("192.0.2.1", t0), Ok(()));
        assert_eq!(budget.take("192.0.2.1", t0), Err(Limited::Address));
        assert_eq!(budget.take("192.0.2.2", t0), Ok(()));
        assert_eq!(budget.take("192.0.2.3", t0), Err(Limited::Prefix));
        // The burst (4) still has one connection for another network: a single
        // source could not drain the shared allowance.
        assert_eq!(budget.take("198.51.100.1", t0), Ok(()));
        // Burst now spent: the shared pacer refuses, and the share is not charged.
        assert_eq!(budget.take("203.0.113.1", t0), Err(Limited::Shared));
        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(budget.take("203.0.113.1", t1), Ok(()), "refill reaches the refused source");
        assert_eq!(budget.take("203.0.113.1", t1 + Duration::from_secs(5)), Ok(()), "its share was intact");
    }

    #[test]
    fn admission_refusals_store_nothing() {
        let admission = Admission::new(Limits { max_sessions: 4, max_per_prefix: 2, ..Limits::default() });
        let _a = admission.acquire("2001:db8:1:1::/64").unwrap();
        let _b = admission.acquire("2001:db8:1:2::/64").unwrap();
        for n in 3..500 {
            assert_eq!(admission.acquire(&format!("2001:db8:1:{n:x}::/64")).err(), Some(Refusal::Prefix));
        }
        let s = admission.slots.lock().unwrap();
        assert_eq!((s.total, s.address.len(), s.prefix.len()), (2, 2, 1));
    }

    #[test]
    fn aggregate_pacer_limits_total_rate_and_shares_under_contention() {
        let pacer = Pacer::new(60, 6);
        let t0 = Instant::now();
        // The burst is shared by everyone.
        // Use first sends from independent sessions to measure the shared bucket,
        // not the separate per-session fairness rule.
        let sent = (0..20).filter(|_| pacer.take(None, 20, t0)).count();
        assert_eq!(sent, 6, "all sessions share one burst");
        // Refill is the configured rate: one per second at 60/minute.
        let t1 = t0 + Duration::from_secs(1);
        assert!(pacer.take(None, 10, t1));
        assert!(!pacer.take(None, 10, t1));
        // Under contention a guest that just sent waits its fair share while a
        // quiet guest is served.
        let t2 = t1 + Duration::from_secs(2);
        assert!(!pacer.take(Some(t1 + Duration::from_millis(1500)), 10, t2));
        assert!(pacer.take(None, 10, t2));
        assert_eq!(pacer.fair_gap(10), Duration::from_secs(10));
    }

    #[test]
    fn telemetry_snapshot_has_counts_only() {
        let admission = Admission::new(Limits::default());
        let telemetry = Telemetry::default();
        let _slot = admission.acquire("192.0.2.1").unwrap();
        telemetry.refusal(Refusal::Prefix);
        let snap = telemetry.snapshot(&admission);
        assert_eq!(snap["in_use"], 1);
        assert_eq!(snap["refused_prefix"], 1);
        assert!(!snap.to_string().contains("192.0.2"));
    }
}
