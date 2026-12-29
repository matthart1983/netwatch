//! Traffic counted over time, for the Stats tab's ranges.
//!
//! The other collectors keep rates for ten minutes, totals since boot, and the
//! last few thousand packets; none can say what the last hour held. This keeps
//! counts in time buckets: five-second ones for the ranges up to 15 minutes,
//! one-minute ones up to a day, and one total for the session. Each length
//! keeps enough to compare a range with the one before it, except a day.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::app::StatsRange;
use crate::collectors::packets::CapturedPacket;
use crate::collectors::process_bandwidth::ProcessBandwidth;
use crate::collectors::tcp_info::{FlowKey, FlowMap};
use crate::collectors::traffic::InterfaceTraffic;

const FINE: Duration = Duration::from_secs(5);
/// An hour and the bucket being filled, for an hour's graph.
const FINE_KEPT: usize = 721;
const COARSE: Duration = Duration::from_secs(60);
/// A day and the bucket being filled.
const COARSE_KEPT: usize = 1_441;
/// Names a bucket keeps in each breakdown; the smallest go under [`REST`]. It
/// bounds a day of buckets to a few megabytes on a host with many peers.
const NAMES_KEPT: usize = 16;
/// The same for the session's one total.
const SESSION_NAMES_KEPT: usize = 1_024;
/// What the names a bucket had no room for are counted under.
pub const REST: &str = "";

/// Bytes by name.
pub type Shares = HashMap<String, u64>;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Counts {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub packets: u64,
    pub dns_lookups: u64,
    pub dns_failed: u64,
    pub retransmits: u64,
    pub protocols: Shares,
    pub processes: Shares,
    pub remotes: Shares,
    /// Captured packets that left the ring before they were counted. The
    /// breakdowns are of the ones that were.
    pub uncounted: u64,
}

impl Counts {
    fn add(&mut self, other: &Counts, names: usize) {
        self.rx_bytes += other.rx_bytes;
        self.tx_bytes += other.tx_bytes;
        self.packets += other.packets;
        self.dns_lookups += other.dns_lookups;
        self.dns_failed += other.dns_failed;
        self.retransmits += other.retransmits;
        self.uncounted += other.uncounted;
        for (into, from) in [
            (&mut self.protocols, &other.protocols),
            (&mut self.processes, &other.processes),
            (&mut self.remotes, &other.remotes),
        ] {
            for (name, bytes) in from {
                match into.get_mut(name) {
                    Some(b) => *b += bytes,
                    None => {
                        into.insert(name.clone(), *bytes);
                    }
                }
            }
            // Trimmed at twice the size, so a busy bucket does not sort on
            // every tick.
            if into.len() > 2 * names {
                keep_largest(into, names);
            }
        }
    }
}

fn keep_largest(shares: &mut Shares, names: usize) {
    // A new map, because a drained one keeps the room it had: a bucket that
    // saw thousands of names in a tick would hold it for as long as it is kept.
    let mut ranked: Vec<(String, u64)> = std::mem::take(shares).into_iter().collect();
    ranked.sort_by(|a, b| {
        (b.0 != REST)
            .cmp(&(a.0 != REST))
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    let rest: u64 = ranked.iter().skip(names).map(|r| r.1).sum();
    ranked.truncate(names);
    shares.extend(ranked);
    if rest > 0 {
        *shares.entry(REST.to_string()).or_default() += rest;
    }
}

/// Buckets of one length, numbered from the session's start.
struct Tier {
    len: Duration,
    kept: usize,
    buckets: VecDeque<(u64, Counts)>,
}

impl Tier {
    fn new(len: Duration, kept: usize) -> Self {
        Self {
            len,
            kept,
            buckets: VecDeque::new(),
        }
    }

    fn index(&self, since: Duration) -> u64 {
        (since.as_nanos() / self.len.as_nanos()) as u64
    }

    fn add(&mut self, since: Duration, counts: &Counts) {
        let index = self.index(since);
        if self.buckets.back().is_none_or(|b| b.0 != index) {
            if let Some((_, done)) = self.buckets.back_mut() {
                for shares in [&mut done.protocols, &mut done.processes, &mut done.remotes] {
                    keep_largest(shares, NAMES_KEPT);
                }
            }
            self.buckets.push_back((index, Counts::default()));
        }
        self.buckets
            .back_mut()
            .expect("a bucket was just pushed")
            .1
            .add(counts, NAMES_KEPT);
        while self
            .buckets
            .front()
            .is_some_and(|b| b.0 + self.kept as u64 <= index)
        {
            self.buckets.pop_front();
        }
    }

    /// The buckets numbered `from..to`, added up.
    fn sum(&self, from: u64, to: u64) -> Counts {
        let mut total = Counts::default();
        for (_, counts) in self.buckets.iter().filter(|b| b.0 >= from && b.0 < to) {
            total.add(counts, SESSION_NAMES_KEPT);
        }
        total
    }
}

/// What a range held.
pub struct Window {
    pub now: Counts,
    /// The same length of time before it, when all of it was watched.
    pub before: Option<Counts>,
    /// How much of the range has been watched.
    pub covered: Duration,
}

/// How long a range is. The session has no fixed length.
pub fn span(range: StatsRange) -> Option<Duration> {
    let secs = match range {
        StatsRange::Min1 => 60,
        StatsRange::Min5 => 300,
        StatsRange::Min15 => 900,
        StatsRange::Hour1 => 3_600,
        StatsRange::Hour24 => 86_400,
        StatsRange::Session => return None,
    };
    Some(Duration::from_secs(secs))
}

pub struct RangeStats {
    start: Instant,
    fine: Tier,
    coarse: Tier,
    session: Counts,
    // What was last seen of each running total.
    last: Option<Instant>,
    interfaces: HashMap<String, (u64, u64, u64)>,
    packet_id: Option<u64>,
    flows: Option<(Instant, HashMap<FlowKey, u32>)>,
    /// Whether anything has measured retransmits.
    pub retransmits_measured: bool,
}

/// What a tick can see. `flows` is the kernel's TCP state and when it was
/// read.
pub struct Observed<'a> {
    pub interfaces: &'a [&'a InterfaceTraffic],
    pub processes: &'a [ProcessBandwidth],
    pub packets: &'a [CapturedPacket],
    pub flows: (&'a FlowMap, Option<Instant>),
    /// Whether an address is this machine's.
    pub is_local: &'a dyn Fn(&str) -> bool,
}

impl RangeStats {
    pub fn new(start: Instant) -> Self {
        Self {
            start,
            fine: Tier::new(FINE, FINE_KEPT),
            coarse: Tier::new(COARSE, COARSE_KEPT),
            session: Counts::default(),
            last: None,
            interfaces: HashMap::new(),
            packet_id: None,
            flows: None,
            retransmits_measured: false,
        }
    }

    /// Count what has happened since the last call.
    pub fn observe(&mut self, now: Instant, seen: &Observed) {
        let mut c = Counts::default();
        for i in seen.interfaces {
            let total = (
                i.rx_bytes_total,
                i.tx_bytes_total,
                i.rx_packets + i.tx_packets,
            );
            // The first sight of an interface is its total since boot.
            if let Some(prev) = self.interfaces.insert(i.name.clone(), total) {
                // A counter that went back was reset with its interface.
                c.rx_bytes += total.0.saturating_sub(prev.0);
                c.tx_bytes += total.1.saturating_sub(prev.1);
                c.packets += total.2.saturating_sub(prev.2);
            }
        }
        let elapsed = self
            .last
            .map_or(0.0, |at| now.saturating_duration_since(at).as_secs_f64());
        for p in seen.processes {
            let bytes = ((p.rx_rate + p.tx_rate) * elapsed) as u64;
            if bytes > 0 {
                *c.processes.entry(p.process_name.clone()).or_default() += bytes;
            }
        }
        self.count_packets(seen, &mut c);
        self.count_retransmits(seen.flows, &mut c);

        let since = now.saturating_duration_since(self.start);
        self.fine.add(since, &c);
        self.coarse.add(since, &c);
        self.session.add(&c, SESSION_NAMES_KEPT);
        self.last = Some(now);
    }

    fn count_packets(&mut self, seen: &Observed, c: &mut Counts) {
        let Some(newest) = seen.packets.last().map(|p| p.id) else {
            return;
        };
        let last = match self.packet_id {
            // Cleared, or a new capture that counts from the start.
            Some(id) if id > newest => 0,
            Some(id) => id,
            None => seen.packets[0].id.saturating_sub(1),
        };
        self.packet_id = Some(newest);
        let first_new = seen.packets.partition_point(|p| p.id <= last);
        let new = &seen.packets[first_new..];
        c.uncounted += (newest - last).saturating_sub(new.len() as u64);
        let mut protocols: HashMap<&str, u64> = HashMap::new();
        let mut remotes: HashMap<&str, u64> = HashMap::new();
        for p in new {
            let bytes = u64::from(p.length);
            *protocols.entry(protocol_name(&p.protocol)).or_default() += bytes;
            let remote = if (seen.is_local)(&p.dst_ip) {
                &p.src_ip
            } else {
                &p.dst_ip
            };
            if !remote.is_empty() {
                *remotes.entry(remote).or_default() += bytes;
            }
            if p.protocol == "DNS" {
                c.dns_lookups += u64::from(p.dst_port == Some(53));
                c.dns_failed += u64::from(p.src_port == Some(53) && dns_failure(&p.info));
            }
        }
        let owned = |m: HashMap<&str, u64>| m.into_iter().map(|(k, v)| (k.into(), v)).collect();
        c.protocols = owned(protocols);
        c.remotes = owned(remotes);
    }

    fn count_retransmits(&mut self, (flows, at): (&FlowMap, Option<Instant>), c: &mut Counts) {
        let Some(at) = at else { return };
        if self.flows.as_ref().is_some_and(|f| f.0 == at) {
            return;
        }
        let totals: HashMap<FlowKey, u32> = flows
            .iter()
            .filter_map(|(k, info)| Some((k.clone(), info.total_retrans?)))
            .collect();
        self.retransmits_measured |= !totals.is_empty();
        if let Some((_, prev)) = &self.flows {
            for (key, total) in &totals {
                // A socket not in the last read opened since, so all of its
                // count is new.
                let before = prev.get(key).copied().unwrap_or(0);
                c.retransmits += u64::from(total.saturating_sub(before));
            }
        }
        self.flows = Some((at, totals));
    }

    fn tier(&self, range: StatsRange) -> &Tier {
        match range {
            StatsRange::Min1 | StatsRange::Min5 | StatsRange::Min15 => &self.fine,
            _ => &self.coarse,
        }
    }

    pub fn window(&self, range: StatsRange, now: Instant) -> Window {
        let watched = now.saturating_duration_since(self.start);
        let Some(span) = span(range) else {
            return Window {
                now: self.session.clone(),
                before: None,
                covered: watched,
            };
        };
        let tier = self.tier(range);
        let n = (span.as_nanos() / tier.len.as_nanos()) as u64;
        // Whole buckets, and the one being filled.
        let end = tier.index(watched) + 1;
        let from = end.saturating_sub(n);
        let kept = 2 * n < tier.kept as u64;
        Window {
            now: tier.sum(from, end),
            before: (kept && end >= 2 * n).then(|| tier.sum(from - n, from)),
            covered: watched.min(span),
        }
    }

    /// When the last bucket [`RangeStats::rates`] returns was full.
    pub fn rates_end(&self, over: Duration, now: Instant) -> Instant {
        let tier = if over <= self.fine.len * (FINE_KEPT as u32 - 1) {
            &self.fine
        } else {
            &self.coarse
        };
        let end = tier.index(now.saturating_duration_since(self.start));
        self.start + tier.len * end as u32
    }

    /// Received and sent bytes a second, a sample a bucket, over the last
    /// `over`, and how many seconds a sample stands for.
    pub fn rates(&self, over: Duration, now: Instant) -> (Vec<u64>, Vec<u64>, u64) {
        let tier = if over <= self.fine.len * (FINE_KEPT as u32 - 1) {
            &self.fine
        } else {
            &self.coarse
        };
        let secs = tier.len.as_secs();
        // The bucket being filled would read as a drop.
        let end = tier.index(now.saturating_duration_since(self.start));
        let from = end.saturating_sub(over.as_secs().div_ceil(secs));
        let mut rx = vec![0; (end - from) as usize];
        let mut tx = rx.clone();
        for (i, c) in tier.buckets.iter().filter(|b| b.0 >= from && b.0 < end) {
            rx[(i - from) as usize] = c.rx_bytes / secs;
            tx[(i - from) as usize] = c.tx_bytes / secs;
        }
        (rx, tx, secs)
    }
}

/// The name a packet's protocol is counted under: the packet's own label,
/// `HTTPS`, `QUIC`, `SSH`, which is what the Packets tab calls it.
fn protocol_name(p: &str) -> &str {
    match p {
        "ICMPv6" => "ICMP",
        "" => "other",
        p => p,
    }
}

fn dns_failure(info: &str) -> bool {
    let info = info.to_lowercase();
    ["nxdomain", "server failure", "servfail", "refused"]
        .iter()
        .any(|code| info.contains(code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::tcp_info::TcpInfo;

    fn shares(items: &[(&str, u64)]) -> Shares {
        items.iter().map(|(n, b)| (n.to_string(), *b)).collect()
    }

    fn counts(rx: u64) -> Counts {
        Counts {
            rx_bytes: rx,
            protocols: shares(&[("HTTPS", rx)]),
            ..Default::default()
        }
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// One count a second for `n` seconds.
    fn filled(n: u64) -> (RangeStats, Instant) {
        let start = Instant::now();
        let mut s = RangeStats::new(start);
        for i in 0..n {
            for tier in [&mut s.fine, &mut s.coarse] {
                tier.add(secs(i), &counts(1));
            }
            s.session.add(&counts(1), SESSION_NAMES_KEPT);
        }
        (s, start + secs(n - 1))
    }

    /// A range counts its own time and is compared only with a time before it
    /// that was watched from end to end.
    #[test]
    fn a_range_counts_its_own_time() {
        let (s, now) = filled(700);
        let w = s.window(StatsRange::Min1, now);
        assert_eq!(w.now.rx_bytes, 60);
        assert_eq!(w.now.protocols, shares(&[("HTTPS", 60)]));
        assert_eq!(w.before.unwrap().rx_bytes, 60);
        assert_eq!(
            s.window(StatsRange::Min5, now).before.unwrap().rx_bytes,
            300
        );
        let quarter = s.window(StatsRange::Min15, now);
        assert_eq!((quarter.now.rx_bytes, quarter.covered), (700, secs(699)));
        assert!(quarter.before.is_none());
        let session = s.window(StatsRange::Session, now);
        assert_eq!(session.now.rx_bytes, 700);
        assert!(session.before.is_none());
    }

    #[test]
    fn an_hour_is_compared_with_the_hour_before_and_a_day_is_not() {
        let (s, now) = filled(2 * 3_600 + 60);
        let hour = s.window(StatsRange::Hour1, now);
        assert_eq!(hour.now.rx_bytes, 3_600);
        assert_eq!(hour.before.unwrap().rx_bytes, 3_600);
        assert!(s.window(StatsRange::Hour24, now).before.is_none());
        assert!(s.fine.buckets.len() <= FINE_KEPT);
        // The last bucket is still filling, so it is not drawn.
        let (rx, _, each) = s.rates(secs(60), now);
        assert_eq!((rx, each), (vec![1; 12], 5));
        assert_eq!(s.rates(secs(7_200), now).2, 60);
    }

    #[test]
    fn a_bucket_keeps_its_largest_names_and_the_total() {
        let mut many = Counts::default();
        for i in 0..100u64 {
            many.remotes.insert(format!("203.0.113.{i}"), i + 1);
        }
        let mut tier = Tier::new(FINE, FINE_KEPT);
        tier.add(secs(0), &many);
        tier.add(secs(5), &Counts::default());
        let kept = &tier.buckets[0].1.remotes;
        assert_eq!(kept.len(), NAMES_KEPT + 1);
        assert_eq!(kept["203.0.113.99"], 100);
        assert_eq!(kept.values().sum::<u64>(), 5_050);
    }

    /// A flood from thousands of addresses filled an hour of buckets with
    /// tables that had room for all of them, and 16 names in each.
    #[test]
    fn a_bucket_gives_back_the_room_of_the_names_it_drops() {
        let mut tier = Tier::new(FINE, FINE_KEPT);
        for bucket in 0..3 {
            let mut c = counts(1);
            c.remotes = (0..5_000).map(|i| (format!("peer {i}"), i)).collect();
            tier.add(FINE * bucket, &c);
        }
        for (_, held) in &tier.buckets {
            assert!(held.remotes.len() <= NAMES_KEPT + 1);
            assert!(
                held.remotes.capacity() <= 4 * NAMES_KEPT,
                "{} names, room for {}",
                held.remotes.len(),
                held.remotes.capacity()
            );
        }
    }

    /// Running totals count from the first look, and a socket that opens
    /// between looks counts from nothing.
    #[test]
    fn totals_count_from_the_first_look() {
        let start = Instant::now();
        let mut s = RangeStats::new(start);
        let iface = |rx| InterfaceTraffic {
            name: "eth0".into(),
            rx_rate: 0.0,
            tx_rate: 0.0,
            rx_bytes_total: rx,
            tx_bytes_total: 0,
            rx_packets: rx / 100,
            tx_packets: 0,
            rx_errors: 0,
            tx_errors: 0,
            rx_drops: 0,
            tx_drops: 0,
            signal_dbm: None,
            tx_retries: None,
            rx_history: Default::default(),
            tx_history: Default::default(),
            sample_times: Default::default(),
        };
        let flow = |port: u16, n| {
            (
                ("10.0.0.2:5000".to_string(), format!("203.0.113.5:{port}")),
                TcpInfo {
                    total_retrans: Some(n),
                    ..Default::default()
                },
            )
        };
        let look = |s: &mut RangeStats, at: u64, rx, flows: FlowMap| {
            let iface = iface(rx);
            s.observe(
                start + secs(at),
                &Observed {
                    interfaces: &[&iface],
                    processes: &[],
                    packets: &[],
                    flows: (&flows, Some(start + secs(at))),
                    is_local: &|_| false,
                },
            );
        };
        look(&mut s, 0, 9_000, [flow(443, 7)].into());
        look(&mut s, 1, 9_500, [flow(443, 9), flow(80, 3)].into());
        // Reset with its interface.
        look(&mut s, 2, 100, [flow(80, 3)].into());
        let c = &s.session;
        assert_eq!((c.rx_bytes, c.packets, c.retransmits), (500, 5, 5));
        assert!(s.retransmits_measured);
    }

    #[test]
    fn a_failed_lookup_is_an_answer_that_says_so() {
        assert!(dns_failure("DNS response NXDOMAIN"));
        assert!(!dns_failure("DNS query example.com"));
    }
}
