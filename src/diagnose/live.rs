//! Bridging live collectors to [`Observations`].
//!
//! The detectors take a plain data struct, not the `App`, so they can be
//! tested against any scenario without a running capture. This module is the
//! one place that knows how to fill that struct from what netwatch actually
//! measures — and the one place that has to be honest about what it *can't*
//! measure yet. Where an input is missing, the field stays `None` and the
//! corresponding check reports as "not run" rather than silently counting as
//! evidence.
//!
//! It also holds the small amount of cross-tick state the detectors are
//! deliberately without: how long a socket has held its verdict, what the
//! interface counters were last tick, and the previous trace to each target.

use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::time::Instant;

use super::baseline::{BaselineStore, NetworkFingerprint};
use super::detectors::{
    classify_socket, DnsCross, DnsObs, GatewayObs, HopObs, IfaceObs, NatObs, Observations,
    ObservedConfig, PathObs, SocketObs, SocketVerdict, Thresholds,
};
use crate::app::App;
use crate::collectors::connections::Connection;
use crate::collectors::tcp_info::{endpoint_scope, normalize_endpoint};
use crate::collectors::traceroute::{TracerouteResult, TracerouteStatus};
use crate::collectors::traffic::InterfaceTraffic;
use crate::platform::InterfaceInfo;

/// Metrics fed to the baseline store every tick, each paired with the rule
/// that consumes it.
///
/// The pairing is asserted in a test. Learning a baseline nobody reads is
/// invisible dead weight — it costs a write to `baselines.json` every tick and
/// buys nothing — and a metric baselined under one name but verified under
/// another is worse, because the rule silently never fires.
pub const BASELINED_METRICS: &[(&str, &str)] = &[
    ("dns.rtt_p50", "dns.slow_resolver"),
    ("gateway.rtt", "gateway.rtt_spike"),
    ("path.rtt", "path.rtt_spike"),
    ("target.resolve_ms", "target.slow_stage"),
    ("target.connect_ms", "target.slow_stage"),
    ("target.tls_ms", "target.slow_stage"),
    ("target.ttfb_ms", "target.slow_stage"),
];

/// Negotiated wired link rate from `/sys/class/net/<iface>/speed` (Mb/s).
/// `None` off Linux, for unknown (-1) or absent speeds.
fn link_rate_bps(iface: &str) -> Option<f64> {
    if iface.contains('/') || iface.contains("..") {
        return None;
    }
    let text = std::fs::read_to_string(format!("/sys/class/net/{iface}/speed")).ok()?;
    parse_link_speed(&text)
}

fn parse_link_speed(text: &str) -> Option<f64> {
    let mbps: i64 = text.trim().parse().ok()?;
    (mbps > 0).then_some(mbps as f64 * 1_000_000.0)
}

/// Frames a radio has to send in the retry window before its retry share
/// says anything. An idle link sends a few management frames a minute, and
/// no retries out of no frames is not 0%.
pub(super) const WIFI_MIN_FRAMES: u64 = 1_000;

/// Retries as a percentage of the frames sent over the same window, or
/// `None` under [`WIFI_MIN_FRAMES`].
fn retry_share(d_retries: u64, d_packets: u64) -> Option<f64> {
    (d_packets >= WIFI_MIN_FRAMES).then_some(d_retries as f64 * 100.0 / d_packets as f64)
}

/// One probe result destined for the baseline store.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    pub subject: String,
    pub metric: &'static str,
    pub value: f64,
    /// When the probe completed, as unix seconds. Baselines smooth over time,
    /// so this is the probe's time, not the tick that noticed it.
    pub at: f64,
}

impl Reading {
    pub fn new(subject: impl Into<String>, metric: &'static str, value: f64, at: f64) -> Self {
        Self {
            subject: subject.into(),
            metric,
            value,
            at,
        }
    }
}

/// Wall-clock unix seconds for a monotonic instant in the recent past.
fn unix_secs(at: Instant) -> f64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    now - at.elapsed().as_secs_f64()
}

#[derive(Default)]
pub struct LiveSampler {
    kernel: super::kernel::Collector,
    egress_tracker: super::egress::Tracker,
    interface_sample: Option<(Instant, IfaceObs)>,
    network: Option<NetworkFingerprint>,
    pub completed: super::engine::ObservationTimes,
    path_samples: HashMap<String, (Instant, PathObs)>,
    /// Socket key → (verdict, when it started). A verdict has to persist
    /// before it becomes an issue, and only this map knows for how long.
    learned_samples: HashMap<String, Instant>,
    verdict_since: HashMap<String, (SocketVerdict, Instant)>,
    retrans_history: HashMap<String, RetransWindow>,
    /// Interface name → the last 60 seconds of (errors, drops) deltas. Rules
    /// fire on the rate over that window, not on a lifetime counter (a NIC
    /// that logged 40 errors during boot last month is not a live fault) and
    /// not on a single tick's delta, which reported as "/min" is off by 60.
    iface_history: HashMap<String, IfaceCounters>,
    packet_history: HashMap<String, IfaceCounters>,
    /// Target → the last trace we saw, for the path diff.
    prev_path: HashMap<String, Vec<HopObs>>,
    /// Interface name → the last minute of (tx retries, tx packets) deltas,
    /// for the wifi retry rate. Same shape as `iface_history`.
    wifi_history: HashMap<String, IfaceCounters>,
    /// The last idle-vs-loaded test: when it finished, idle rtt, loaded rtt.
    pub load_test: Option<(Instant, f64, f64)>,
}

/// How long a load test result stands in for a live measurement.
pub const LOAD_TEST_VALID_SECS: u64 = 30 * 60;

/// Counter samples timestamped by the collector, independent of UI tick rate.
#[derive(Debug)]
struct IfaceCounters {
    last: (u64, u64),
    last_at: Instant,
    started_at: Instant,
    window: std::collections::VecDeque<(Instant, u64, u64)>,
}
impl IfaceCounters {
    fn new(errors: u64, drops: u64) -> Self {
        Self {
            last: (errors, drops),
            last_at: Instant::now(),
            started_at: Instant::now(),
            window: Default::default(),
        }
    }
    fn observe(&mut self, at: Instant, errors: u64, drops: u64) -> (u64, u64) {
        if at < self.last_at
            || errors < self.last.0
            || drops < self.last.1
            || at.saturating_duration_since(self.last_at).as_secs() > 15
        {
            self.window.clear();
            self.started_at = at;
            self.last = (errors, drops);
        }
        let delta = (
            errors.saturating_sub(self.last.0),
            drops.saturating_sub(self.last.1),
        );
        self.last = (errors, drops);
        self.last_at = at;
        self.window.push_back((at, delta.0, delta.1));
        while self
            .window
            .front()
            .is_some_and(|(old, _, _)| at.saturating_duration_since(*old).as_secs() >= 60)
        {
            self.window.pop_front();
        }
        self.window
            .iter()
            .fold((0, 0), |(e, d), (_, de, dd)| (e + de, d + dd))
    }
}

impl LiveSampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Identity of the network we are currently on. Baselines are scoped to
    /// this, so moving networks can't make every rule fire at once.
    pub fn fingerprint(app: &App) -> NetworkFingerprint {
        let cfg = &app.config_collector.config;
        let subnet = app
            .interface_info
            .iter()
            .find(|i| i.name == app.capture_interface)
            .and_then(|i| i.ipv4.clone())
            .map(|ip| subnet_of(&ip));
        // Tunnels that are up are part of this network's identity: they
        // change the route and the resolver a target reaches, so a baseline
        // or a pending verification from before they came up describes
        // something else.
        let vpn: Vec<String> = app
            .interface_info
            .iter()
            .filter(|i| i.is_up && super::targets::is_vpn_iface(&i.name))
            .map(|i| i.name.clone())
            .collect();
        NetworkFingerprint::new(
            app.capture_interface.clone(),
            cfg.gateway.clone(),
            cfg.dns_servers.clone(),
            subnet,
        )
        .with_vpn(vpn)
    }

    /// This tick's raw readings as `(subject, metric, value)`, ready to feed
    /// the baseline store.
    ///
    /// Returned rather than written directly so the caller owns the borrow of
    /// the store, and so the set of baselined metrics is inspectable — a
    /// metric learned under one name and verified under another would be a
    /// silent dead end, and [`BASELINED_METRICS`] is asserted against the rules.
    pub fn readings(&mut self, app: &App) -> Vec<Reading> {
        self.check_network(app);
        let health = app.health_prober.status();
        let cfg = &app.config_collector.config;
        let mut out = Vec::new();

        // Learn the statistic the rule judges. `dns.slow_resolver` compares
        // the median of a closed window of probe cycles against this
        // baseline, so the baseline is fed that median, once per window.
        // Feeding it a single probe taught it a noisier, lower number than
        // the one it was later asked to judge, and the 3σ test drifted with
        // the difference. A window where the resolver mostly did not answer
        // has no median and teaches nothing.
        let dns_p50 = dns_p50_to_learn(health.dns_rtt_window.as_ref());
        if let (Some(resolver), Some(rtt)) = (cfg.primary_dns(), dns_p50) {
            if health.completed.dns_target.as_ref() == Some(&resolver) {
                if let Some(at) = self.fresh_reading("dns.window", health.completed.dns_window) {
                    out.push(Reading::new(resolver, "dns.rtt_p50", rtt, at));
                }
            }
        }
        if let (Some(gw), Some(rtt)) = (cfg.gateway.clone(), health.gateway_rtt_ms) {
            if health.completed.gateway_target.as_ref() == Some(&gw) {
                if let Some(at) = self.fresh_reading("gateway", health.completed.gateway) {
                    out.push(Reading::new(gw, "gateway.rtt", rtt, at));
                }
            }
        }
        if let Some(rtt) = health.internet_rtt_ms {
            if let Some(at) = self.fresh_reading("internet", health.completed.internet) {
                out.push(Reading::new("internet", "path.rtt", rtt, at));
            }
        }
        let (targets, _) = app
            .diagnose
            .target_prober
            .fresh(&app.user_config.diagnose_targets);
        for (completed, target) in targets {
            if let Some(at) =
                self.fresh_reading(&format!("target:{}", target.name), Some(completed))
            {
                for (metric, ms) in target.stage_readings() {
                    out.push(Reading::new(target.baseline_subject(), metric, ms, at));
                }
            }
        }
        out
    }

    fn targets(&mut self, app: &App) -> Vec<super::targets::TargetObs> {
        let (fresh, _) = app
            .diagnose
            .target_prober
            .fresh(&app.user_config.diagnose_targets);
        // Each target carries its own completion time: an issue about one
        // target may only be confirmed or verified by that target's probes.
        self.completed.targets = fresh
            .iter()
            .map(|(at, obs)| (obs.name.clone(), *at))
            .collect();
        fresh.into_iter().map(|(_, obs)| obs).collect()
    }

    /// The probe's completion time as unix seconds, the first time a fresh
    /// completion is seen; `None` for a stale probe or one already learned.
    fn fresh_reading(&mut self, source: &str, completed: Option<Instant>) -> Option<f64> {
        if !crate::collectors::health::ProbeTimes::fresh(completed, 30) {
            return None;
        }
        let completed = completed?;
        if self.learned_samples.insert(source.into(), completed) == Some(completed) {
            return None;
        }
        Some(unix_secs(completed))
    }

    /// The verdict each socket is currently carrying, for a surface that reads
    /// them across a whole table: built once, where a lookup per row would
    /// format a key per row.
    ///
    /// Read by the surfaces that show a verdict column. They must not
    /// re-classify: `classify_socket` is cheap but the *age* of a verdict is
    /// not derivable from a single sample, and a column that disagreed with
    /// the Diagnose tab about what a socket is doing would be worse than no
    /// column at all.
    pub fn socket_verdicts(&self, conns: &[Connection]) -> SocketVerdicts<'_> {
        if self.verdict_since.is_empty() {
            return SocketVerdicts(HashMap::new());
        }
        let collisions = scope_collisions(conns);
        SocketVerdicts(
            self.verdict_since
                .iter()
                .filter_map(|(key, (verdict, _))| {
                    let (local, remote) = key.split_once(" → ")?;
                    let spelled = (Cow::Borrowed(local), Cow::Borrowed(remote));
                    (!collisions.contains(&spelled)).then_some(((local, remote), *verdict))
                })
                .collect(),
        )
    }

    /// Apply a batch of readings to the store.
    pub fn learn(base: &mut BaselineStore, readings: &[Reading]) {
        for r in readings {
            base.observe(&r.subject, r.metric, r.value, r.at);
        }
    }

    pub fn sample(&mut self, app: &App, thresholds: &Thresholds) -> Observations {
        self.check_network(app);
        self.completed = super::engine::ObservationTimes {
            health: app.health_prober.status().completed.clone(),
            ..Default::default()
        };
        let (active, active_times, _) = app.diagnose.active_prober.snapshot();
        self.completed.ipv6 = active_times.ipv6;
        self.completed.portal = active_times.portal;
        self.completed.pmtu = active_times.pmtu;
        let kernel = self.kernel.sample().ok().map(|(at, obs)| {
            self.completed.kernel = Some(at);
            obs
        });
        Observations {
            active,
            kernel,
            coverage_hints: coverage_hints(app),
            now: jiff::ZonedDateTime::now()
                .strftime("%Y-%m-%d %H:%M:%S")
                .to_string(),
            iface: self.iface(app),
            gateway: gateway(app),
            dns: dns(app),
            paths: self.paths(app),
            sockets: self.sockets(app, thresholds),
            // Only the user-started load test measures these. Without a recent
            // one they stay `None`: the local-bufferbloat rule is dormant and
            // the remote rule's discriminating check reports "not run".
            idle_rtt_ms: self.recent_load_test().map(|(idle, _)| idle),
            loaded_rtt_ms: self.recent_load_test().map(|(_, loaded)| loaded),
            captive_portal_url: None,
            nat: nat(app),
            targets: self.targets(app),
            egress: self.egress(app),
            config: Some(observed_config(app)),
        }
    }

    fn check_network(&mut self, app: &App) {
        let current = Self::fingerprint(app);
        if self.network.as_ref().is_some_and(|old| old != &current) {
            // Measurements and previous paths belong to the network on which
            // they ran. Never compare a hotspot against the prior office link.
            *self = Self::default();
        }
        self.network = Some(current);
    }

    fn egress(&mut self, app: &App) -> Option<super::egress::Observation> {
        let source = app.connection_collector.coverage();
        let at = source.completed_at?;
        self.completed.egress = Some(at);
        if !crate::collectors::health::ProbeTimes::fresh(Some(at), 30) {
            return None;
        }
        let conns = app.connection_collector.connections();
        let complete = source.collection_succeeded
            && conns.iter().all(|c| {
                crate::app::parse_addr_parts(&c.remote_addr)
                    .0
                    .is_none_or(|ip| {
                        crate::collectors::geo::is_private_ip(&ip)
                            || c.process_name.as_ref().is_some_and(|name| !name.is_empty())
                    })
            });
        Some(
            self.egress_tracker
                .sample(&app.egress_profiler, at, complete),
        )
    }

    fn recent_load_test(&self) -> Option<(f64, f64)> {
        self.load_test
            .filter(|(at, _, _)| at.elapsed().as_secs() <= LOAD_TEST_VALID_SECS)
            .map(|(_, idle, loaded)| (idle, loaded))
    }

    fn iface(&mut self, app: &App) -> Option<IfaceObs> {
        let (interfaces, completed) = app.traffic.timed_snapshot();
        self.completed.interface = completed;
        if !crate::collectors::health::ProbeTimes::fresh(completed, 15) {
            return None;
        }
        let completed = completed?;
        if let Some((at, cached)) = &self.interface_sample {
            if *at == completed && cached.name == app.capture_interface {
                return Some(cached.clone());
            }
        }
        let t = interfaces
            .iter()
            .find(|i| i.name == app.capture_interface)?;
        let info = app.interface_info.iter().find(|i| i.name == t.name);
        let observed = self.iface_obs(t, info, completed, crate::platform::IFACE_DROPS_COUNTED);
        self.interface_sample = Some((completed, observed.clone()));
        Some(observed)
    }

    /// One interface's observation from its counters and whatever the
    /// platform said about it, with the per-minute windows moved on to
    /// `completed`. `drops_counted` is [`crate::platform::IFACE_DROPS_COUNTED`]
    /// in the app, and a parameter so tests can run the macOS case anywhere.
    fn iface_obs(
        &mut self,
        t: &InterfaceTraffic,
        info: Option<&InterfaceInfo>,
        completed: Instant,
        drops_counted: bool,
    ) -> IfaceObs {
        let errors = t.rx_errors + t.tx_errors;
        let drops = t.rx_drops + t.tx_drops;
        let history = self
            .iface_history
            .entry(t.name.clone())
            .or_insert_with(|| IfaceCounters::new(errors, drops));
        let (errors_per_min, drops_per_min) = history.observe(completed, errors, drops);
        // The same minute's packets, so drops and errors can be read as a
        // share of what the link carried.
        let packets = t.rx_packets + t.tx_packets;
        let (packets_per_min, _) = self
            .packet_history
            .entry(t.name.clone())
            .or_insert_with(|| IfaceCounters::new(packets, 0))
            .observe(completed, packets, 0);
        let counter_window_secs = Some(
            completed
                .saturating_duration_since(history.started_at)
                .as_secs_f64()
                .min(60.0),
        );

        // No info is unknown, not "carrier up, wired", and info that does
        // not say whether the link is a radio leaves just that unknown.
        let wireless = info.and_then(|i| i.is_wireless);
        // Retries as a share of frames sent over the same minute. Both are
        // lifetime counters, so the rate is delta over delta. The window
        // moves every tick, idle or not, so it is already full when traffic
        // starts.
        let tx_retry_pct = t.tx_retries.and_then(|retries| {
            let (d_retries, d_packets) = self
                .wifi_history
                .entry(t.name.clone())
                .or_insert_with(|| IfaceCounters::new(retries, t.tx_packets))
                .observe(completed, retries, t.tx_packets);
            retry_share(d_retries, d_packets)
        });

        IfaceObs {
            name: t.name.clone(),
            carrier: info.map(|i| i.is_up),
            rx_errors: t.rx_errors,
            tx_errors: t.tx_errors,
            rx_dropped: t.rx_drops,
            tx_dropped: t.tx_drops,
            counter_window_secs,
            errors_per_min,
            drops_per_min: drops_counted.then_some(drops_per_min),
            packets_per_min: Some(packets_per_min),
            // Wired only. A wifi PHY rate moves with every retrain and is
            // not the rate the link can carry, so on wifi the saturation
            // rule stays dormant rather than crying wolf.
            link_rate_bps: if wireless == Some(true) {
                None
            } else {
                link_rate_bps(&t.name)
            },
            wireless,
            signal_dbm: t.signal_dbm,
            tx_retry_pct,
            rx_bps: t.rx_rate,
            tx_bps: t.tx_rate,
        }
    }

    fn paths(&mut self, app: &App) -> Vec<PathObs> {
        let result = match app.traceroute_runner.result.lock() {
            Ok(r) => r.clone(),
            Err(_) => return vec![],
        };
        self.paths_from(&result)
    }

    fn paths_from(&mut self, result: &TracerouteResult) -> Vec<PathObs> {
        // A trace in progress has cleared the previous one's hops, but that
        // trace is still the newest measurement of its path and stands until
        // its 120 s run out. Dropping it for the tick a re-trace takes read as
        // the path vanishing, which reset an opening path.rtt_spike's
        // confirmation and a closing one's verify hold on every trace: with
        // periodic traces, the rule could neither open nor close.
        if result.status == TracerouteStatus::Running {
            if let Some((at, path)) = self.path_samples.get(&result.target) {
                if crate::collectors::health::ProbeTimes::fresh(Some(*at), 120) {
                    self.completed.path = Some(*at);
                    return vec![path.clone()];
                }
            }
        }
        self.completed.path = result.completed;
        if result.target.is_empty()
            || result.hops.is_empty()
            || !crate::collectors::health::ProbeTimes::fresh(result.completed, 120)
        {
            return vec![];
        }

        let completed = result.completed.unwrap();
        self.completed.path = Some(completed);
        if let Some((at, path)) = self.path_samples.get(&result.target) {
            if *at == completed {
                return vec![path.clone()];
            }
        }

        let hops: Vec<HopObs> = result
            .hops
            .iter()
            .map(|h| {
                let replies: Vec<f64> = h.rtt_ms.iter().flatten().copied().collect();
                let sent = h.rtt_ms.len().max(1) as f64;
                let lost = sent - replies.len() as f64;
                HopObs {
                    number: h.hop_number,
                    ip: h.ip.clone(),
                    // ASN would come from the whois cache; absent here, so the
                    // "provider changed" check compares addresses only.
                    asn: None,
                    rtt_p50_ms: percentile(&replies, 0.5),
                    rtt_p95_ms: percentile(&replies, 0.95),
                    loss_pct: (lost / sent) * 100.0,
                    // A hop with no replies at all is silent, not 100% lossy.
                    silent: replies.is_empty(),
                }
            })
            .collect();

        let previous = self.prev_path.insert(result.target.clone(), hops.clone());
        let path = PathObs {
            target: result.target.clone(),
            hops,
            previous,
            traced_at: result.completed_at.clone(),
            destination_reached: result.reached,
        };
        self.path_samples
            .insert(result.target.clone(), (completed, path.clone()));
        vec![path]
    }

    pub(crate) fn sockets(&mut self, app: &App, thresholds: &Thresholds) -> Vec<SocketObs> {
        let (flows, completed) = app.tcp_info.timed_snapshot();
        self.completed.sockets = completed;
        if flows.is_empty() || !crate::collectors::health::ProbeTimes::fresh(completed, 30) {
            self.verdict_since.clear();
            self.retrans_history.clear();
            return vec![];
        }
        let conns = app.connection_collector.connections();
        let by_endpoints = rows_by_endpoints(&conns);
        let now = Instant::now();
        let mut out = Vec::new();
        // A set: the retains below look up every key in it, and as a list it
        // made a sample quadratic in its flows, about 30 ms at 10,000.
        let mut live_keys: HashSet<String> = HashSet::new();

        for ((local, remote), info) in flows.iter() {
            let conn = by_endpoints
                .get(&(
                    Cow::Borrowed(local.as_str()),
                    Cow::Borrowed(remote.as_str()),
                ))
                .copied();

            let mut s = SocketObs {
                local: local.clone(),
                remote: remote.clone(),
                process: conn.and_then(|c| c.process_name.clone()),
                rtt_ms: info.rtt_us.map(|us| us as f64 / 1000.0),
                rttvar_ms: None,
                retrans: info.total_retrans.and_then(|total| {
                    self.retrans_history
                        .entry(format!("{local} → {remote}"))
                        .or_default()
                        .observe(completed?, total)
                }),
                cwnd: info.cwnd,
                ssthresh: info.ssthresh,
                rwnd: info.rwnd,
                mss: info.mss,
                tx_bps: conn.and_then(|c| c.tx_rate),
                rx_bps: conn.and_then(|c| c.rx_rate),
                verdict_age_secs: 0,
            };

            let key = s.key();
            live_keys.insert(key.clone());
            let verdict = classify_socket(&s, thresholds);
            let since = match self.verdict_since.get(&key) {
                // Same verdict as last tick: keep the original start time.
                Some((prev, at)) if *prev == verdict => *at,
                _ => now,
            };
            self.verdict_since.insert(key, (verdict, since));
            s.verdict_age_secs = now.duration_since(since).as_secs();
            out.push(s);
        }

        // Sockets that have gone away lose their history; a new connection to
        // the same peer starts its verdict clock from zero.
        self.verdict_since.retain(|k, _| live_keys.contains(k));
        self.retrans_history.retain(|k, _| live_keys.contains(k));
        out
    }
}

/// Each socket's current verdict, keyed as the kernel flows are.
pub struct SocketVerdicts<'a>(HashMap<(&'a str, &'a str), SocketVerdict>);

impl SocketVerdicts<'_> {
    /// The verdict on the socket this connection-table row describes. Rows
    /// bracket IPv6, spell IPv4-mapped addresses out and name a socket's device,
    /// and the flows do none of that, so looking up a row's own spelling found
    /// nothing for those.
    pub fn for_row(&self, conn: &Connection) -> Option<SocketVerdict> {
        if self.0.is_empty() {
            return None;
        }
        let local = flow_spelling(&conn.local_addr);
        let remote = flow_spelling(&conn.remote_addr);
        self.0.get(&(&*local, &*remote)).copied()
    }
}

/// A (local, remote) pair spelled as the kernel flows key it.
pub(crate) type EndpointKey<'a> = (Cow<'a, str>, Cow<'a, str>);

/// The connection-table row for each (local, remote) pair: the first that
/// has it, as a search of `conns` in order finds. Built once per sample:
/// searching the table for each kernel flow instead cost about 50 ms a sample
/// at 10,000 connections.
///
/// Keyed as the kernel flows are. Rows bracket IPv6 and the flows do not, so
/// keying rows as the table spells them gave every IPv6 socket no row: no
/// process, and no rates.
pub(crate) fn rows_by_endpoints(conns: &[Connection]) -> HashMap<EndpointKey<'_>, &Connection> {
    let mut by_endpoints = HashMap::with_capacity(conns.len());
    for conn in conns {
        by_endpoints
            .entry((
                flow_spelling(&conn.local_addr),
                flow_spelling(&conn.remote_addr),
            ))
            .or_insert(conn);
    }
    for key in scope_collisions(conns) {
        by_endpoints.remove(&key);
    }
    by_endpoints
}

/// The endpoints the table lists under more than one device.
///
/// Two sockets can share addresses and ports if they are bound to different
/// devices: link-local addresses repeat across links, and so can anything else
/// across VRFs. The kernel flows name no device, so they hold one entry for
/// the lot, and it could be either socket's. A row then takes nothing from that
/// entry, and shows as unknown rather than with what may be the other's state.
/// Rows in one device that share endpoints are one socket, held by two
/// processes, as they are with no device at all.
pub(crate) fn scope_collisions(conns: &[Connection]) -> HashSet<EndpointKey<'_>> {
    let mut collisions = HashSet::new();
    // Most hosts have no such row, and then none of this has to be spelled.
    if !conns
        .iter()
        .any(|c| c.local_addr.contains('%') || c.remote_addr.contains('%'))
    {
        return collisions;
    }
    let mut scopes = HashMap::with_capacity(conns.len());
    for conn in conns {
        let key = (
            flow_spelling(&conn.local_addr),
            flow_spelling(&conn.remote_addr),
        );
        let scope = (
            endpoint_scope(&conn.local_addr),
            endpoint_scope(&conn.remote_addr),
        );
        match scopes.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(scope);
            }
            Entry::Occupied(entry) => {
                if *entry.get() != scope {
                    collisions.insert(entry.key().clone());
                }
            }
        }
    }
    collisions
}

/// Whether a row's endpoints are shared with a row bound to another device; see
/// [`scope_collisions`].
pub(crate) fn scope_collides(conns: &[Connection], local: &str, remote: &str) -> bool {
    scope_collisions(conns).contains(&(flow_spelling(local), flow_spelling(remote)))
}

/// A row's endpoint as `normalize_endpoint` spells it, without parsing the
/// address where that would change nothing: parsing every IPv6 row cost the
/// join twice its budget at 10,000 rows.
///
/// Rows spell addresses as `inet_ntop` and Rust's `Display` do, which is the
/// canonical text `normalize_endpoint` writes too. So an unbracketed row is
/// already in that form, and a bracketed one only loses its brackets, unless
/// it holds a dotted IPv4-mapped address, which becomes plain IPv4. Any other
/// shape, such as lsof's lone closing bracket or a device name, takes the full
/// parse.
fn flow_spelling(addr: &str) -> Cow<'_, str> {
    match addr
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("]:"))
    {
        Some((host, port)) if !host.contains(['.', '[', ']', '%']) => {
            let mut key = String::with_capacity(host.len() + 1 + port.len());
            key.push_str(host);
            key.push(':');
            key.push_str(port);
            Cow::Owned(key)
        }
        _ if addr.contains(['[', ']', '%']) => Cow::Owned(normalize_endpoint(addr)),
        _ => Cow::Borrowed(addr),
    }
}

fn gateway(app: &App) -> Option<GatewayObs> {
    let cfg = &app.config_collector.config;
    let addr = cfg.gateway.clone()?;
    let health = app.health_prober.status();

    // No observation until a probe has actually measured something: the
    // history deques only record measurements, and `gateway_loss` says when
    // the latest cycle could not be sent at all. On a fresh start, or on a
    // host where ICMP is blocked and the router answers no TCP port, there is
    // nothing here to judge — not a `critical` finding against a working
    // router.
    if health.gateway_rtt_history.is_empty()
        || !crate::collectors::health::ProbeTimes::fresh(health.completed.gateway, 30)
        || health.completed.gateway_target.as_ref() != Some(&addr)
    {
        return None;
    }
    let loss_pct = health.gateway_loss.pct()?;
    let icmp_ok = health.gateway_rtt_ms.is_some() && loss_pct < 100.0;

    // A router that answers nothing is only a finding once something beyond
    // it has failed to answer too. With `third_party_probes` off nothing
    // beyond it is asked, so a quiet router would otherwise raise a critical
    // that never clears, because a probe was skipped. No verdict either way.
    if !icmp_ok && !app.health_prober.third_party_probes() {
        return None;
    }

    // Corroborating evidence for a gateway verdict, on the same footing:
    // unknown until the internet probe has run at least once.
    let internet_reachable = if health.internet_rtt_history.is_empty()
        || !crate::collectors::health::ProbeTimes::fresh(health.completed.internet, 30)
    {
        None
    } else {
        health
            .internet_loss
            .pct()
            .map(|p| health.internet_rtt_ms.is_some() && p < 100.0)
    };
    let arp_ok = crate::platform::neighbour_resolved(&addr);
    Some(GatewayObs {
        addr: Some(addr),
        rtt_ms: health.gateway_rtt_ms,
        loss_pct,
        internet_reachable,
        // What the kernel's neighbour table says, where it is read. Unknown
        // otherwise: mirroring the ICMP result here made the checks assert
        // "no arp reply from the gateway" about something nobody looked at,
        // and an unprivileged run, which cannot send ICMP at all, produced
        // that line every time.
        arp_ok,
        icmp_ok,
    })
}

fn dns(app: &App) -> Option<DnsObs> {
    let cfg = &app.config_collector.config;
    let resolver = cfg.primary_dns()?;
    let health = app.health_prober.status();

    if !crate::collectors::health::ProbeTimes::fresh(health.completed.dns, 30)
        || health.completed.dns_target.as_ref() != Some(&resolver)
    {
        return None;
    }

    // A resolver the probe could not query (a scoped link-local address, no
    // socket) is not a resolver failing 100% of queries; it is no observation.
    let lost_pct = health.dns_loss.pct()?;
    // The latest cycle's failed share, which `dns.failing` closes on: a
    // SERVFAIL is a reply to the Health tile and a failure to the rule.
    let failure_rate_pct = health.dns_probe_history.back().map_or(lost_pct, |p| {
        let per_cycle = crate::collectors::health::DNS_PROBES_PER_CYCLE as f64;
        lost_pct.max(failed_queries(p) as f64 / per_cycle * 100.0)
    });

    // One sample per probe, so the window is samples × the probe interval —
    // not × a bare 5, which silently became wrong the moment the cadence
    // constant moved.
    let window_secs = health.dns_rtt_history.len() as u64 * crate::app::HEALTH_PROBE_TICKS as u64;

    // Reply flags across the window: every reply the probe decoded, and how
    // many of them were truncated.
    let replies: u32 = health
        .dns_probe_history
        .iter()
        .map(|p| p.replies as u32)
        .sum();
    let truncated: u32 = health
        .dns_probe_history
        .iter()
        .map(|p| p.truncated as u32)
        .sum();
    let truncation_rate_pct = if replies == 0 {
        0.0
    } else {
        truncated as f64 / replies as f64 * 100.0
    };
    let cross = health.dns_cross.as_ref().map(|c| {
        let cycles = health.dns_cross_history.len() as u32;
        let disagreed = health.dns_cross_history.iter().filter(|b| **b).count();
        DnsCross {
            name: c.name.clone(),
            local: c.local.iter().map(|ip| ip.to_string()).collect(),
            reference_resolver: c.reference_resolver.clone(),
            reference: c.reference.iter().map(|ip| ip.to_string()).collect(),
            validated: c.validated,
            private_answer: c.private_answer,
            mismatch_pct: if cycles == 0 {
                0.0
            } else {
                disagreed as f64 / cycles as f64 * 100.0
            },
            cycles,
        }
    });

    // The reference resolver is the alternate that gets timed: it is asked
    // every cycle over the same uplink, whatever the configured resolver
    // does. It is no alternate to itself.
    let reference = (resolver != crate::collectors::health::REFERENCE_RESOLVER)
        .then(|| dns_reference(&health.dns_reference_rtt_history))
        .flatten();
    let reference_rtt = (resolver != crate::collectors::health::REFERENCE_RESOLVER)
        .then(|| reference_rtt(&health.dns_reference_rtt_history))
        .flatten();

    Some(DnsObs {
        window: super::detectors::DnsWindow {
            rtt_secs: health.dns_rtt_window.map_or(0, |w| w.secs),
            rtt_cycles: health.dns_rtt_window.map_or(0, |w| w.answered),
            ..dns_window(&health.dns_probe_history, &health.completed.dns_history)
        },
        resolver,
        // The newest closed window, held until the next one closes. Nothing
        // is judged before the first: a median of the cycles so far would be
        // a different statistic from the one the baseline learns.
        rtt_p50_ms: dns_p50_to_learn(health.dns_rtt_window.as_ref()),
        // A handful of cycles has no tail worth quoting.
        rtt_p95_ms: None,
        failure_rate_pct,
        truncation_rate_pct,
        queries: replies.max(health.dns_rtt_history.len() as u32),
        failed: health
            .dns_rtt_history
            .iter()
            .filter(|s| s.is_none())
            .count() as u32,
        truncated,
        alt_resolver: match reference_rtt {
            Some(_) => Some(crate::collectors::health::REFERENCE_RESOLVER.to_string()),
            None => cfg.dns_servers.get(1).cloned(),
        },
        alt_rtt_ms: reference_rtt,
        reference,
        icmp_rtt_ms: None,
        cached_rtt_ms: None,
        window_secs,
        cross,
    })
}

fn nat(app: &App) -> Option<NatObs> {
    let health = app.health_prober.status();
    if !crate::collectors::health::ProbeTimes::fresh(health.completed.nat, 300) {
        return None;
    }
    health.nat.as_ref().map(|n| NatObs {
        mappings: n.mappings.clone(),
        symmetric: n.symmetric,
    })
}

/// The configuration this tick runs with, as the collectors and probes
/// read it: the system resolvers, the enabled targets, the trace the
/// controller will run and the interfaces the platform lists.
fn observed_config(app: &App) -> ObservedConfig {
    // Neither collector tells a failed read from one that found nothing,
    // so an empty list is recorded as unknown rather than as "none".
    let known = |list: Vec<String>| (!list.is_empty()).then_some(list);
    let probes = &app.user_config.diagnose_probes;
    ObservedConfig {
        resolvers: known(app.config_collector.config.dns_servers.clone()),
        targets: app
            .user_config
            .diagnose_targets
            .iter()
            .filter(|t| t.enabled)
            .map(|t| (t.name.clone(), t.baseline_key()))
            .collect(),
        trace_target: probes.trace_target.clone(),
        trace_refresh_secs: probes.periodic_trace_secs(),
        interfaces: known(app.interface_info.iter().map(|i| i.name.clone()).collect()),
    }
}

/// Cycles the reference resolver's round trip is taken over, and how many
/// of them must have answered for there to be one.
const REFERENCE_RTT_CYCLES: usize = 6;
const REFERENCE_RTT_MIN_ANSWERS: usize = 3;

/// The reference resolver's median round trip over its newest cycles, or
/// `None` when it answered fewer than half of them. One fast answer is not a
/// resolver worth pointing someone at.
fn reference_rtt(history: &std::collections::VecDeque<Option<f64>>) -> Option<f64> {
    let answers: Vec<f64> = history
        .iter()
        .rev()
        .take(REFERENCE_RTT_CYCLES)
        .flatten()
        .copied()
        .collect();
    (answers.len() >= REFERENCE_RTT_MIN_ANSWERS)
        .then(|| percentile(&answers, 0.5))
        .flatten()
}

/// The probe's newest cycles as `dns.failing` judges them: up to
/// [`DNS_FAIL_WINDOW`] queries, how many went unanswered, and how long the
/// resolver has answered nothing at all.
///
/// `probes` and `completed` are the prober's per-cycle histories, pushed
/// together, oldest first. A SERVFAIL is a reply to the probe and a failure
/// here.
fn dns_window(
    probes: &std::collections::VecDeque<crate::collectors::health::DnsProbe>,
    completed: &std::collections::VecDeque<Instant>,
) -> super::detectors::DnsWindow {
    use super::detectors::{DNS_FAIL_RECENT, DNS_FAIL_WINDOW};
    let per_cycle = crate::collectors::health::DNS_PROBES_PER_CYCLE as u32;
    let cycles = (DNS_FAIL_WINDOW / per_cycle) as usize;
    let recent = probes.iter().rev().take(cycles);
    let (mut queries, mut answered, mut recent_unanswered, mut servfail) = (0, 0, 0, 0);
    for p in recent {
        let failed = failed_queries(p);
        if queries < DNS_FAIL_RECENT {
            recent_unanswered += failed;
        }
        queries += per_cycle;
        answered += per_cycle - failed;
        servfail += (p.servfail as u32).min(failed);
    }
    // The two histories are the same length unless a reader caught the
    // prober between pushes; pair them from the newest end.
    let silent = probes
        .iter()
        .rev()
        .zip(completed.iter().rev())
        .take_while(|(p, _)| failed_queries(p) == per_cycle)
        .map(|(_, at)| *at);
    let (newest, oldest) = silent.fold((None, None), |(newest, _), at| {
        (newest.or(Some(at)), Some(at))
    });
    let all_lost_secs = match (newest, oldest) {
        (Some(newest), Some(oldest)) if newest > oldest => {
            Some(newest.duration_since(oldest).as_secs_f64())
        }
        _ => None,
    };
    super::detectors::DnsWindow {
        queries,
        unanswered: queries - answered,
        recent_unanswered,
        all_lost_secs,
        servfail,
        ..Default::default()
    }
}

/// How many of one cycle's queries failed: no reply, or a SERVFAIL. The
/// resolver said it could not answer, and to whoever asked that is the same
/// as silence. REFUSED is not counted: a resolver may refuse the probe's
/// root-NS question by policy and resolve everything else.
fn failed_queries(p: &crate::collectors::health::DnsProbe) -> u32 {
    let per_cycle = crate::collectors::health::DNS_PROBES_PER_CYCLE as u32;
    let replies = (p.replies as u32).min(per_cycle);
    per_cycle - replies + (p.servfail as u32).min(replies)
}

/// How the reference resolver has answered, for telling a broken resolver
/// from a broken uplink. `None` when it was not asked (third-party probes
/// off, or it is the configured resolver).
fn dns_reference(
    history: &std::collections::VecDeque<Option<f64>>,
) -> Option<super::detectors::DnsReference> {
    if history.is_empty() {
        return None;
    }
    let recent: Vec<bool> = history
        .iter()
        .rev()
        .take(REFERENCE_RTT_CYCLES)
        .map(Option::is_some)
        .collect();
    Some(super::detectors::DnsReference {
        asked: recent.len() as u32,
        answered: recent.iter().filter(|a| **a).count() as u32,
        ever_answered: history.iter().any(Option::is_some),
    })
}

/// Nearest-rank percentile. `None` on an empty sample set rather than 0.0 —
/// "no measurement" and "zero milliseconds" are different claims.
/// The DNS p50 the rule judges and the baseline learns: the median of the
/// newest closed window, or `None` when there is no window yet or the
/// resolver went unanswered for most of it. One function serves both, so the
/// two cannot come apart.
fn dns_p50_to_learn(window: Option<&crate::collectors::health::DnsRttWindow>) -> Option<f64> {
    window?.p50_ms
}

fn percentile(values: &[f64], p: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((v.len() as f64 - 1.0) * p).round() as usize;
    v.get(idx).copied()
}

/// `192.168.8.42` → `192.168.8.0/24`. A coarse /24 assumption, but the
/// fingerprint only needs to distinguish networks, not describe them.
fn subnet_of(ip: &str) -> String {
    let base = ip.split('/').next().unwrap_or(ip);
    let parts: Vec<&str> = base.split('.').collect();
    if parts.len() == 4 {
        format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2])
    } else {
        base.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An app with these probe readings, on a host with a gateway and a
    /// resolver, whose prober just ran a cycle with no third-party probes.
    fn probes_off_app(gateway: (Option<f64>, f64)) -> App {
        use crate::collectors::health::{Loss, PROBES_OFF};
        let mut app = App::prepare_with_config(crate::config::NetwatchConfig {
            third_party_probes: false,
            ..Default::default()
        });
        app.config_collector.config.gateway = Some("192.0.2.1".into());
        app.config_collector.config.dns_servers = vec!["192.0.2.53".into()];
        let mut status = (*app.health_prober.status()).clone();
        let now = Instant::now();
        let (gateway_rtt, gateway_loss) = gateway;
        status.gateway_rtt_ms = gateway_rtt;
        status.gateway_loss = Loss::Measured(gateway_loss);
        status.gateway_rtt_history.push_back(gateway_rtt);
        status.completed.gateway = Some(now);
        status.completed.gateway_target = Some("192.0.2.1".into());
        status.dns_rtt_ms = Some(4.0);
        status.dns_loss = Loss::Measured(0.0);
        status.dns_rtt_history.push_back(Some(4.0));
        status.completed.dns = Some(now);
        status.completed.dns_target = Some("192.0.2.53".into());
        status.internet_loss = Loss::Unmeasured(PROBES_OFF);
        status.completed.internet = Some(now);
        app.health_prober.publish_for_test(status);
        app
    }

    /// Everything Diagnose reads from the probes `third_party_probes = false`
    /// skips: `gateway.unreachable` through the internet probe,
    /// `dns.hijack_suspect` through the cross-check, `nat.symmetric` through
    /// STUN. A skipped probe opens none of them, and none reads as measured.
    #[test]
    fn a_skipped_probe_opens_no_issue_and_counts_as_no_pass() {
        use super::super::coverage::Availability;
        use crate::collectors::health::PROBES_OFF;
        // A router that answers nothing is what the internet probe exists to
        // tell apart. Without it there is no verdict, in either direction.
        let app = probes_off_app((None, 100.0));
        let mut sampler = LiveSampler::new();
        let observations = sampler.sample(&app, &Thresholds::default());
        assert_eq!(observations.gateway, None);
        assert_eq!(observations.dns.as_ref().unwrap().cross, None);
        assert_eq!(observations.nat, None);

        let mut app = app;
        let base = app.diagnose.baselines.clone();
        for _ in 0..5 {
            let observations = sampler.sample(&app, &Thresholds::default());
            app.diagnose.engine.observe_live_at(
                &observations,
                &base,
                &sampler.completed,
                Instant::now(),
            );
        }
        for rule in ["gateway.unreachable", "dns.hijack_suspect", "nat.symmetric"] {
            assert!(
                !app.diagnose.engine.issues().iter().any(|i| i.rule == rule),
                "{rule} opened on a probe that was skipped"
            );
            let row = app
                .diagnose
                .engine
                .coverage()
                .rules
                .iter()
                .find(|r| r.rule == rule)
                .unwrap();
            assert_eq!(row.status, Availability::NotMeasured, "{rule}");
            assert!(row.reason.starts_with(PROBES_OFF), "{rule}: {}", row.reason);
            assert!(row.next_action().contains("third_party_probes"), "{rule}");
        }
    }

    /// A gateway that answers is still measured, with the corroboration left
    /// unknown: neither reachable nor not.
    #[test]
    fn a_skipped_probe_leaves_an_answering_gateway_measured() {
        let app = probes_off_app((Some(1.5), 0.0));
        let observations = LiveSampler::new().sample(&app, &Thresholds::default());
        let gateway = observations.gateway.expect("a measured gateway");
        assert_eq!(gateway.rtt_ms, Some(1.5));
        assert_eq!(gateway.internet_reachable, None);
    }

    /// With the switch on, nothing moves: an internet probe that has not
    /// completed yet still leaves the finding standing, as a weaker one.
    #[test]
    fn a_quiet_gateway_is_still_observed_with_the_probes_on() {
        let app = probes_off_app((None, 100.0));
        let status = (*app.health_prober.status()).clone();
        let mut app = App::prepare_with_config(crate::config::NetwatchConfig::default());
        app.config_collector.config.gateway = Some("192.0.2.1".into());
        app.config_collector.config.dns_servers = vec!["192.0.2.53".into()];
        app.health_prober.publish_for_test(status);
        let observations = LiveSampler::new().sample(&app, &Thresholds::default());
        assert!(observations.gateway.is_some());
    }

    #[test]
    fn the_reference_rtt_needs_three_answers_in_the_newest_six_cycles() {
        let h = |v: &[Option<f64>]| v.iter().copied().collect::<std::collections::VecDeque<_>>();
        assert_eq!(reference_rtt(&h(&[])), None);
        assert_eq!(reference_rtt(&h(&[Some(9.0), Some(11.0)])), None);
        assert_eq!(
            reference_rtt(&h(&[Some(9.0), None, Some(11.0), None, Some(40.0)])),
            Some(11.0)
        );
        // Old answers do not stand in for new silence.
        let stale = [
            Some(9.0),
            Some(9.0),
            Some(9.0),
            None,
            None,
            None,
            None,
            None,
            Some(9.0),
        ];
        assert_eq!(reference_rtt(&h(&stale)), None);
    }

    /// A SERVFAIL is a reply to the probe and a failed lookup to whoever
    /// asked. A resolver that answers everything with it is failing, and the
    /// window says how much of the failure was that.
    #[test]
    fn a_servfail_is_a_failed_query_and_a_cycle_of_them_is_silence() {
        use crate::collectors::health::DnsProbe;
        let t0 = Instant::now();
        let at: std::collections::VecDeque<Instant> = (0..8)
            .map(|i| t0 + std::time::Duration::from_secs(i * 5))
            .collect();
        let ok = DnsProbe {
            replies: 3,
            ..Default::default()
        };
        let servfail = DnsProbe {
            replies: 3,
            servfail: 3,
            ..Default::default()
        };
        let mut probes: std::collections::VecDeque<DnsProbe> = (0..8).map(|_| ok).collect();
        probes[6].servfail = 1;
        let w = dns_window(&probes, &at);
        assert_eq!((w.queries, w.unanswered, w.servfail), (24, 1, 1));
        assert_eq!(w.all_lost_secs, None);

        for p in probes.iter_mut().skip(4) {
            *p = servfail;
        }
        let w = dns_window(&probes, &at);
        assert_eq!(
            (w.unanswered, w.servfail, w.recent_unanswered),
            (12, 12, 12)
        );
        assert_eq!(w.all_lost_secs, Some(15.0));
    }

    #[test]
    fn the_reference_summary_keeps_whether_it_ever_answered() {
        let h = |v: &[Option<f64>]| v.iter().copied().collect::<std::collections::VecDeque<_>>();
        assert_eq!(dns_reference(&h(&[])), None);
        let r = dns_reference(&h(&[None, None, None])).unwrap();
        assert_eq!((r.asked, r.answered, r.ever_answered), (3, 0, false));
        // It answered before the newest six cycles and not since.
        let mut gone = vec![Some(9.0); 4];
        gone.extend([None; 6]);
        let r = dns_reference(&h(&gone)).unwrap();
        assert_eq!((r.asked, r.answered, r.ever_answered), (6, 0, true));
    }

    #[test]
    fn the_dns_window_counts_the_newest_twenty_cycles_and_times_the_silence() {
        use crate::collectors::health::DnsProbe;
        let t0 = Instant::now();
        let cycle = |replies: u8| DnsProbe {
            replies,
            ..Default::default()
        };
        let at = |n: usize| -> std::collections::VecDeque<Instant> {
            (0..n)
                .map(|i| t0 + std::time::Duration::from_secs(i as u64 * 5))
                .collect()
        };
        // 25 cycles: the oldest five lost everything and have left the window.
        let mut probes: std::collections::VecDeque<DnsProbe> =
            (0..25).map(|i| cycle(if i < 5 { 0 } else { 3 })).collect();
        let w = dns_window(&probes, &at(25));
        assert_eq!((w.queries, w.unanswered, w.all_lost_secs), (60, 0, None));
        // A loss five cycles back is in the window and no longer recent.
        probes[20].replies = 1;
        let w = dns_window(&probes, &at(25));
        assert_eq!((w.unanswered, w.recent_unanswered), (2, 0));
        probes[20].replies = 3;
        // One query lost in the newest cycle: counted, and not a silence.
        probes.back_mut().unwrap().replies = 2;
        let w = dns_window(&probes, &at(25));
        assert_eq!(
            (w.unanswered, w.recent_unanswered, w.all_lost_secs),
            (1, 1, None)
        );
        // One silent cycle has no duration yet; four span fifteen seconds.
        probes.back_mut().unwrap().replies = 0;
        assert_eq!(dns_window(&probes, &at(25)).all_lost_secs, None);
        for p in probes.iter_mut().rev().take(4) {
            p.replies = 0;
        }
        let w = dns_window(&probes, &at(25));
        assert_eq!((w.unanswered, w.all_lost_secs), (12, Some(15.0)));
        // A probe that has barely started reports what it has.
        let few: std::collections::VecDeque<DnsProbe> = (0..2).map(|_| cycle(3)).collect();
        assert_eq!(dns_window(&few, &at(2)).queries, 6);
    }

    #[test]
    fn link_speed_parses_megabits_and_rejects_unknown() {
        assert_eq!(parse_link_speed("1000\n"), Some(1e9));
        assert_eq!(parse_link_speed("-1\n"), None);
        assert_eq!(parse_link_speed(""), None);
        assert_eq!(link_rate_bps("../etc"), None);
    }

    #[test]
    fn cached_probe_is_learned_once_and_stale_results_are_not_learned() {
        let mut sampler = LiveSampler::new();
        let now = Instant::now();
        assert!(sampler.fresh_reading("dns", Some(now)).is_some());
        assert!(sampler.fresh_reading("dns", Some(now)).is_none());
        assert!(sampler
            .fresh_reading("dns", Some(now - std::time::Duration::from_secs(31)))
            .is_none());
        assert!(sampler.fresh_reading("dns", None).is_none());
        assert!(sampler
            .fresh_reading("dns", Some(now + std::time::Duration::from_nanos(1)))
            .is_some());
    }

    #[test]
    fn a_trace_in_progress_keeps_the_last_path() {
        use crate::collectors::traceroute::TracerouteHop;
        let hop = |n: u8, ip: &str, rtt: f64| TracerouteHop {
            hop_number: n,
            host: None,
            ip: Some(ip.into()),
            rtt_ms: vec![Some(rtt); 3],
        };
        let done = Instant::now();
        let mut result = TracerouteResult {
            completed: Some(done),
            completed_at: "2026-09-27 12:00:00".into(),
            target: "1.1.1.1".into(),
            status: TracerouteStatus::Done,
            hops: vec![hop(1, "192.0.2.2", 0.1), hop(2, "1.1.1.1", 80.0)],
            reached: Some(true),
        };
        let mut sampler = LiveSampler::new();
        let traced = sampler.paths_from(&result);
        assert_eq!(traced.len(), 1);

        // What TracerouteRunner::run leaves while the next trace runs: the
        // last trace stands, as the same sample rather than a new one, so it
        // neither drops out of a confirmation nor counts toward one twice.
        result.status = TracerouteStatus::Running;
        result.completed = None;
        result.hops.clear();
        assert_eq!(sampler.paths_from(&result), traced);
        assert_eq!(sampler.completed.path, Some(done));

        // Past its 120 s it stands for nothing, running trace or not.
        sampler.path_samples.get_mut("1.1.1.1").unwrap().0 =
            done - std::time::Duration::from_secs(121);
        assert!(sampler.paths_from(&result).is_empty());
        assert_eq!(sampler.completed.path, None);

        // Nor does a trace of another target.
        sampler.path_samples.get_mut("1.1.1.1").unwrap().0 = done;
        result.target = "9.9.9.9".into();
        assert!(sampler.paths_from(&result).is_empty());
    }

    #[test]
    fn percentile_of_nothing_is_not_zero() {
        assert_eq!(percentile(&[], 0.5), None);
    }

    #[test]
    fn percentiles_pick_the_right_samples() {
        let v = vec![1.0, 2.0, 3.0, 4.0, 100.0];
        assert_eq!(percentile(&v, 0.5), Some(3.0));
        assert_eq!(percentile(&v, 0.95), Some(100.0));
    }

    #[test]
    fn interface_window_uses_seconds_and_discards_unobserved_gaps() {
        let mut c = IfaceCounters::new(0, 0);
        let at = c.last_at;
        for step in 1..=13 {
            c.observe(
                at + std::time::Duration::from_secs(step * 5),
                step * 5,
                step * 10,
            );
        }
        assert_eq!(
            c.observe(at + std::time::Duration::from_secs(65), 65, 130),
            (60, 120)
        );
        assert_eq!(
            c.observe(at + std::time::Duration::from_secs(100), 1000, 2000),
            (0, 0)
        );
    }
    #[test]
    fn interface_rates_are_per_minute_not_per_tick() {
        let mut c = IfaceCounters::new(1000, 5000);
        let at = c.last_at;
        for i in 1..=10 {
            let (e, d) = c.observe(
                at + std::time::Duration::from_secs(i),
                1000 + i,
                5000 + 2 * i,
            );
            assert_eq!((e, d), (i, 2 * i), "the window must accumulate");
        }
        for i in 11..=120 {
            c.observe(
                at + std::time::Duration::from_secs(i),
                1000 + i,
                5000 + 2 * i,
            );
        }
        // errors 1000 + 121, drops 5000 + 2 × 121.
        let (e, d) = c.observe(at + std::time::Duration::from_secs(121), 1121, 5242);
        assert_eq!((e, d), (60, 120), "one minute at 1/s errors and 2/s drops");
    }

    #[test]
    fn a_counter_reset_does_not_report_billions_of_errors() {
        let mut c = IfaceCounters::new(50_000, 90_000);
        let (e, d) = c.observe(Instant::now(), 3, 7);
        assert_eq!(
            (e, d),
            (0, 0),
            "a reset must not underflow into a huge rate"
        );
        assert_eq!(c.observe(Instant::now(), 5, 9), (2, 2));
    }

    #[test]
    fn a_quiet_interface_reports_nothing() {
        let mut c = IfaceCounters::new(10, 20);
        for _ in 0..120 {
            assert_eq!(c.observe(Instant::now(), 10, 20), (0, 0));
        }
    }

    /// Counters for one interface at one moment, everything else zero.
    fn traffic(name: &str, tx_packets: u64, tx_retries: Option<u64>) -> InterfaceTraffic {
        InterfaceTraffic {
            name: name.into(),
            rx_rate: 0.0,
            tx_rate: 0.0,
            rx_bytes_total: 0,
            tx_bytes_total: 0,
            rx_packets: 0,
            tx_packets,
            rx_errors: 0,
            tx_errors: 0,
            rx_drops: 0,
            tx_drops: 0,
            signal_dbm: None,
            tx_retries,
            rx_history: Default::default(),
            tx_history: Default::default(),
            sample_times: Default::default(),
        }
    }

    fn info(name: &str, is_wireless: Option<bool>) -> InterfaceInfo {
        InterfaceInfo {
            name: name.into(),
            ipv4: None,
            ipv6: None,
            mac: None,
            mtu: None,
            is_up: true,
            is_wireless,
        }
    }

    /// C04's missing-info row, through the sampler. An interface the
    /// platform gave no info for used to read as carrier up and wired.
    #[test]
    fn the_sampler_reads_missing_interface_info_as_unknown() {
        let mut sampler = LiveSampler::new();
        let t = traffic("nwtest0", 0, None);
        let obs = sampler.iface_obs(&t, None, Instant::now(), true);
        assert_eq!((obs.carrier, obs.wireless), (None, None));
        // Info that does not say whether the link is a radio leaves only
        // that unknown.
        let obs = sampler.iface_obs(&t, Some(&info("nwtest0", None)), Instant::now(), true);
        assert_eq!((obs.carrier, obs.wireless), (Some(true), None));
    }

    /// Where the platform counts no drops (macOS), the recording says so
    /// with a null rather than a 0. Both cases run on every platform.
    #[test]
    fn the_sampler_records_no_drop_rate_where_drops_are_not_counted() {
        let t = traffic("nwtest0", 0, None);
        for counted in [true, false] {
            let obs = LiveSampler::new().iface_obs(&t, None, Instant::now(), counted);
            assert_eq!(obs.drops_per_min.is_some(), counted);
            let json = serde_json::to_value(&obs).unwrap();
            assert_eq!(json["drops_per_min"].is_null(), !counted, "{json}");
        }
    }

    /// Whether a target was removed, or a resolver left the system config,
    /// is not in any reading. Each sample records the configuration it ran
    /// with, so a replay can tell a subject that went away from one that
    /// stopped being measured.
    #[test]
    fn the_sampler_records_the_configuration_it_ran_with() {
        let config: crate::config::NetwatchConfig = toml::from_str(
            r#"
            [diagnose_probes]
            trace_target = "9.9.9.9"
            trace_refresh_secs = 120

            [[diagnose_targets]]
            name = "api"
            host = "api.example.test"

            [[diagnose_targets]]
            name = "old"
            host = "old.example.test"
            enabled = false
            "#,
        )
        .unwrap();
        let mut app = App::prepare_with_config(config);
        app.config_collector.config.dns_servers = vec!["192.0.2.53".into(), "fe80::1".into()];
        app.interface_info = vec![info("nwtest0", Some(false)), info("nwtest1", Some(true))];
        let thresholds = Thresholds::default();
        let revision = app.user_config.diagnose_targets[0].baseline_key();

        let observed = LiveSampler::new()
            .sample(&app, &thresholds)
            .config
            .expect("a live sample records its configuration");
        assert_eq!(
            observed.resolvers,
            Some(vec!["192.0.2.53".into(), "fe80::1".into()])
        );
        assert_eq!(
            observed.targets,
            [("api".to_string(), revision.clone())],
            "a disabled target is never probed"
        );
        assert_eq!(observed.trace_target, "9.9.9.9");
        assert_eq!(observed.trace_refresh_secs, Some(120));
        assert_eq!(
            observed.interfaces,
            Some(vec!["nwtest0".into(), "nwtest1".into()])
        );

        // An edited target is a new revision under the same name, and an
        // interval the controller ignores records as no periodic tracing.
        app.user_config.diagnose_targets[0].port = 8443;
        app.user_config.diagnose_probes.trace_refresh_secs = Some(5);
        app.interface_info.pop();
        let observed = LiveSampler::new().sample(&app, &thresholds).config.unwrap();
        assert_eq!(observed.targets.len(), 1);
        assert_eq!(observed.targets[0].0, "api");
        assert_ne!(observed.targets[0].1, revision);
        assert_eq!(observed.trace_refresh_secs, None);
        assert_eq!(observed.interfaces, Some(vec!["nwtest0".into()]));

        // Collectors that came back empty read nothing: resolv.conf could
        // not be read, or the interface list failed at start. That is
        // unknown, never "every resolver and interface went away".
        app.config_collector.config.dns_servers.clear();
        app.interface_info.clear();
        let observed = LiveSampler::new().sample(&app, &thresholds).config.unwrap();
        assert_eq!(observed.resolvers, None, "an empty read is unknown");
        assert_eq!(observed.interfaces, None, "an empty read is unknown");
    }

    #[test]
    fn an_idle_radio_has_no_retry_share() {
        assert_eq!(retry_share(0, 0), None, "no frames is not 0%");
        assert_eq!(retry_share(40, 999), None, "one frame short");
    }

    #[test]
    fn a_busy_radio_reports_its_share() {
        assert_eq!(retry_share(70, 1_000), Some(7.0));
        assert_eq!(retry_share(0, 5_000), Some(0.0), "a busy clean link is 0%");
    }

    /// C04's idle-radio row, through the sampler. A radio that sends nothing
    /// for a minute has no retry share, where it used to read 0%. The window
    /// keeps moving while it idles, so the share appears once traffic has
    /// sent enough frames.
    #[test]
    fn the_sampler_gives_an_idle_radio_no_retry_share() {
        use crate::diagnose::coverage::{Availability, Coverage};
        let mut sampler = LiveSampler::new();
        let wlan0 = info("wlan0", Some(true));
        let start = Instant::now();
        let at = |s: u64| start + std::time::Duration::from_secs(s);
        let mut idle_minute = None;
        for s in 0..=60 {
            let idle = traffic("wlan0", 5_000, Some(300));
            let obs = sampler.iface_obs(&idle, Some(&wlan0), at(s), true);
            assert_eq!(obs.tx_retry_pct, None, "idle, second {s}");
            idle_minute = Some(obs);
        }
        // With no signal level either, the rule has nothing to judge.
        let coverage = Coverage::from_observations(
            &Observations {
                iface: idle_minute,
                ..Default::default()
            },
            &crate::diagnose::fixture::baselines(),
            Default::default(),
        );
        let weak_signal = coverage
            .rules
            .iter()
            .find(|r| r.rule == "wifi.weak_signal")
            .unwrap();
        assert_eq!(weak_signal.status, Availability::NotMeasured);
        assert_eq!(weak_signal.reason, "wireless signal/retries not measured");
        // 50 frames a second, 5 of them retried: 1,000 frames by second 20.
        for s in 1..=20 {
            let busy = traffic("wlan0", 5_000 + 50 * s, Some(300 + 5 * s));
            let obs = sampler.iface_obs(&busy, Some(&wlan0), at(60 + s), true);
            let want = (s >= 20).then_some(10.0);
            assert_eq!(obs.tx_retry_pct, want, "busy, second {s}");
        }
    }

    #[test]
    fn subnet_of_collapses_a_host_address() {
        assert_eq!(subnet_of("192.168.8.42"), "192.168.8.0/24");
        assert_eq!(subnet_of("192.168.8.42/24"), "192.168.8.0/24");
        assert_eq!(subnet_of("fe80::1"), "fe80::1");
    }

    #[test]
    fn a_socket_verdict_clock_survives_ticks_but_resets_on_change() {
        let mut sampler = LiveSampler::new();
        let key = "a → b".to_string();
        let t0 = Instant::now();
        sampler
            .verdict_since
            .insert(key.clone(), (SocketVerdict::Bufferbloat, t0));

        // Same verdict next tick: the clock keeps running.
        let kept = match sampler.verdict_since.get(&key) {
            Some((v, at)) if *v == SocketVerdict::Bufferbloat => *at,
            _ => Instant::now(),
        };
        assert_eq!(kept, t0);

        // Different verdict: the clock restarts.
        let restarted = match sampler.verdict_since.get(&key) {
            Some((v, at)) if *v == SocketVerdict::ZeroWindow => *at,
            _ => Instant::now(),
        };
        assert_ne!(restarted, t0);
    }

    /// The index finds the row a search of the table in order, by canonical
    /// endpoints, would: the first of two that share endpoints included, and
    /// nothing for a flow the table does not list.
    #[test]
    fn diagnose_join_hashmap_matches_linear() {
        let mut conns = crate::testutil::connections::synthetic_connections(2_000, 3);
        assert!(conns.iter().any(|c| c.local_addr.starts_with('[')));
        let mut twin = conns[10].clone();
        twin.protocol = "UDP".into();
        twin.process_name = Some("twin".into());
        conns.push(twin);
        let by_endpoints = rows_by_endpoints(&conns);

        let canonical: Vec<(String, String)> = conns
            .iter()
            .map(|c| {
                (
                    normalize_endpoint(&c.local_addr),
                    normalize_endpoint(&c.remote_addr),
                )
            })
            .collect();
        let mut flows = canonical.clone();
        flows.push(("192.0.2.1:1".into(), "192.0.2.2:2".into()));
        for (local, remote) in &flows {
            let linear = canonical
                .iter()
                .position(|(l, r)| l == local && r == remote)
                .map(|i| &conns[i]);
            let joined = by_endpoints
                .get(&(
                    Cow::Borrowed(local.as_str()),
                    Cow::Borrowed(remote.as_str()),
                ))
                .copied();
            assert!(
                match (linear, joined) {
                    (Some(a), Some(b)) => std::ptr::eq(a, b),
                    (a, b) => a.is_none() && b.is_none(),
                },
                "{local} → {remote}"
            );
        }
    }

    /// Review R4: kernel flows spell IPv6 without brackets and the table
    /// brackets it, so every IPv6 socket found no row, and with it no
    /// process and no rates. Each spelling now finds its own row, and a flow
    /// the table does not list takes nothing from another row.
    #[test]
    fn sockets_find_their_row_in_every_address_spelling() {
        use crate::collectors::tcp_info::{FlowMap, TcpInfo};
        let template = crate::testutil::connections::synthetic_connections(1, 1).remove(0);
        let row = |local: &str, remote: &str, process: &str, tx: f64| {
            let mut c = Connection {
                protocol: "TCP".into(),
                state: "ESTABLISHED".into(),
                local_addr: local.into(),
                remote_addr: remote.into(),
                process_name: Some(process.into()),
                tx_rate: Some(tx),
                rx_rate: Some(tx / 2.0),
                ..template.clone()
            };
            c.evidence.observe();
            c
        };
        let rows = vec![
            row("192.0.2.10:50000", "198.51.100.1:443", "v4", 1_000.0),
            row("[2001:db8::10]:50001", "[2001:db8::1]:443", "v6", 2_000.0),
            row(
                "[::ffff:192.0.2.10]:50002",
                "[::ffff:198.51.100.2]:443",
                "mapped",
                3_000.0,
            ),
        ];
        let info = TcpInfo {
            rtt_us: Some(20_000),
            ..TcpInfo::default()
        };
        let mut flows: FlowMap = rows
            .iter()
            .map(|c| {
                let key = (
                    normalize_endpoint(&c.local_addr),
                    normalize_endpoint(&c.remote_addr),
                );
                (key, info)
            })
            .collect();
        flows.insert(("192.0.2.10:50009".into(), "198.51.100.9:443".into()), info);

        let app = App::prepare_with_config(crate::config::NetwatchConfig::default());
        app.connection_collector.publish_for_test(rows);
        app.tcp_info.publish_for_test(flows);
        let sockets = LiveSampler::new().sockets(&app, &Thresholds::default());
        let socket = |local: &str| {
            sockets
                .iter()
                .find(|s| s.local == local)
                .unwrap_or_else(|| panic!("no socket {local}"))
        };

        for (local, process, tx) in [
            ("192.0.2.10:50000", "v4", 1_000.0),
            ("2001:db8::10:50001", "v6", 2_000.0),
            ("192.0.2.10:50002", "mapped", 3_000.0),
        ] {
            let s = socket(local);
            assert_eq!(s.process.as_deref(), Some(process), "{local}");
            assert_eq!(s.tx_bps, Some(tx), "{local}");
            assert_eq!(s.rx_bps, Some(tx / 2.0), "{local}");
        }
        let stray = socket("192.0.2.10:50009");
        assert_eq!(stray.process, None);
        assert_eq!(
            (stray.tx_bps, stray.rx_bps),
            (None, None),
            "unknown, not idle"
        );
    }

    /// A socket bound to a device has one in its row and none in its flow. The
    /// three spellings of that are a row `ss` prints after the address, on
    /// either family, and one printed inside the brackets.
    #[test]
    fn sockets_find_the_rows_of_device_bound_sockets() {
        let rows = vec![
            bound_row("v6", "[fe80::10]%eth0:50001", "[fe80::1]:443"),
            bound_row("v4", "192.0.2.10%eth0:50000", "198.51.100.1:443"),
            bound_row("inner", "[fe80::20%eth0]:50002", "[fe80::2]:443"),
        ];
        let sockets = sockets_of(
            rows,
            &[
                ("fe80::10:50001", "fe80::1:443"),
                ("192.0.2.10:50000", "198.51.100.1:443"),
                ("fe80::20:50002", "fe80::2:443"),
            ],
        );
        for (local, process) in [
            ("fe80::10:50001", "v6"),
            ("192.0.2.10:50000", "v4"),
            ("fe80::20:50002", "inner"),
        ] {
            let socket = sockets.iter().find(|s| s.local == local).unwrap();
            assert_eq!(socket.process.as_deref(), Some(process), "{local}");
            assert_eq!(socket.tx_bps, Some(1_000.0), "{local}");
        }
    }

    /// The kernel flows name no device, so one flow stands for sockets that
    /// differ only by theirs. It cannot be said whose it is, and it goes to
    /// neither rather than to whichever comes first. Rows in one device are
    /// one socket, and find their flow as they always have.
    #[test]
    fn a_flow_shared_by_two_devices_joins_no_row() {
        for (first, second, joined) in [
            ("[fe80::10]%eth0:50001", "[fe80::10]%eth1:50001", None),
            ("[fe80::10]%eth0:50001", "[fe80::10%eth1]:50001", None),
            ("[fe80::10]:50001", "[fe80::10]%eth1:50001", None),
            (
                "[fe80::10]%eth0:50001",
                "[fe80::10%eth0]:50001",
                Some("first"),
            ),
            (
                "[fe80::10]%eth0:50001",
                "[fe80::10]%eth0:50001",
                Some("first"),
            ),
        ] {
            let rows = vec![
                bound_row("first", first, "[fe80::1]:443"),
                bound_row("second", second, "[fe80::1]:443"),
                bound_row("other", "192.0.2.10%eth1:50000", "198.51.100.1:443"),
            ];
            let collides = scope_collides(&rows, first, "[fe80::1]:443");
            assert_eq!(collides, joined.is_none(), "{first} and {second}");
            let sockets = sockets_of(
                rows,
                &[
                    ("fe80::10:50001", "fe80::1:443"),
                    ("192.0.2.10:50000", "198.51.100.1:443"),
                ],
            );
            let socket = |local: &str| sockets.iter().find(|s| s.local == local).unwrap();
            let shared = socket("fe80::10:50001");
            assert_eq!(shared.process.as_deref(), joined, "{first} and {second}");
            assert_eq!(
                shared.tx_bps,
                joined.map(|_| 1_000.0),
                "{first} and {second}: unknown, not idle"
            );
            // One device's own row is untouched by another's collision.
            let other = socket("192.0.2.10:50000");
            assert_eq!(other.process.as_deref(), Some("other"));
        }
    }

    fn bound_row(process: &str, local: &str, remote: &str) -> Connection {
        let mut c = crate::testutil::connections::synthetic_connections(1, 1).remove(0);
        c.protocol = "TCP".into();
        c.state = "ESTABLISHED".into();
        c.process_name = Some(process.into());
        c.local_addr = local.into();
        c.remote_addr = remote.into();
        c.tx_rate = Some(1_000.0);
        c.rx_rate = Some(500.0);
        c.evidence.observe();
        c
    }

    /// The socket pass over `rows`, with `flows` keyed as the kernel dump keys
    /// them.
    fn sockets_of(rows: Vec<Connection>, flows: &[(&str, &str)]) -> Vec<SocketObs> {
        use crate::collectors::tcp_info::{FlowMap, TcpInfo};
        let info = TcpInfo {
            rtt_us: Some(20_000),
            ..TcpInfo::default()
        };
        let flows: FlowMap = flows
            .iter()
            .map(|(local, remote)| ((local.to_string(), remote.to_string()), info))
            .collect();
        let app = App::prepare_with_config(crate::config::NetwatchConfig::default());
        app.connection_collector.publish_for_test(rows);
        app.tcp_info.publish_for_test(flows);
        LiveSampler::new().sockets(&app, &Thresholds::default())
    }

    /// The join's shortcut spells every row as `normalize_endpoint` does.
    #[test]
    fn flow_spelling_agrees_with_normalize_endpoint() {
        let mut addrs: Vec<String> = crate::testutil::connections::synthetic_connections(2_000, 5)
            .into_iter()
            .flat_map(|c| [c.local_addr, c.remote_addr])
            .collect();
        addrs.extend(
            [
                "[::1]:443",
                "[2001:db8::1]:8080",
                "[::ffff:192.0.2.1]:443",
                "[fe80::1%eth0]:22",
                "[fe80::1]%eth0:22",
                "192.0.2.10%eth0:50000",
                "127.0.0.53%lo:53",
                "0.0.0.0%wlan0:68",
                "[::ffff:192.0.2.1]%eth0:443",
                "*%eth0:68",
                "fe80::1]:1024",
                "[::]:*",
                "0.0.0.0:*",
                "192.0.2.1:53",
                "*:*",
            ]
            .map(String::from),
        );
        for addr in &addrs {
            assert_eq!(flow_spelling(addr), normalize_endpoint(addr), "{addr}");
        }
    }

    /// Every baselined metric must be consumed by an *active* rule whose
    /// verify condition is expressed in that metric or its σ form. This test
    /// caught `gateway.rtt` being learned every second by a rule that did not
    /// exist.
    #[test]
    fn every_baselined_metric_feeds_an_active_rule() {
        for (metric, rule_id) in BASELINED_METRICS {
            let rule = crate::diagnose::rules::lookup(rule_id).unwrap_or_else(|| {
                panic!("{metric} names rule {rule_id}, which is not in the catalogue")
            });
            assert!(
                rule.status.is_active(),
                "{metric} is baselined for {rule_id}, which is only Planned —                  the samples would never be read"
            );
            let verify = crate::diagnose::rules::default_verify(rule_id)
                .unwrap_or_else(|| panic!("{rule_id} has no verify condition"));
            let sigma_form = format!("{metric}_sigma");
            // A target's four stage timings share one verify: the worst σ.
            let shared =
                metric.starts_with("target.") && verify.metric == "target.worst_stage_sigma";
            assert!(
                verify.metric == *metric || verify.metric == sigma_form || shared,
                "{rule_id} verifies on {}, but {metric} is what gets baselined",
                verify.metric
            );
        }
    }

    /// What `dns.slow_resolver` judges and what its baseline learns are one
    /// number: the median of the newest closed window. Before a window has
    /// closed there is neither, whatever the cycles so far measured.
    #[test]
    fn the_judged_and_learned_dns_statistic_are_the_same() {
        let judged_and_learned = |app: &App| {
            let mut sampler = LiveSampler::new();
            let obs = sampler.sample(app, &app.diagnose.engine.settings().thresholds);
            let learned: Vec<f64> = sampler
                .readings(app)
                .into_iter()
                .filter(|r| r.metric == "dns.rtt_p50")
                .map(|r| r.value)
                .collect();
            (
                obs.dns.expect("the resolver was probed").rtt_p50_ms,
                learned,
            )
        };

        let app = probes_off_app((Some(1.0), 0.0));
        assert_eq!(judged_and_learned(&app), (None, vec![]));

        let mut status = (*app.health_prober.status()).clone();
        status.dns_rtt_window = Some(crate::collectors::health::DnsRttWindow {
            p50_ms: Some(7.0),
            cycles: 6,
            answered: 6,
            secs: 30,
        });
        status.completed.dns_window = status.completed.dns;
        app.health_prober.publish_for_test(status.clone());
        assert_eq!(judged_and_learned(&app), (Some(7.0), vec![7.0]));

        // The resolver went mostly unanswered: no speed to judge or learn.
        status.dns_rtt_window = Some(crate::collectors::health::DnsRttWindow {
            p50_ms: None,
            cycles: 6,
            answered: 2,
            secs: 30,
        });
        app.health_prober.publish_for_test(status);
        assert_eq!(judged_and_learned(&app), (None, vec![]));
    }

    #[test]
    fn readings_and_baselined_metrics_agree() {
        // The names `readings()` emits must be exactly the ones declared.
        let declared: Vec<&str> = BASELINED_METRICS.iter().map(|(m, _)| *m).collect();
        for m in ["dns.rtt_p50", "gateway.rtt", "path.rtt"] {
            assert!(declared.contains(&m), "{m} is emitted but not declared");
        }
        for m in [
            "target.resolve_ms",
            "target.connect_ms",
            "target.tls_ms",
            "target.ttfb_ms",
        ] {
            assert!(declared.contains(&m), "{m} is emitted but not declared");
        }
        assert_eq!(declared.len(), 7);
    }
}

fn coverage_hints(
    app: &App,
) -> std::collections::BTreeMap<String, (super::coverage::Availability, String)> {
    use super::coverage::Availability;
    let mut hints = std::collections::BTreeMap::new();
    for rule in ["ipv6.broken", "captive.portal", "pmtu.blackhole"] {
        if let Err(error) = app.user_config.diagnose_probes.validate(rule) {
            hints.insert(rule.into(), (Availability::NotConfigured, error));
        }
    }
    // Before configuration: no setting makes it runnable here, so the row
    // must not say "press t".
    if !cfg!(target_os = "linux") {
        hints.insert(
            "ipv6.broken".into(),
            (
                Availability::Unsupported,
                super::active::IPV6_UNSUPPORTED.into(),
            ),
        );
    }
    if !super::active::PMTU_SUPPORTED {
        hints.insert(
            "pmtu.blackhole".into(),
            (
                Availability::Unsupported,
                super::active::PMTU_UNSUPPORTED.into(),
            ),
        );
    }
    let tcp_status = if !crate::collectors::tcp_info::platform_supported() {
        Some((
            Availability::Unsupported,
            "TCP kernel collector is not implemented on this platform".into(),
        ))
    } else {
        match app.tcp_info.outcome() {
            Some(Err(error)) => Some((
                if error.starts_with("PermissionDenied:") {
                    Availability::PermissionDenied
                } else {
                    Availability::CollectorFailed
                },
                error,
            )),
            Some(Ok(())) if app.tcp_info.snapshot().is_empty() => Some((
                Availability::NoSubjects,
                "successful TCP dump contained no established sockets in this network namespace"
                    .into(),
            )),
            None => Some((
                Availability::NotMeasured,
                "first TCP kernel dump has not completed".into(),
            )),
            _ => None,
        }
    };
    let flows = app.tcp_info.snapshot();
    if !flows.is_empty() {
        if flows.values().all(|s| s.rwnd.is_none()) {
            hints.insert(
                "tcp.zero_window".into(),
                (
                    Availability::Unsupported,
                    "the kernel TCP dump does not expose receive windows for observed sockets"
                        .into(),
                ),
            );
        }
        if flows.values().all(|s| s.total_retrans.is_none()) {
            hints.insert("tcp.retrans_burst".into(), (Availability::Unsupported, "the kernel TCP dump does not expose retransmission counters for observed sockets".into()));
        }
    }
    if let Some(status) = tcp_status {
        for rule in [
            "tcp.bufferbloat_remote",
            "tcp.retrans_burst",
            "tcp.zero_window",
        ] {
            hints.insert(rule.into(), status.clone());
        }
    }
    match app.health_prober.nat_outcome() {
        Some(Err(error)) => {
            hints.insert(
                "nat.symmetric".into(),
                (Availability::CollectorFailed, error),
            );
        }
        None => {
            hints.insert(
                "nat.symmetric".into(),
                (
                    Availability::NotMeasured,
                    "scheduled STUN measurement has not completed".into(),
                ),
            );
        }
        _ => {}
    }
    if !app.health_prober.third_party_probes() {
        use crate::collectors::health::PROBES_OFF;
        for (rule, what) in [
            ("nat.symmetric", "no STUN mapping is requested"),
            (
                "dns.hijack_suspect",
                "the resolver's answers are not compared with a reference",
            ),
            (
                "gateway.unreachable",
                "nothing beyond the gateway is probed, so a quiet router cannot be told from a dead one",
            ),
            (
                "tcp.bufferbloat_local",
                "the load test times connections to 1.1.1.1 and uploads to Cloudflare",
            ),
        ] {
            hints.insert(
                rule.into(),
                (Availability::NotMeasured, format!("{PROBES_OFF}: {what}")),
            );
        }
    }
    if !app.user_config.diagnose_targets.is_empty()
        && app.user_config.diagnose_targets.iter().all(|t| !t.enabled)
    {
        for rule in super::rules::CATALOGUE
            .iter()
            .filter(|r| r.id.starts_with("target."))
        {
            hints.insert(rule.id.into(), (Availability::NotApplicable, "all configured targets are disabled; select one with [/] and press d to enable it".into()));
        }
    }
    let errors = super::targets::validation_errors(&app.user_config.diagnose_targets);
    if !errors.is_empty() {
        for rule in super::rules::CATALOGUE
            .iter()
            .filter(|r| r.id.starts_with("target."))
        {
            hints.insert(
                rule.id.into(),
                (Availability::NotConfigured, errors.join("; ")),
            );
        }
    }
    if app.user_config.diagnose_targets.is_empty() {
        for rule in super::rules::CATALOGUE
            .iter()
            .filter(|r| r.id.starts_with("target."))
        {
            hints.insert(
                rule.id.into(),
                (
                    Availability::NotConfigured,
                    "no [[diagnose_targets]] entries in config.toml".into(),
                ),
            );
        }
    }
    if app
        .interface_info
        .iter()
        .any(|i| i.name == app.capture_interface && i.is_wireless == Some(true))
    {
        hints.insert(
            "iface.saturated".into(),
            (
                Availability::Unsupported,
                "wireless usable capacity is not measured; PHY rate is not an internet speed limit"
                    .into(),
            ),
        );
    }
    hints
}

#[derive(Debug, Default)]
struct RetransWindow {
    samples: std::collections::VecDeque<(Instant, u32)>,
}
impl RetransWindow {
    fn observe(&mut self, at: Instant, total: u32) -> Option<u32> {
        if self
            .samples
            .back()
            .is_some_and(|(old_at, old)| at < *old_at || total < *old)
        {
            self.samples.clear();
        }
        if self.samples.back().is_none_or(|(last, _)| *last != at) {
            self.samples.push_back((at, total));
        }
        while self.samples.len() > 2
            && self
                .samples
                .get(1)
                .is_some_and(|(t, _)| at.duration_since(*t).as_secs() >= 60)
        {
            self.samples.pop_front();
        }
        let (first_at, first) = self.samples.front()?;
        let elapsed = at.duration_since(*first_at).as_secs_f64();
        // Do not treat an old lifetime total, or a long sampling gap, as a burst.
        if !(60.0..=75.0).contains(&elapsed) {
            return None;
        }
        Some(((total - first) as f64 * 60.0 / elapsed).round() as u32)
    }
}

#[cfg(test)]
mod retrans_window_tests {
    use super::*;
    #[test]
    fn lifetime_counts_duplicates_and_resets_are_not_bursts() {
        let start = Instant::now();
        let mut window = RetransWindow::default();
        assert_eq!(window.observe(start, 1000), None);
        assert_eq!(window.observe(start, 1000), None);
        assert_eq!(
            window.observe(start + std::time::Duration::from_secs(60), 1000),
            Some(0)
        );
        assert_eq!(
            window.observe(start + std::time::Duration::from_secs(61), 1012),
            Some(12)
        );
        assert_eq!(
            window.observe(start + std::time::Duration::from_secs(62), 0),
            None
        );
        assert_eq!(
            window.observe(start + std::time::Duration::from_secs(162), 500),
            None
        );
    }
}
