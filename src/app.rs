use crate::collectors::config::ConfigCollector;
use crate::collectors::connections::{Connection, ConnectionCollector, ConnectionTimeline};
use crate::collectors::geo::GeoCache;
use crate::collectors::health::HealthProber;
use crate::collectors::incident::IncidentRecorder;
use crate::collectors::network_intel::{
    AlertSeverity, ConnAttemptEvent, InterfaceRateEvent, NetworkIntelCollector,
};
use crate::collectors::packets::PacketCollector;
use crate::collectors::process_bandwidth::ProcessBandwidthCollector;
use crate::collectors::traceroute::TracerouteRunner;
use crate::collectors::traffic::TrafficCollector;
use crate::collectors::whois::WhoisCache;
use crate::config::NetwatchConfig;
use crate::diagnose::controller::{
    apply_pending_remediation, diagnose_summary, export_diagnose_report, selected_issue_id,
    stage_remediation, DiagnoseController,
};
use crate::event::{AppEvent, EventHandler};
use crate::platform::{self, InterfaceInfo};
use crate::state::{AppCaches, AppUiState};
use crate::theme::Theme;
use crate::ui;
use anyhow::Result;
use crossterm::event::{KeyCode, KeyModifiers, MouseButton, MouseEventKind};
use ratatui::prelude::*;
use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

const RTT_SPARKLINE_SAMPLES: usize = 20;
/// Cap distinct remote IPs whose RTT history we retain. The per-IP VecDeque is
/// already capped by RTT_SPARKLINE_SAMPLES; this caps the *number of keys* so
/// long-running sessions across many remotes don't grow `rtt_history`
/// unbounded. FIFO eviction via `rtt_history_order`.
const MAX_RTT_HISTORY_IPS: usize = 256;
const PAGE_SCROLL: usize = 10;

/// Acquire a lock, recovering gracefully if it's poisoned by a panicked thread.
/// Logs the poisoning event and continues with stale data rather than crashing.
/// Use this instead of `lock().unwrap()` for any lock that might be held by a
/// background collector thread (which could panic and poison the lock).
pub(crate) fn safe_lock<'a, T>(
    mutex: &'a std::sync::Mutex<T>,
    context: &str,
) -> std::sync::MutexGuard<'a, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::error!(target: "netwatch::lock", context = %context, "mutex poisoned by crashed thread; using stale data");
            poisoned.into_inner()
        }
    }
}

/// Read-side counterpart to `safe_lock` for `RwLock`. Recovers from a poisoned
/// lock by logging and yielding the stale-but-readable inner guard.
pub(crate) fn safe_read<'a, T>(
    lock: &'a std::sync::RwLock<T>,
    context: &str,
) -> std::sync::RwLockReadGuard<'a, T> {
    match lock.read() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::error!(target: "netwatch::lock", context = %context, "rwlock poisoned by crashed thread; reading stale data");
            poisoned.into_inner()
        }
    }
}

/// Write-side counterpart to `safe_lock` for `RwLock`. Recovers from a
/// poisoned lock by logging and yielding the inner guard so we can overwrite
/// whatever stale state was left behind by the panicked thread.
pub(crate) fn safe_write<'a, T>(
    lock: &'a std::sync::RwLock<T>,
    context: &str,
) -> std::sync::RwLockWriteGuard<'a, T> {
    match lock.write() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::error!(target: "netwatch::lock", context = %context, "rwlock poisoned by crashed thread; overwriting with fresh data");
            poisoned.into_inner()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineWindow {
    Min1,
    Min5,
    Min15,
    Min30,
    Hour1,
}

impl TimelineWindow {
    pub const ALL: [Self; 5] = [
        Self::Min1,
        Self::Min5,
        Self::Min15,
        Self::Min30,
        Self::Hour1,
    ];

    pub fn seconds(&self) -> u64 {
        match self {
            Self::Min1 => 60,
            Self::Min5 => 300,
            Self::Min15 => 900,
            Self::Min30 => 1800,
            Self::Hour1 => 3600,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Min1 => "1m",
            Self::Min5 => "5m",
            Self::Min15 => "15m",
            Self::Min30 => "30m",
            Self::Hour1 => "1h",
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Min1 => Self::Min5,
            Self::Min5 => Self::Min15,
            Self::Min15 => Self::Min30,
            Self::Min30 => Self::Hour1,
            Self::Hour1 => Self::Min1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamDirectionFilter {
    Both,
    AtoB,
    BtoA,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineFilter {
    /// All but routine connections: what the tab opens on.
    Notable,
    All,
    Crit,
    Warn,
    Conn,
    Dns,
    Rtt,
    Iface,
}

impl TimelineFilter {
    pub fn label(self) -> &'static str {
        match self {
            TimelineFilter::Notable => "notable",
            TimelineFilter::All => "all",
            TimelineFilter::Crit => "crit",
            TimelineFilter::Warn => "warn",
            TimelineFilter::Conn => "conn",
            TimelineFilter::Dns => "dns",
            TimelineFilter::Rtt => "rtt",
            TimelineFilter::Iface => "iface",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            TimelineFilter::Notable => TimelineFilter::All,
            TimelineFilter::All => TimelineFilter::Crit,
            TimelineFilter::Crit => TimelineFilter::Warn,
            TimelineFilter::Warn => TimelineFilter::Conn,
            TimelineFilter::Conn => TimelineFilter::Dns,
            TimelineFilter::Dns => TimelineFilter::Rtt,
            TimelineFilter::Rtt => TimelineFilter::Iface,
            TimelineFilter::Iface => TimelineFilter::Notable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsRange {
    Min1,
    Min5,
    Min15,
    Hour1,
    Hour24,
    Session,
}

impl StatsRange {
    pub fn label(self) -> &'static str {
        match self {
            StatsRange::Min1 => "1m",
            StatsRange::Min5 => "5m",
            StatsRange::Min15 => "15m",
            StatsRange::Hour1 => "1h",
            StatsRange::Hour24 => "24h",
            StatsRange::Session => "session",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            StatsRange::Min1 => StatsRange::Min5,
            StatsRange::Min5 => StatsRange::Min15,
            StatsRange::Min15 => StatsRange::Hour1,
            StatsRange::Hour1 => StatsRange::Hour24,
            StatsRange::Hour24 => StatsRange::Session,
            StatsRange::Session => StatsRange::Min1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionStateFilter {
    All,
    Established,
    Listen,
    TimeWait,
}

impl ConnectionStateFilter {
    pub fn label(self) -> &'static str {
        match self {
            ConnectionStateFilter::All => "all",
            ConnectionStateFilter::Established => "established",
            ConnectionStateFilter::Listen => "listen",
            ConnectionStateFilter::TimeWait => "time-wait",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            ConnectionStateFilter::All => ConnectionStateFilter::Established,
            ConnectionStateFilter::Established => ConnectionStateFilter::Listen,
            ConnectionStateFilter::Listen => ConnectionStateFilter::TimeWait,
            ConnectionStateFilter::TimeWait => ConnectionStateFilter::All,
        }
    }

    pub fn matches(self, state: &str) -> bool {
        match self {
            ConnectionStateFilter::All => true,
            ConnectionStateFilter::Established => state == "ESTABLISHED",
            ConnectionStateFilter::Listen => state == "LISTEN",
            ConnectionStateFilter::TimeWait => state == "TIME_WAIT" || state == "TIME-WAIT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionGroup {
    Process,
    Remote,
    None,
}

impl ConnectionGroup {
    pub fn label(self) -> &'static str {
        match self {
            ConnectionGroup::Process => "process",
            ConnectionGroup::Remote => "remote",
            ConnectionGroup::None => "none",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            ConnectionGroup::Process => ConnectionGroup::Remote,
            ConnectionGroup::Remote => ConnectionGroup::None,
            ConnectionGroup::None => ConnectionGroup::Process,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceFilter {
    Active,
    All,
    Wifi,
    Vpn,
    Idle,
}

impl InterfaceFilter {
    pub fn label(self) -> &'static str {
        match self {
            InterfaceFilter::Active => "active",
            InterfaceFilter::All => "all",
            InterfaceFilter::Wifi => "wifi",
            InterfaceFilter::Vpn => "vpn",
            InterfaceFilter::Idle => "idle",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            InterfaceFilter::Active => InterfaceFilter::All,
            InterfaceFilter::All => InterfaceFilter::Wifi,
            InterfaceFilter::Wifi => InterfaceFilter::Vpn,
            InterfaceFilter::Vpn => InterfaceFilter::Idle,
            InterfaceFilter::Idle => InterfaceFilter::Active,
        }
    }
}

/// Which of the two top-level views is rendering.
///
/// Lite is a deliberate counterpart to the full tabbed TUI: one screen at
/// 80×24 answering "what's using my network, and is my connection OK?" It is
/// **opt-in only** — entered with `--lite` or toggled with `L`, never
/// auto-selected by terminal size. Both views share the same collectors and
/// the same tick loop, so toggling is instant and no history is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewMode {
    #[default]
    Full,
    Lite,
    /// The high-density four-box screen. Like Lite it is opt-in and shares the
    /// same collectors and tick loop, so cycling between views is instant and
    /// loses no history. See [`crate::ui::dense`].
    Dense,
}

/// Config / CLI spellings, in cycle order. `V` walks this list.
pub const VIEW_MODE_NAMES: &[&str] = &["full", "lite", "dense"];

impl ViewMode {
    pub fn name(self) -> &'static str {
        match self {
            ViewMode::Full => "full",
            ViewMode::Lite => "lite",
            ViewMode::Dense => "dense",
        }
    }

    pub fn by_name(name: &str) -> ViewMode {
        match name.to_lowercase().as_str() {
            "lite" => ViewMode::Lite,
            "dense" => ViewMode::Dense,
            _ => ViewMode::Full,
        }
    }

    /// Next view in cycle order — what `V` does.
    pub fn next(self) -> ViewMode {
        match self {
            ViewMode::Full => ViewMode::Lite,
            ViewMode::Lite => ViewMode::Dense,
            ViewMode::Dense => ViewMode::Full,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tab {
    Dashboard,
    Connections,
    Interfaces,
    Packets,
    Stats,
    Topology,
    Timeline,
    Processes,
    /// Issue → cause → remediation → report. Replaced the standalone Insights
    /// tab: the AI narrative is commentary on findings, so it belongs beside
    /// them rather than in a tab of its own where it was the only thing on
    /// screen with an opinion and nothing to base it on.
    Diagnose,
    Egress,
}

impl Tab {
    /// Every tab, in tab-bar order.
    pub const ALL: &'static [Tab] = &[
        Tab::Dashboard,
        Tab::Connections,
        Tab::Interfaces,
        Tab::Packets,
        Tab::Stats,
        Tab::Topology,
        Tab::Timeline,
        Tab::Processes,
        Tab::Diagnose,
        Tab::Egress,
    ];
}

use crate::sort::{SortColumn, TabSortState};

/// Where exports land: the user's home directory, falling back to the working
/// directory when there isn't one.
///
/// `dirs::home_dir()` rather than `$HOME` because `HOME` is normally unset on
/// Windows, where the old fallback quietly wrote exports into whatever the
/// working directory happened to be. The rest of the codebase already resolves
/// paths through `dirs` (see `config.rs` and `egress::default_policy_path`);
/// this brings the three export sites in line.
/// Where exports land.
///
/// Dedicated export directory, prepared at bootstrap and granted explicitly.
pub(crate) fn export_dir() -> std::path::PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("netwatch")
        .join("exports")
}

pub fn sort_columns_for_tab(tab: Tab) -> &'static [SortColumn] {
    match tab {
        Tab::Dashboard => crate::ui::dashboard::COLUMNS,
        Tab::Connections => crate::ui::connections::COLUMNS,
        Tab::Interfaces => crate::ui::interfaces::COLUMNS,
        Tab::Processes => crate::ui::processes::COLUMNS,
        Tab::Egress => crate::ui::egress::COLUMNS,
        _ => &[],
    }
}

pub fn default_sort_states() -> HashMap<Tab, TabSortState> {
    let mut m = HashMap::new();
    m.insert(Tab::Dashboard, crate::ui::dashboard::DEFAULT_SORT);
    m.insert(Tab::Connections, crate::ui::connections::DEFAULT_SORT);
    m.insert(Tab::Interfaces, crate::ui::interfaces::DEFAULT_SORT);
    m.insert(Tab::Processes, crate::ui::processes::DEFAULT_SORT);
    m.insert(Tab::Egress, crate::ui::egress::DEFAULT_SORT);
    m
}

/// Record one RTT sample for `remote_ip`, capping both the per-IP
/// VecDeque to `RTT_SPARKLINE_SAMPLES` entries and the overall IP-key
/// count to `MAX_RTT_HISTORY_IPS` via FIFO eviction through `order`.
///
/// Extracted from `App::sample_rtt_from_streams` so the cap logic is
/// directly unit-testable without standing up a full PacketCollector.
pub(crate) fn record_rtt_sample(
    history: &mut HashMap<String, VecDeque<f64>>,
    order: &mut VecDeque<String>,
    remote_ip: &str,
    rtt_ms: f64,
) {
    use std::collections::hash_map::Entry;
    let is_new = matches!(history.entry(remote_ip.to_string()), Entry::Vacant(_));
    let h = history
        .entry(remote_ip.to_string())
        .or_insert_with(|| VecDeque::with_capacity(RTT_SPARKLINE_SAMPLES + 1));
    h.push_back(rtt_ms);
    if h.len() > RTT_SPARKLINE_SAMPLES {
        h.pop_front();
    }
    if is_new {
        order.push_back(remote_ip.to_string());
        while history.len() > MAX_RTT_HISTORY_IPS {
            match order.pop_front() {
                Some(old_ip) => {
                    history.remove(&old_ip);
                }
                None => break,
            }
        }
    }
}

/// Per-tab scroll positions and selection state.
#[derive(Default)]
pub struct UiScrollState {
    pub connection_scroll: usize,
    /// Cursor in the dashboard's connections panel, or `None` when the reader
    /// has not moved it.
    ///
    /// `Option` rather than a plain index because the dashboard is a screen
    /// people mostly *look* at: a permanently highlighted row would be a
    /// cursor pointing at nothing anyone asked about. It appears on the first
    /// arrow key and goes away again off the top.
    pub dashboard_conn_scroll: Option<usize>,
    pub packet_scroll: usize,
    pub packet_selected: Option<u64>,
    pub stream_scroll: usize,
    pub stats_scroll: usize,
    pub help_scroll: usize,
    pub topology_scroll: usize,
    pub traceroute_scroll: usize,
    /// Where the Timeline's cursor is. `None` follows now.
    pub timeline_cursor: Option<crate::ui::timeline::TimelineCursor>,
    pub process_scroll: usize,
    pub insights_scroll: usize,
    pub egress_scroll: usize,
}

pub struct App {
    pub traffic: TrafficCollector,
    pub interface_info: Vec<InterfaceInfo>,
    pub connection_collector: ConnectionCollector,
    pub config_collector: ConfigCollector,
    pub health_prober: HealthProber,
    /// Writes the uptime log; inert until `bootstrap::start` turns it on for
    /// a live TUI or daemon session.
    pub uptime: crate::uptime::Monitor,
    pub packet_collector: PacketCollector,
    pub session_started_at: std::time::Instant,
    /// The same on the wall clock. An `Instant` does not count the time a
    /// machine sleeps, so one cannot be worked out from the other.
    pub started_clock: jiff::ZonedDateTime,
    /// When this machine last woke up, if it has slept.
    woke_at: Option<std::time::Instant>,
    /// Both clocks at the latest refresh.
    clocks: (std::time::Instant, std::time::SystemTime),
    /// Interface traffic ten times a second, for the graphs.
    pub pulse: crate::collectors::pulse::Pulse,
    /// When the latest refresh was due. Its readings are placed there and not
    /// at the few milliseconds later they were taken, or every one would
    /// shift the whole record a little.
    graph_clock: std::time::Instant,
    /// Where graphs that are still filling their window start.
    graph_origin: std::time::Instant,
    /// When the latest refresh really was.
    refreshed_at: Option<std::time::Instant>,
    /// What "now" is to the frame being drawn, set by the terminal loop. It
    /// stands still while paused.
    view_time: Option<std::time::Instant>,
    pub capture_interface: String,
    /// The interface the default route left by when netwatch started: the one
    /// the gateway and the resolvers belong to.
    pub default_route_dev: Option<String>,
    pub bpf_filter_active: Option<String>,
    pub incident_recorder: IncidentRecorder,
    pub capture_export: Option<ui::capture_export::Dialog>,
    pub geo_cache: GeoCache,
    pub whois_cache: WhoisCache,
    pub traceroute_runner: TracerouteRunner,
    pub connection_timeline: ConnectionTimeline,
    pub network_intel: NetworkIntelCollector,
    /// Observe-mode egress profiles (Horizon 3): per-process `{SNI, ASN,
    /// port}` baselines learned from the live connection table.
    pub egress_profiler: crate::collectors::egress::EgressProfiler,
    intel_last_pkt_id: u64,
    /// Counts over time, for the Stats tab's ranges.
    pub range_stats: crate::collectors::range_stats::RangeStats,
    /// DNS messages seen in capture since the flow log last took them. `None`
    /// unless the daemon's flow log asked for them.
    pub(crate) dns_tap: Option<Vec<crate::collectors::flow_log::DnsWire>>,
    /// Linux-only kernel attribution path. Holds the SDK's `EventSource`
    /// (loaded BPF program + reader thread) and an `EbpfAttributor` cache
    /// the connection collector overlays onto lsof/ss-derived rows. None
    /// when the SDK couldn't open the BPF object (non-Linux, no CAP_BPF,
    /// missing pre-built BPF artifact, etc.); the failure reason is
    /// preserved in `ebpf_init_error` for UI display.
    #[cfg(feature = "ebpf")]
    pub conn_tracker: Option<crate::ebpf::conn_tracker::ConnTracker>,
    /// Stringified `EbpfError` from the failed `ConnTracker::start()` call,
    /// surfaced by `attribution_status()` so the Connections header can
    /// tell users why eBPF fell back to lsof. Read only by the
    /// non-macOS branch of `attribution_status()`; on macOS PKTAP wins
    /// and this stays unread, hence the lint allowance.
    #[cfg(feature = "ebpf")]
    #[allow(dead_code)]
    ebpf_init_error: Option<String>,
    info_tick: u32,
    conn_tick: u32,
    health_tick: u32,
    pub user_config: NetwatchConfig,
    /// Cross-cutting bounded caches (RTT/sparkline history, iface events,
    /// bookmarks, etc.). See [`AppCaches`].
    pub caches: AppCaches,
    /// All UI-controlled state: tab, scroll, filters, modals, settings
    /// cursor + status messages. See [`AppUiState`].
    pub ui: AppUiState,
    pub theme: Theme,
    pub graph_style: crate::graph::GraphStyle,
    /// Kernel TCP state (cwnd / ssthresh / mss / rwnd) per flow, refreshed in
    /// every view. Diagnose judges sockets from it and the Dense view prints
    /// it. Linux and macOS populate it: see [`crate::collectors::tcp_info`].
    pub tcp_info: crate::collectors::tcp_info::TcpInfoCollector,
    pub process_bandwidth: ProcessBandwidthCollector,
    pub insights_collector: Option<crate::collectors::insights::InsightsCollector>,
    incident_capture_started: bool,
    /// macOS PKTAP-based per-packet attribution. Spawned at startup; kept
    /// here so it stops cleanly when the App drops. None on non-macOS or
    /// when pktap couldn't be opened (e.g. no root).
    #[cfg(target_os = "macos")]
    pktap_handle: Option<crate::platform::pktap::PktapHandle>,
    /// Outcome of the post-startup sandbox apply. Populated by
    /// `app::run` after explicit worker startup. Surfaced in Settings; this
    /// does not report worker resource readiness or confinement.
    pub sandbox_report: crate::sandbox::Report,
    workers_started: bool,
    /// Issue detection, baselines and remediation. See [`DiagnoseController`].
    pub diagnose: DiagnoseController,
}

/// State of the PKTAP attribution path for status display. macOS-only;
/// other platforms always report `NotApplicable` so the renderer can
/// branch on this once without `cfg`-gating the call sites.
#[derive(Debug, Clone)]
pub enum PktapStatus {
    /// Not running on macOS (Linux/Windows have no PKTAP equivalent yet).
    NotApplicable,
    /// PKTAP attributor is running; kernel attribution is being applied.
    Active,
    /// Attributor failed to start. Carries the libpcap/setup error so the
    /// UI can show users why attribution silently fell back to lsof.
    Failed(String),
}

/// Unified kernel-attribution status for the Connections header. Picks
/// PKTAP on macOS and eBPF on Linux+ebpf so the renderer doesn't need
/// platform-specific branches; the strings carry the source name so the
/// header can say `attribution: pktap` vs `attribution: ebpf` without
/// hard-coding them.
#[derive(Debug, Clone)]
pub enum AttributionStatus {
    /// No kernel attribution path configured — lsof/ss is the only source.
    Lsof,
    /// Kernel attribution active. Carries the source name, e.g. "pktap".
    Active(&'static str),
    /// Kernel attribution attempted but failed at startup. First field is
    /// the source name, second the failure reason.
    Failed(&'static str, String),
}

/// How long the TUI shows the row saying its config has keys it ignored. Long
/// enough to read once the first screen has settled, and Settings keeps the list.
const CONFIG_NOTICE_FOR: std::time::Duration = std::time::Duration::from_secs(30);

impl App {
    /// What config.toml and egress-policy.toml should have their owner told, as
    /// of the last time each was read.
    pub fn config_warnings(&self) -> impl Iterator<Item = &crate::config::ConfigWarning> {
        self.user_config
            .load_warnings
            .iter()
            .chain(self.egress_profiler.policy_warnings())
    }

    /// Reads the config again after main has. One that stopped loading in
    /// between is an error here too, before any worker starts.
    fn prepare() -> Result<Self> {
        Ok(Self::prepare_with_config(NetwatchConfig::load()?))
    }

    /// Construct shared application state without starting workers. Native
    /// frontends must call runtime::bootstrap::start on their runtime thread.
    pub fn prepare_with_config(user_config: NetwatchConfig) -> Self {
        let interface_info = platform::collect_interface_info().unwrap_or_default();
        let mut config_collector = ConfigCollector::new();
        config_collector.update();

        let default_route_dev = platform::default_route_interface();
        // Use config capture_interface if set, otherwise auto-detect
        let capture_interface = if !user_config.capture_interface.is_empty() {
            user_config.capture_interface.clone()
        } else {
            Self::pick_capture_interface(&interface_info, default_route_dev.as_deref())
        };

        // Apply BPF filter from config
        let bpf_filter_active = if user_config.bpf_filter.is_empty() {
            None
        } else {
            Some(user_config.bpf_filter.clone())
        };

        let theme = crate::theme::by_name(&user_config.theme);
        let graph_style = crate::graph::by_name(&user_config.graph_style);

        let insights_collector = if user_config.insights_enabled {
            Some(crate::collectors::insights::InsightsCollector::new(
                &user_config.insights_model,
                &user_config.insights_endpoint,
            ))
        } else {
            None
        };

        let mut network_intel = NetworkIntelCollector::new();
        network_intel.set_bandwidth_threshold(user_config.alerts.bandwidth_threshold);

        let packet_collector = PacketCollector::new();
        let connection_collector =
            ConnectionCollector::new(Arc::clone(&packet_collector.stream_tracker))
                .with_capture_stats(Arc::clone(&packet_collector.stats));

        // Capture a /proc attribution snapshot NOW — before the sandbox is
        // applied (app::run does that after explicit worker startup). Landlock's
        // process-introspection scoping may block later validation. This snapshot
        // is only a short-lived hint: unverified or expired entries remain unknown.
        #[cfg(target_os = "linux")]
        let connection_collector = {
            let snapshot = crate::collectors::connections::capture_proc_snapshot();
            // The broker thread starts here, unconfined, because workers that
            // poll sockets run sandboxed and cannot read other processes' fds.
            let broker = crate::collectors::connections::ProcBroker::start(
                std::time::Duration::from_millis(user_config.refresh_rate_ms.clamp(500, 5000)),
            );
            connection_collector
                .with_proc_snapshot(Arc::new(snapshot))
                .with_proc_broker(broker)
        };

        let ui = AppUiState::from_config(&user_config);
        let diagnose = DiagnoseController::new(&user_config.diagnose_thresholds);

        Self {
            default_route_dev,
            traffic: TrafficCollector::new(),
            interface_info,
            connection_collector,
            config_collector,
            health_prober: HealthProber::with_third_party_probes(user_config.third_party_probes),
            uptime: crate::uptime::Monitor::new(None),
            packet_collector,
            session_started_at: std::time::Instant::now(),
            started_clock: jiff::ZonedDateTime::now(),
            woke_at: None,
            clocks: (std::time::Instant::now(), std::time::SystemTime::now()),
            pulse: Default::default(),
            graph_clock: std::time::Instant::now(),
            graph_origin: std::time::Instant::now(),
            refreshed_at: None,
            view_time: None,
            capture_interface,
            bpf_filter_active,
            incident_recorder: IncidentRecorder::new(),
            capture_export: None,
            geo_cache: {
                let (db, asn) = user_config.geoip_paths();
                GeoCache::with_mmdb(&db, &asn)
            },
            whois_cache: WhoisCache::new(),
            traceroute_runner: TracerouteRunner::new(),
            connection_timeline: ConnectionTimeline::new(),
            network_intel,
            egress_profiler: {
                let mut p = crate::collectors::egress::EgressProfiler::with_default_policy();
                p.set_violation_cooldown(user_config.egress_violation_cooldown_secs);
                p
            },
            intel_last_pkt_id: 0,
            range_stats: crate::collectors::range_stats::RangeStats::new(std::time::Instant::now()),
            dns_tap: None,
            #[cfg(feature = "ebpf")]
            conn_tracker: None,
            #[cfg(feature = "ebpf")]
            ebpf_init_error: None,
            info_tick: 0,
            conn_tick: 0,
            health_tick: 0,
            user_config,
            caches: AppCaches::default(),
            ui,
            theme,
            graph_style,
            tcp_info: crate::collectors::tcp_info::TcpInfoCollector::new(),
            process_bandwidth: ProcessBandwidthCollector::new(),
            insights_collector,
            incident_capture_started: false,
            #[cfg(target_os = "macos")]
            pktap_handle: None,
            sandbox_report: crate::sandbox::Report::default(),
            workers_started: false,
            diagnose,
        }
    }

    /// Start persistent workers through their policy entry boundaries.
    /// Capture opens its resource before entering. eBPF loads inside the policy;
    /// the SDK's reader inherits it but keeps the load capabilities, because it
    /// has no entry hook of its own.
    pub(crate) fn start_workers(&mut self) {
        if self.workers_started {
            return;
        }
        self.workers_started = true;
        self.packet_collector.dns_cache.start();
        if let Some(collector) = &mut self.insights_collector {
            collector.start();
        }
        if !self.user_config.tls_keylog_path.trim().is_empty() {
            self.packet_collector
                .configure_tls_keylog(Some(std::path::PathBuf::from(
                    &self.user_config.tls_keylog_path,
                )));
        }
        self.packet_collector
            .start_capture(&self.capture_interface, self.bpf_filter_active.as_deref());
        #[cfg(target_os = "macos")]
        {
            let handle = crate::platform::pktap::spawn();
            self.connection_collector
                .attach_pktap(Arc::clone(&handle.attributor));
            self.pktap_handle = Some(handle);
        }
        // The tracker enters the sandbox itself, loads with the capabilities
        // the load needs, and drops them before reading an event — so this no
        // longer refuses whenever the sandbox is on. See `ConnTracker::start`.
        #[cfg(feature = "ebpf")]
        match crate::ebpf::conn_tracker::ConnTracker::start().map_err(|e| e.to_string()) {
            Ok(tracker) => {
                self.connection_collector
                    .attach_ebpf(Arc::clone(&tracker.attributor));
                self.conn_tracker = Some(tracker);
            }
            Err(error) => {
                tracing::warn!(target: "netwatch::ebpf", %error, "eBPF startup failed; falling back to socket polling");
                self.ebpf_init_error = Some(error.to_string());
            }
        }
        self.whois_cache.start();
    }

    /// State of the PKTAP attribution path for the Connections header.
    /// Always `NotApplicable` on non-macOS.
    #[cfg(target_os = "macos")]
    pub fn pktap_status(&self) -> PktapStatus {
        match self.pktap_handle.as_ref() {
            None => PktapStatus::NotApplicable,
            Some(h) => match h.startup_error() {
                Some(err) => PktapStatus::Failed(err),
                None => PktapStatus::Active,
            },
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn pktap_status(&self) -> PktapStatus {
        PktapStatus::NotApplicable
    }

    /// Unified kernel-attribution status for the Connections header. Returns
    /// the PKTAP status on macOS, the eBPF status on Linux+ebpf, or
    /// `NotApplicable` everywhere else. The renderer can branch on this
    /// once instead of cfg-gating call sites.
    pub fn attribution_status(&self) -> AttributionStatus {
        #[cfg(target_os = "macos")]
        {
            match self.pktap_status() {
                PktapStatus::NotApplicable => AttributionStatus::Lsof,
                PktapStatus::Active => AttributionStatus::Active("pktap"),
                PktapStatus::Failed(e) => AttributionStatus::Failed("pktap", e),
            }
        }
        #[cfg(all(not(target_os = "macos"), feature = "ebpf"))]
        {
            match (self.conn_tracker.as_ref(), self.ebpf_init_error.as_ref()) {
                (Some(_), _) => AttributionStatus::Active("ebpf"),
                (None, Some(err)) => AttributionStatus::Failed("ebpf", err.clone()),
                // Defensive: if neither tracker nor error are present
                // something's wrong with init logic — surface that.
                (None, None) => AttributionStatus::Failed("ebpf", "init never attempted".into()),
            }
        }
        #[cfg(all(not(target_os = "macos"), not(feature = "ebpf")))]
        {
            AttributionStatus::Lsof
        }
    }

    pub fn sort_column_index(&self, tab: Tab) -> Option<usize> {
        self.ui.sort_states.get(&tab).map(|s| s.column)
    }

    pub fn sort_indicator(&self, tab: Tab, col: usize) -> &str {
        if self.sort_column_index(tab) == Some(col) {
            let ascending = self
                .ui
                .sort_states
                .get(&tab)
                .map(|s| s.ascending)
                .unwrap_or(true);
            if ascending {
                " ▲"
            } else {
                " ▼"
            }
        } else {
            ""
        }
    }

    /// Render-time graph options bundle. Built once per render path
    /// from `user_config.graph_fade` + `theme.bg`; passed to every
    /// `graph::render` / `graph::render_with_max` call site so a single
    /// config toggle drives the entire UI.
    pub fn graph_opts(&self) -> crate::graph::GraphOpts {
        crate::graph::GraphOpts {
            fade: self.user_config.graph_fade,
            bg: self.theme.bg,
            turn: None,
            terminal_palette: self.theme.defers_to_terminal(),
            baseline: true,
        }
    }

    /// "Now" for a graph and its time axis: one moment for everything on the
    /// frame.
    pub fn graph_now(&self) -> std::time::Instant {
        self.view_time.unwrap_or_else(std::time::Instant::now)
    }

    fn start_frame(&mut self) -> std::time::Instant {
        let now = match self.view_time {
            // A key press redraws the screen, and must not move its graphs.
            _ if !self.user_config.graph_motion => self.graph_clock,
            Some(held) if self.ui.paused => held,
            _ => std::time::Instant::now(),
        };
        self.view_time = Some(now);
        now
    }

    fn graph_pace(&self) -> crate::graph::motion::Pace {
        use crate::graph::motion::{Pace, REMOTE, SMOOTHEST};
        let far = std::env::var_os("SSH_CONNECTION").is_some();
        if !self.user_config.graph_motion {
            Pace::Off
        } else if self.ui.paused || self.covered() {
            Pace::Held
        } else {
            Pace::Moving(if far { REMOTE } else { SMOOTHEST })
        }
    }

    /// The window of a graph that shows up to `full`: all there is to show,
    /// until there is that much. Every graph has the same start, so graphs of
    /// one length share a time axis.
    pub fn graph_span(&self, full: std::time::Duration) -> crate::graph::Stretch {
        self.stretch(crate::graph::Stretch::new(self.graph_from(), full))
    }

    fn stretch(&self, span: crate::graph::Stretch) -> crate::graph::Stretch {
        if self.user_config.graph_motion {
            span
        } else {
            let span = span.fixed();
            self.woke_at.map_or(span, |woke| span.after(woke))
        }
    }

    /// When the record starts: with the session, unless the histories go back
    /// further. The start must not move with the clock, or every graph would
    /// shift sideways when a refresh is late.
    fn graph_from(&self) -> std::time::Instant {
        let every = self.refresh_interval();
        let ticks = self.traffic.interfaces();
        let ticks = ticks.iter().map(|i| i.rx_history.len()).max().unwrap_or(0) as u32;
        let known = self.graph_origin.min(self.session_started_at);
        let from = match self.graph_clock.checked_sub(every * ticks) {
            Some(first) if first + every * 3 < known => first,
            _ => known,
        };
        // What came before a sleep is hours old, and would be drawn as if it
        // led straight up to now.
        self.woke_at.map_or(from, |woke| from.max(woke))
    }

    /// How far back the histories go.
    pub fn history_kept(&self) -> std::time::Duration {
        self.refresh_interval() * TOP_PROC_HISTORY_LEN as u32
    }

    /// Notice a sleep: the wall clock went on and the other did not.
    fn notice_sleep(&mut self, now: std::time::Instant, wall: std::time::SystemTime) {
        const SLEPT: std::time::Duration = std::time::Duration::from_secs(30);
        let awake = now.saturating_duration_since(self.clocks.0);
        let passed = wall.duration_since(self.clocks.1).unwrap_or_default();
        if passed > awake + SLEPT {
            self.woke_at = Some(now);
        }
        self.clocks = (now, wall);
    }

    /// The window of a graph that shows up to `full` of one program or radio,
    /// known since `from`. It starts there and not with the session, or most
    /// of the graph would be blank for something that has just turned up.
    pub fn graph_span_since(
        &self,
        from: std::time::Instant,
        full: std::time::Duration,
    ) -> crate::graph::Stretch {
        let kept = self.history_kept();
        let span = crate::graph::Stretch::new(from.max(self.graph_from()), full.min(kept));
        self.stretch(span.from_first())
    }

    /// The window of a graph `slots` wide that shows a refresh a slot, or
    /// everything kept if that is less.
    pub fn graph_span_for(&self, slots: usize) -> crate::graph::Stretch {
        let kept = std::time::Duration::from_secs(HISTORY_WINDOW_SECS - 5);
        self.graph_span((self.refresh_interval() * slots as u32).min(kept))
    }

    /// The window of a connection's rate history.
    pub fn conn_span(&self) -> crate::graph::Stretch {
        self.graph_span(self.refresh_interval() * TOP_CONN_HISTORY_LEN as u32)
    }

    /// How much of it there is, for a column header.
    pub fn conn_window(&self) -> String {
        let shown = self.conn_span().at(self.graph_now());
        crate::ui::lite::window_label(shown.as_millis() as usize, 1)
    }

    /// When the latest refresh was due.
    pub fn graph_tick(&self) -> std::time::Instant {
        self.graph_clock
    }

    /// `values`, one a refresh and the last from the latest.
    pub fn tick_signal(&self, values: impl IntoIterator<Item = u64>) -> crate::graph::Signal {
        crate::graph::Signal::regular(values, self.graph_clock, self.refresh_interval())
    }

    /// What `interfaces` carried, added up.
    pub fn traffic_signal(
        &self,
        interfaces: &[&crate::collectors::traffic::InterfaceTraffic],
        way: crate::collectors::pulse::Way,
    ) -> crate::graph::Signal {
        use crate::collectors::pulse::Way;
        use crate::ui::dashboard::{aggregate_rx, aggregate_tx};
        let mut values = match way {
            Way::Rx => aggregate_rx(interfaces),
            Way::Tx => aggregate_tx(interfaces),
            Way::Both => aggregate_rx(interfaces)
                .into_iter()
                .zip(aggregate_tx(interfaces))
                .map(|(rx, tx)| rx + tx)
                .collect(),
        };
        // A refresh starts the read of the counters and does not wait for it.
        // The sample belongs to the next one: a key press must not show it
        // early, a column ahead of its place.
        let early = |i: &&crate::collectors::traffic::InterfaceTraffic| {
            let times = i.sample_times.iter().rev();
            let after = |t: &&std::time::Instant| self.refreshed_at.is_some_and(|r| **t > r);
            times.take_while(after).count()
        };
        let early = interfaces.iter().map(early).max().unwrap_or(0);
        values.truncate(values.len().saturating_sub(early));
        let names = interfaces.iter().map(|i| i.name.clone());
        let signal = self.tick_signal(values);
        if self.user_config.graph_motion {
            signal.fed(self.pulse.feed(names, way))
        } else {
            signal
        }
    }

    /// Answers from a health probe, in microseconds.
    pub fn probe_signal(
        &self,
        values: &VecDeque<Option<f64>>,
        times: &VecDeque<std::time::Instant>,
    ) -> crate::graph::Signal {
        let every = self.refresh_interval() * HEALTH_PROBE_TICKS;
        if values.len() != times.len() {
            return Default::default();
        }
        let micros = |v: &Option<f64>| {
            v.filter(|v| v.is_finite() && *v >= 0.0)
                .map(|v| (v * 1000.0).round().max(1.0) as u64)
        };
        // A probe's completion time wanders, so a little over one period.
        let hold = every + self.refresh_interval();
        crate::graph::Signal::timed(
            times.iter().copied().zip(values.iter().map(micros)),
            every,
            hold,
        )
        .read_every(self.refresh_interval())
    }

    pub fn refresh_interval(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.user_config.refresh_rate_ms.clamp(100, 5000))
    }

    /// Stop or go on collecting: the refreshes, and the packet capture.
    pub(crate) fn toggle_pause(&mut self) {
        self.ui.paused = !self.ui.paused;
        self.packet_collector.set_paused(self.ui.paused);
        self.connection_collector.set_paused(self.ui.paused);
    }

    fn advance_graph_clock(&mut self) {
        let now = std::time::Instant::now();
        self.notice_sleep(now, std::time::SystemTime::now());
        let every = self.refresh_interval();
        let next = self.graph_clock + every;
        let out = now
            .saturating_duration_since(next)
            .max(next.saturating_duration_since(now));
        self.graph_clock = if out < every { next } else { now };
        self.refreshed_at = Some(now);
        self.graph_origin = self.graph_from();
    }

    /// Something is open over the view, so its graphs keep still.
    fn covered(&self) -> bool {
        self.ui.show_help
            || self.ui.show_settings
            || self.ui.show_memory_stats
            || self.ui.show_capture_help
            || self.capture_export.is_some()
            || self.ui.palette.open
            || self.ui.quit_pending
            || self.ui.sort_picker.is_open()
    }

    fn is_loopback_name(name: &str) -> bool {
        name == "lo" || name == "lo0"
    }

    /// Kernel TCP state for a flow, keyed the way the connection table renders
    /// addresses. `None` when the platform has no collector, when the dump
    /// hasn't run yet, when the flow simply isn't established, or when another
    /// row shares its endpoints on another device, so the flow may be that
    /// row's — all of them render the same dim `--`, because all of them mean
    /// "we don't know".
    pub fn tcp_info_for(
        &self,
        local: &str,
        remote: &str,
    ) -> Option<crate::collectors::tcp_info::TcpInfo> {
        let conns = self.connection_collector.connections();
        if crate::diagnose::live::scope_collides(&conns, local, remote) {
            return None;
        }
        self.tcp_info.get(local, remote)
    }

    /// Negotiated link speed of the capture interface, in bits per second.
    pub fn link_speed_bps(&self) -> Option<u64> {
        platform::link_speed_bps(&self.capture_interface)
    }

    pub(crate) fn pick_capture_interface(
        info: &[InterfaceInfo],
        default_route_dev: Option<&str>,
    ) -> String {
        // Prefer the interface carrying the default route: on multi-NIC
        // machines enumeration order says nothing about which port has the
        // cable, so "first UP with an IPv4" can land on the idle port
        // (issue #43). Fall back to UP-with-IPv4, then any UP, skipping
        // loopback throughout.
        if let Some(dev) = default_route_dev {
            if info.iter().any(|i| i.name == dev && i.is_up) {
                return dev.to_string();
            }
        }
        info.iter()
            .find(|i| i.is_up && i.ipv4.is_some() && !Self::is_loopback_name(&i.name))
            .or_else(|| {
                info.iter()
                    .find(|i| i.is_up && !Self::is_loopback_name(&i.name))
            })
            .map(|i| i.name.clone())
            .unwrap_or_else(|| "en0".to_string())
    }

    fn capturable_interfaces(&self) -> Vec<String> {
        self.interface_info
            .iter()
            .filter(|i| i.is_up && !Self::is_loopback_name(&i.name))
            .map(|i| i.name.clone())
            .collect()
    }

    fn cycle_capture_interface(&mut self) {
        let ifaces = self.capturable_interfaces();
        if ifaces.is_empty() {
            return;
        }
        let current_idx = ifaces.iter().position(|n| *n == self.capture_interface);
        let next_idx = match current_idx {
            Some(i) => (i + 1) % ifaces.len(),
            None => 0,
        };
        self.capture_interface = ifaces[next_idx].clone();
    }

    /// Shared recorder action for native frontends.
    pub fn arm_incident_recorder(&mut self) {
        self.incident_recorder.arm();
        {
            let packets = self.packet_collector.get_packets();
            self.incident_recorder.prime_current_packets(&packets);
        }
        self.incident_recorder.prime_alert_cursor(
            self.network_intel
                .alert_history()
                .back()
                .map(|a| a.timestamp),
        );

        self.incident_capture_started = false;
        if !self.packet_collector.capture_requested() {
            let iface = self.capture_interface.clone();
            let bpf = self.bpf_filter_active.clone();
            self.packet_collector.start_capture(&iface, bpf.as_deref());
            self.incident_capture_started = self.packet_collector.capture_requested();
        }

        self.sync_incident_recorder();
        self.ui.export_status = Some(format!(
            "Flight recorder armed ({})",
            self.incident_recorder.window_label()
        ));
        self.ui.export_status_tick = 0;
    }

    /// Ratify the observed egress baseline into `egress-policy.toml` and load
    /// it, so warn-on-drift takes effect immediately. The written file is
    /// meant to be reviewed/edited — human ratification is what defeats
    /// baseline poisoning.
    fn promote_egress_policy(&mut self) {
        use crate::collectors::egress;
        let policy = self.egress_profiler.promote();
        let rules: Vec<_> = policy
            .process
            .iter()
            .map(|(name, rule)| (name.clone(), rule.clone()))
            .collect();
        let proc_count = rules.len();
        let Some(path) = egress::default_policy_path() else {
            self.ui.export_status = Some("Egress promote failed: no config dir".into());
            return;
        };
        // Merge (never overwrite): hand edits, comments, and rules for
        // processes not currently observed all survive the promotion.
        match egress::merge_rules_into_policy_file(&rules, &path) {
            Ok(()) => {
                // Reload from the file so the effective policy is exactly
                // what the user would see opening it — merged, not replaced.
                self.egress_profiler.reload_policy(&path);
                let ok = self.egress_profiler.has_policy();
                self.ui.export_status = Some(if ok {
                    format!("Promoted {proc_count} processes — warn on drift active")
                } else {
                    // Written but not reloadable — don't claim success.
                    "Promoted but reload failed — check file permissions".to_string()
                });
            }
            Err(e) => {
                self.ui.export_status = Some(format!("Egress promote failed: {e}"));
            }
        }
        self.ui.export_status_tick = 0;
    }

    /// Collapse or expand the connection group under the cursor.
    ///
    /// Works from a child row as well as the header — folding the group you
    /// are inside is the common case, and making the user navigate up first
    /// would be busywork. Same behaviour as the Egress tab, deliberately.
    fn toggle_connection_fold(&mut self) {
        let Some(key) = crate::ui::connections::selected_group_key(self) else {
            return;
        };
        if self.ui.connection_collapsed.toggle(&key) {
            // Collapsing removes the rows below the cursor, so park it on the
            // header to keep the selection on something visible.
            let view = crate::ui::connections::current_view(self);
            let rows = view.rows(&self.ui.connection_collapsed);
            if let Some(idx) = rows.iter().position(|r| {
                matches!(r, crate::ui::connections::ConnRow::Parent { group, .. }
                         if group.key == key)
            }) {
                self.ui.scroll.connection_scroll = idx;
            }
        }
    }

    /// Collapse or expand the program under the cursor on Processes, from one
    /// of its pids as well as its own row.
    fn toggle_process_fold(&mut self) {
        use crate::ui::processes::rows;
        let at = self.ui.scroll.process_scroll;
        let listed = rows(self);
        let Some(name) = listed
            .get(at.min(listed.len().saturating_sub(1)))
            .map(|r| r.proc.process_name.clone())
        else {
            return;
        };
        let head = |rows: &[crate::ui::processes::ProcRow]| {
            rows.iter()
                .position(|r| r.collapsed.is_some() && r.proc.process_name == name)
        };
        // One pid folds nothing, so the key changes nothing.
        if head(&listed).is_none() {
            return;
        }
        if self.ui.process_collapsed.toggle(&name) {
            if let Some(i) = head(&rows(self)) {
                self.ui.scroll.process_scroll = i;
            }
        }
    }

    /// Collapse or expand the Dense conns group under the cursor — from a
    /// child row as well as the header, like every other tree in netwatch.
    fn toggle_dense_fold(&mut self) {
        let Some(process) = crate::ui::dense::selected_conn_group(self) else {
            return;
        };
        if self.ui.dense_collapsed.toggle(&process) {
            if let Some(idx) = crate::ui::dense::conn_header_index(self, &process) {
                self.ui.scroll.connection_scroll = idx;
            }
        }
    }

    /// Allow what is under the cursor on the Egress tab: one destination, or
    /// all a program has done. The panel beside it showed the same rule.
    fn promote_selected_egress(&mut self) {
        use crate::collectors::egress;
        self.ui.export_status_tick = 0;
        let Some(crate::ui::egress::Proposal {
            process,
            dest,
            rule,
        }) = crate::ui::egress::proposal(self)
        else {
            self.ui.export_status = Some("Egress: nothing selected to allow".into());
            return;
        };
        let what = dest.map_or_else(|| process.clone(), |d| format!("{d} for {process}"));
        let diff = egress::rule_diff(self.egress_profiler.declared_rule(&process), &rule);
        if diff == "no additions" {
            self.ui.export_status = Some(format!("{what}: the rule already has it"));
            return;
        }
        let Some(path) = egress::default_policy_path() else {
            self.ui.export_status = Some("Egress promote failed: no config dir".into());
            return;
        };
        match egress::merge_rules_into_policy_file(&[(process.clone(), rule)], &path) {
            Ok(()) => {
                self.egress_profiler.reload_policy(&path);
                let ok = self.egress_profiler.has_policy();
                self.ui.export_status = Some(if ok {
                    format!("Allowed {what}: {diff}")
                } else {
                    format!("Allowed {what}, but reload failed: check file permissions")
                });
            }
            Err(e) => {
                self.ui.export_status = Some(format!("Egress promote failed: {e}"));
            }
        }
        self.ui.export_status_tick = 0;
    }

    /// Ask before removing the selected process's rule. Answered by
    /// `confirm_egress_removal` / `cancel_egress_removal`.
    fn request_egress_removal(&mut self) {
        let Some(process) = crate::ui::egress::selected_process(self) else {
            self.ui.export_status = Some("Egress remove: nothing selected".into());
            self.ui.export_status_tick = 0;
            return;
        };
        // Nothing declared for it — say so now rather than after a pointless
        // confirmation prompt.
        if self.egress_profiler.declared_rule(&process).is_none() {
            self.ui.export_status = Some(format!("{process} has no rule to remove"));
            self.ui.export_status_tick = 0;
            return;
        }
        self.ui.egress_pending_removal = Some(process);
    }

    fn cancel_egress_removal(&mut self) {
        self.ui.egress_pending_removal = None;
    }

    /// Delete the confirmed process's rule from `egress-policy.toml` and
    /// reload, so the tab reflects the file immediately.
    ///
    /// Under `strict = true` the process does not go quiet — it moves from
    /// declared to `✗ undeclared`, which is the honest reading: coverage was
    /// withdrawn, not granted.
    fn confirm_egress_removal(&mut self) {
        use crate::collectors::egress;
        let Some(process) = self.ui.egress_pending_removal.take() else {
            return;
        };
        let Some(path) = egress::default_policy_path() else {
            self.ui.export_status = Some("Egress remove failed: no config dir".into());
            self.ui.export_status_tick = 0;
            return;
        };
        match egress::remove_rules_from_policy_file(std::slice::from_ref(&process), &path) {
            Ok(removed) if removed.is_empty() => {
                self.ui.export_status = Some(format!("{process} had no rule in the policy file"));
            }
            Ok(_) => {
                self.egress_profiler.reload_policy(&path);
                let ok = self.egress_profiler.has_policy();
                self.ui.export_status = Some(if ok {
                    format!("Removed {process} from policy — no longer checked")
                } else {
                    format!("Removed {process} but reload failed — check file permissions")
                });
            }
            Err(e) => {
                self.ui.export_status = Some(format!("Egress remove failed: {e}"));
            }
        }
        self.ui.export_status_tick = 0;
    }

    /// Shared recorder action for native frontends.
    pub fn disarm_incident_recorder(&mut self) {
        self.incident_recorder.disarm();
        if self.incident_capture_started && self.packet_collector.capture_requested() {
            self.packet_collector.stop_capture();
        }
        self.incident_capture_started = false;
        self.ui.export_status = Some("Flight recorder disarmed".to_string());
        self.ui.export_status_tick = 0;
    }

    fn freeze_incident_recorder(&mut self, reason: &str) {
        if !self.incident_recorder.is_armed() {
            return;
        }
        self.sync_incident_recorder();
        match self.incident_recorder.freeze(reason) {
            Ok(()) => {
                if self.incident_capture_started && self.packet_collector.capture_requested() {
                    self.packet_collector.stop_capture();
                }
                self.incident_capture_started = false;
                self.ui.export_status = Some(format!("Incident frozen: {reason}"));
            }
            Err(err) => {
                self.ui.export_status = Some(err);
            }
        }
        self.ui.export_status_tick = 0;
    }

    /// Freeze an armed recorder, so an export has a fixed window. False,
    /// with a status line saying why, when the recorder is off.
    fn incident_ready_for_export(&mut self) -> bool {
        if self.incident_recorder.is_off() {
            self.ui.export_status = Some("Arm the flight recorder first with Shift+R".to_string());
            self.ui.export_status_tick = 0;
            return false;
        }
        if self.incident_recorder.is_armed() {
            self.freeze_incident_recorder("manual export");
        }
        true
    }

    /// Shared recorder action for native frontends: writes the bundle now,
    /// on the calling thread, with packet comments on. The TUI uses
    /// [`App::preview_incident_bundle`] instead.
    pub fn export_incident_bundle(&mut self) {
        if !self.incident_ready_for_export() {
            return;
        }
        self.ui.export_status = Some(match self.incident_recorder.export_bundle(&export_dir()) {
            Ok(path) => format!("Incident bundle saved to {}", path.display()),
            Err(err) => format!("Incident export failed: {err}"),
        });
        self.ui.export_status_tick = 0;
    }

    /// Open the export preview on a copy of the frozen incident, so the
    /// bundle holds what the preview counted even if the recorder is
    /// re-armed while it is written.
    pub fn preview_incident_bundle(&mut self) {
        if !self.incident_ready_for_export() {
            return;
        }
        self.capture_export = Some(ui::capture_export::Dialog::new(
            ui::capture_export::Selection::Incident(Box::new(self.incident_recorder.clone())),
            export_dir(),
        ));
    }

    fn sync_incident_recorder(&mut self) {
        if !self.incident_recorder.is_armed() {
            return;
        }

        self.incident_recorder.record_capture_status(
            self.packet_collector.capture_session(),
            self.packet_collector.stats.observed_drops(),
        );
        let connections = self.connection_collector.connections();
        let health = self.health_prober.status();
        let packets = self.packet_collector.get_packets();
        let dns = self.network_intel.dns_analytics();
        let alert_history: Vec<_> = self.network_intel.alert_history().iter().cloned().collect();

        let interfaces = self.traffic.interfaces();
        self.incident_recorder.record(
            &packets,
            &connections,
            &health,
            &interfaces,
            self.process_bandwidth.ranked(),
            &dns,
            &alert_history,
        );
    }

    fn auto_freeze_reason(&self) -> Option<String> {
        if !self.incident_recorder.is_armed() {
            return None;
        }

        self.network_intel
            .active_alerts()
            .iter()
            .find(|alert| matches!(alert.severity, AlertSeverity::Critical))
            .map(|alert| format!("critical {} alert", alert.category.label().to_lowercase()))
    }

    /// Advance the shared collectors and diagnostic engine without rendering.
    /// What runs every [`HEALTH_PROBE_TICKS`] ticks rather than every tick.
    fn start_probe_cycle(&mut self) {
        let gateway = self.config_collector.config.gateway.clone();
        let dns = self.config_collector.config.primary_dns();
        self.health_prober.probe(gateway.as_deref(), dns.as_deref());
        self.process_bandwidth.refresh_cpu();
        // In every view: the socket verdicts on Connections, Processes and the
        // Dashboard come from this dump, and so do Diagnose's TCP rules. It
        // runs on its own worker.
        self.tcp_info.update();
    }

    pub fn tick(&mut self) {
        if let Some(status) = self
            .capture_export
            .as_mut()
            .and_then(|dialog| dialog.poll())
        {
            self.capture_export = None;
            self.ui.export_status = Some(status);
            self.ui.export_status_tick = 0;
        }
        // Clear export status after 5 ticks
        if self.ui.export_status.is_some() {
            self.ui.export_status_tick += 1;
            if self.ui.export_status_tick >= 5 {
                self.ui.export_status = None;
                self.ui.export_status_tick = 0;
            }
        }

        if self.ui.settings_status.is_some() {
            self.ui.settings_status_tick += 1;
            if self.ui.settings_status_tick >= 5 {
                self.ui.settings_status = None;
                self.ui.settings_status_tick = 0;
            }
        }

        if self.ui.paused {
            return;
        }
        self.advance_graph_clock();
        self.traffic.update();

        // Refresh interface info every ~10 ticks (10s at 1s tick rate)
        self.info_tick += 1;
        if self.info_tick >= 10 {
            self.info_tick = 0;
            if let Ok(info) = platform::collect_interface_info() {
                if !self.caches.prev_interface_info.is_empty() {
                    diff_interfaces(
                        &self.caches.prev_interface_info,
                        &info,
                        &mut self.caches.iface_events,
                    );
                }
                self.caches.prev_interface_info = info.clone();
                self.interface_info = info;
            }
            self.config_collector.update();
        }

        // Refresh connections on every tick (~1s). `update()` short-
        // circuits when the previous spawn hasn't finished yet, so the
        // effective cadence is `max(tick_interval, lsof_duration)`.
        // Was 2s but new flows felt sluggish to appear — 1s is closer
        // to what users expect from a real-time tool.
        self.conn_tick += 1;
        if self.conn_tick >= 1 {
            self.conn_tick = 0;
            self.connection_collector.update();
            self.observe_connections();
            // Persist the learned baseline (rate-limited internally) so it
            // survives restarts — a 20-minute session isn't a baseline.
            self.egress_profiler.maybe_persist();
        }

        // The eBPF event source (when present) drains its own ring buffer
        // into `conn_tracker.attributor` from a background thread — no
        // per-tick work needed here. ConnectionCollector consults that
        // attributor on each refresh via `overlay_ebpf_attribution`.

        // Feed network intelligence from new packets
        self.feed_network_intel();
        self.observe_range_stats(std::time::Instant::now());

        // Sample RTT from TCP handshakes for sparklines
        self.sample_rtt_from_streams();

        // Feed interface rates to bandwidth alerts
        let interfaces = self.traffic.interfaces();
        for iface in interfaces.iter() {
            self.network_intel.on_interface_rate(InterfaceRateEvent {
                iface: iface.name.clone(),
                rx_bps: iface.rx_rate as u64,
                tx_bps: iface.tx_rate as u64,
            });
        }

        // Tick network intel (housekeeping)
        self.network_intel.tick();

        self.sync_incident_recorder();
        if let Some(reason) = self.auto_freeze_reason() {
            self.freeze_incident_recorder(&reason);
        }

        // Refresh health every `HEALTH_PROBE_TICKS` ticks — and piggyback the
        // CPU% sampler.
        // Every tick, not every probe cycle: results land asynchronously, and
        // the monitor dedupes by completion time.
        let gateway = self.config_collector.config.gateway.is_some();
        let dns = self.config_collector.config.primary_dns().is_some();
        self.uptime
            .observe(&self.health_prober.status(), gateway, dns);
        self.log_probes();

        self.health_tick += 1;
        if self.health_tick >= HEALTH_PROBE_TICKS {
            self.health_tick = 0;
            self.start_probe_cycle();
            // Every worker a tick starts has now started once, and
            // `worker::spawn` returns only after its entry.
            crate::runtime::bootstrap::log_protections(self);
        }

        self.tick_diagnose();

        // Feed AI insights collector with a fresh network snapshot
        if let Some(ref collector) = self.insights_collector {
            let packets = self.packet_collector.get_packets();
            let conns = self.connection_collector.connections();
            let health = self.health_prober.status();
            let interfaces = self.traffic.interfaces();
            let (rx_bps, tx_bps) = interfaces.iter().fold((0.0f64, 0.0f64), |(rx, tx), i| {
                (rx + i.rx_rate, tx + i.tx_rate)
            });
            let rx_str = crate::ui::widgets::format_bytes_rate(rx_bps);
            let tx_str = crate::ui::widgets::format_bytes_rate(tx_bps);
            let snapshot = crate::collectors::insights::NetworkSnapshot::build(
                &packets, &conns, &health, &rx_str, &tx_str,
            );
            collector.submit_snapshot(snapshot);
        }
    }

    /// Feed the latest connection snapshot to everything the UI thread
    /// derives from it. The scale tests time this, which is why the egress
    /// baseline save, a file write, stays in `tick`.
    pub(crate) fn observe_connections(&mut self) {
        // The Connections tab's view holds the table it was built from, which
        // no other screen needs kept alive.
        if self.ui.view_mode != ViewMode::Full || self.ui.current_tab != Tab::Connections {
            *safe_lock(&self.caches.conn_view, "app::observe_connections") = None;
        }
        let conns = self.connection_collector.connections();
        // Reverse DNS resolves only the addresses in these connections,
        // this host's and its peers', not every address a packet claims
        // to come from.
        self.packet_collector.dns_cache.set_peers(
            conns
                .iter()
                .flat_map(|c| [c.local_addr.as_str(), c.remote_addr.as_str()]),
        );
        self.packet_collector.observe_attribution(&conns);
        self.connection_timeline.update(&conns);
        // Observe-mode egress profiling (Horizon 3): learn per-process
        // {SNI, ASN, port} baselines from the live connection table, and
        // — when a policy is loaded — warn on flows that drift from it.
        self.egress_profiler.observe(&conns, &self.geo_cache);
        for v in self.egress_profiler.take_violations() {
            self.network_intel.raise_policy_violation(
                format!(
                    "Egress {}: {} → {}",
                    if v.blocked { "blocked" } else { "drift" },
                    v.process,
                    v.dest
                ),
                format!("{} (port {})", v.reason, v.port),
            );
        }
        let interfaces = self.traffic.interfaces();
        self.process_bandwidth.update(&conns, &interfaces);
        update_top_conn_history(&mut self.caches.top_conn_history, &conns);
        update_top_proc_history(&mut self.caches.top_proc_rx_history, &conns, |c| c.rx_rate);
        update_top_proc_history(&mut self.caches.top_proc_tx_history, &conns, |c| c.tx_rate);
        let (flows, at) = self.tcp_info.timed_snapshot();
        if at.is_some() && at != self.caches.proc_tcp_at {
            self.caches.proc_tcp_at = at;
            update_proc_tcp(&mut self.caches.proc_tcp, &conns, &flows);
        }
    }

    /// Add the probes finished since the last refresh to the hour-long record.
    fn log_probes(&mut self) {
        let hs = self.health_prober.status();
        let series = [
            (&hs.gateway_rtt_history, &hs.completed.gateway_history),
            (&hs.dns_rtt_history, &hs.completed.dns_history),
            (&hs.internet_rtt_history, &hs.completed.internet_history),
        ];
        let hour = std::time::Duration::from_secs(3_600 + 30);
        for (log, (values, times)) in self.caches.probe_log.iter_mut().zip(series) {
            if values.len() != times.len() {
                continue;
            }
            let after = log.back().map(|(at, _)| *at);
            let new = times.iter().copied().zip(values.iter().copied());
            log.extend(new.filter(|(at, _)| after.is_none_or(|a| *at > a)));
            while log.front().is_some_and(|(at, _)| at.elapsed() > hour) {
                log.pop_front();
            }
        }
    }

    pub(crate) fn observe_range_stats(&mut self, now: std::time::Instant) {
        let interfaces = self.traffic.interfaces();
        update_signal_history(&mut self.caches.signal_history, &interfaces);
        let active = crate::ui::dashboard::active_ifaces(&interfaces, &self.interface_info);
        let local: std::collections::HashSet<&str> = self
            .interface_info
            .iter()
            .flat_map(|i| [i.ipv4.as_deref(), i.ipv6.as_deref()])
            .flatten()
            .collect();
        let (flows, read) = self.tcp_info.timed_snapshot();
        self.range_stats.observe(
            now,
            &crate::collectors::range_stats::Observed {
                interfaces: &active,
                processes: self.process_bandwidth.ranked(),
                packets: &self.packet_collector.get_packets(),
                flows: (&flows, read),
                is_local: &|ip| ip == "127.0.0.1" || local.contains(ip),
            },
        );
    }

    fn sample_rtt_from_streams(&mut self) {
        // Hold each borrow on a local so the closure below doesn't conflict
        // with the &self that `packet_collector` belongs to.
        let tracker_arc = std::sync::Arc::clone(&self.packet_collector.stream_tracker);
        let history = &mut self.caches.rtt_history;
        let order = &mut self.caches.rtt_history_order;
        let sampled = &mut self.caches.rtt_sampled_streams;
        let tracker = safe_lock(&tracker_arc, "app::sample_rtt_from_streams");
        tracker.for_each_new_handshake_rtt(sampled, |remote_ip, rtt_ms| {
            record_rtt_sample(history, order, remote_ip, rtt_ms);
        });
    }

    fn feed_network_intel(&mut self) {
        use crate::collectors::network_intel::{
            DnsQueryEvent, DnsResponseEvent, FlowActivityEvent,
        };
        use crate::collectors::packets::{TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_FLAG_SYN};
        use crate::dpi::Classifier;

        let packets = self.packet_collector.get_packets();
        for pkt in packets.iter() {
            if pkt.id <= self.intel_last_pkt_id {
                continue;
            }
            self.intel_last_pkt_id = pkt.id;

            // Feed connection attempts (TCP SYN) and, separately, data
            // bursts on established flows (TCP PSH) so persistent single-
            // connection C2 — which emits no new SYNs — still feeds the
            // beacon detector.
            if let Some(flags) = pkt.tcp_flags {
                if flags & TCP_FLAG_SYN != 0 && flags & TCP_FLAG_ACK == 0 {
                    // SYN without ACK = connection attempt
                    if let (Some(dst_port), true) = (pkt.dst_port, !pkt.dst_ip.is_empty()) {
                        self.network_intel.on_conn_attempt(ConnAttemptEvent {
                            src_ip: pkt.src_ip.clone(),
                            dst_ip: pkt.dst_ip.clone(),
                            dst_port,
                        });
                    }
                } else if flags & TCP_FLAG_PSH != 0 {
                    // Data on an established flow. Canonicalize to the
                    // client→server direction (the endpoint with the lower
                    // port is the service) so both directions of one flow
                    // map to a single beacon key, and only consider
                    // external destinations — LAN/loopback keepalives are
                    // not the egress-C2 we're hunting and would be noise.
                    if let (Some(sp), Some(dp)) = (pkt.src_port, pkt.dst_port) {
                        let (client_ip, server_ip, server_port) = if dp <= sp {
                            (&pkt.src_ip, &pkt.dst_ip, dp)
                        } else {
                            (&pkt.dst_ip, &pkt.src_ip, sp)
                        };
                        if !server_ip.is_empty()
                            && !crate::collectors::geo::is_private_ip(server_ip)
                        {
                            self.network_intel.on_flow_activity(FlowActivityEvent {
                                src_ip: client_ip.clone(),
                                dst_ip: server_ip.clone(),
                                dst_port: server_port,
                            });
                        }
                    }
                }
            }

            // Feed DNS events. Parse the real wire header off this packet's
            // payload rather than the per-stream classification (which is
            // cached on first message, so its txid/qname would be stale for
            // later queries on the same socket) or the info string (which
            // carries neither the transaction id nor a query/response flag).
            // The 16-bit txid is echoed by the server, so query and response
            // share it — that's what lets the latency match actually pair up.
            if pkt.protocol == "DNS" || pkt.protocol == "mDNS" {
                let payload = crate::collectors::packets::extract_udp_app_payload(&pkt.raw_bytes);
                if pkt.protocol == "DNS" {
                    if let Some(tap) = self.dns_tap.as_mut() {
                        crate::collectors::flow_log::tap_dns(tap, pkt, &payload);
                    }
                }
                if payload.len() >= 12 {
                    let txid = u16::from_be_bytes([payload[0], payload[1]]);
                    if let Some(crate::dpi::AppProtocol::Dns { qname, rcode, .. }) =
                        crate::dpi::dns::DnsClassifier.classify(&payload, false)
                    {
                        match rcode {
                            // QR=0 → query (rcode absent).
                            None => self.network_intel.on_dns_query(DnsQueryEvent {
                                txid,
                                client_ip: pkt.src_ip.clone(),
                                server_ip: pkt.dst_ip.clone(),
                                qname,
                            }),
                            // QR=1 → response; client/server are reversed
                            // from the response packet's src/dst.
                            Some(rc) => self.network_intel.on_dns_response(DnsResponseEvent {
                                txid,
                                client_ip: pkt.dst_ip.clone(),
                                server_ip: pkt.src_ip.clone(),
                                rcode: rc,
                            }),
                        }
                    }
                }
            }
        }
    }
}

/// Split `host:port` (in the form ss/lsof/netstat print) into its parts.
///
/// A missing part is `None` — including when it is *present but empty*, as in
/// `":443"`. Returning `Some("")` there let an empty host flow downstream as
/// if it were a real address: the egress profiler recorded destinations with
/// a blank IP, which then rendered as an unnamed row and warned as policy
/// drift against a rule it could never match.
pub(crate) fn parse_addr_parts(addr: &str) -> (Option<String>, Option<String>) {
    let (host, port) = addr_parts(addr);
    (host.map(str::to_string), port.map(str::to_string))
}

/// [`parse_addr_parts`] without the copies, for a pass over the whole table.
pub(crate) fn addr_parts(addr: &str) -> (Option<&str>, Option<&str>) {
    /// `"*"` is the wildcard ss/lsof print for "unbound"; empty is a
    /// malformed or partially-populated address. Neither is a value.
    fn part(s: &str) -> Option<&str> {
        if s == "*" || s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    if addr == "*:*" || addr.is_empty() {
        return (None, None);
    }
    // Looking for the byte first: a substring search has to set itself up on
    // each call, and most addresses are IPv4 and have no bracket to find.
    if let Some(bracket_end) = addr.contains(']').then(|| addr.rfind("]:")).flatten() {
        // macOS lsof prints a link-local endpoint with no opening bracket
        // (`fe80:16::1]:1024`), so the first character is not always one.
        let host = addr[..bracket_end].trim_start_matches('[');
        (part(host), part(&addr[bracket_end + 2..]))
    } else if let Some(colon) = addr.rfind(':') {
        (part(&addr[..colon]), part(&addr[colon + 1..]))
    } else {
        (part(addr), None)
    }
}

fn build_connection_filter(conn: &Connection) -> String {
    let (remote_ip, remote_port) = parse_addr_parts(&conn.remote_addr);

    let mut parts = Vec::new();

    if let Some(ip) = remote_ip {
        parts.push(ip);
    }

    if let Some(port) = remote_port {
        if port.parse::<u16>().is_ok() {
            parts.push(format!("port {port}"));
        }
    }

    parts.join(" and ")
}

/// Draw one frame of the TUI: the current view, then any open overlays.
#[doc(hidden)]
pub fn draw_frame(f: &mut Frame, app: &mut App) {
    let area = f.area();
    app.ui.last_area = area;
    // Paint the theme's panel background AND default foreground
    // first so themes that opt in (sky, paper) get a colored fill
    // *and* a sane default text color behind everything. Setting
    // both means ratatui's Buffer retains them under cells —
    // subsequent renders that use `Style::default()` / `Span::raw`
    // (no explicit fg) inherit the theme's text_primary instead
    // of the terminal's own default fg, which would otherwise
    // wash out unstyled body text on the painted bg.
    //
    // Themes with `bg: Color::Reset` paint nothing — terminal
    // defaults stay in charge, preserving the historical look.
    if app.theme.bg != ratatui::style::Color::Reset {
        use ratatui::widgets::{Block, Borders};
        f.render_widget(
            Block::default().borders(Borders::NONE).style(
                ratatui::style::Style::default()
                    .bg(app.theme.bg)
                    .fg(app.theme.text_primary),
            ),
            area,
        );
    }
    match app.ui.view_mode {
        ViewMode::Lite => ui::lite::render(f, app, area),
        ViewMode::Dense => ui::dense::render(f, app, area),
        ViewMode::Full => match app.ui.current_tab {
            Tab::Dashboard => ui::dashboard::render(f, app, area),
            Tab::Connections => ui::connections::render(f, app, area),
            Tab::Interfaces => ui::interfaces::render(f, app, area),
            Tab::Packets => ui::packets::render(f, app, area),
            Tab::Stats => ui::stats::render(f, app, area),
            Tab::Topology => ui::topology::render(f, app, area),
            Tab::Timeline => ui::timeline::render(f, app, area),
            Tab::Processes => ui::processes::render(f, app, area),
            Tab::Diagnose => ui::diagnose::render(f, app, area),
            Tab::Egress => ui::egress::render(f, app, area),
        },
    }
    ui::widgets::render_config_notice(f, app, area);
    if app.ui.show_help {
        ui::help::render(f, app, area);
    }
    if app.ui.show_settings {
        ui::settings::render(f, app, area);
    }
    if app.ui.show_memory_stats {
        ui::memory_stats::render(f, app, area);
    }
    if app.ui.show_capture_help {
        ui::capture_help::render(f, app, area);
    }
    if let Some(dialog) = &app.capture_export {
        dialog.render(f, area, &app.theme);
    }
    if app.ui.palette.open {
        ui::palette::render(f, app, area);
    }
    if app.ui.quit_pending {
        ui::quit_confirm::render(f, app, area);
    }
    if app.ui.sort_picker.is_open() {
        ui::sort_picker::render(
            f,
            &app.ui.sort_picker,
            sort_columns_for_tab(app.ui.current_tab),
            app.ui.sort_states.get(&app.ui.current_tab),
            &app.theme,
            area,
        );
    }
    // Last, after every widget has drawn: no control character reaches the
    // terminal, whichever view or path put it in a cell. Ingest already
    // replaces them in what we collect; this catches whatever it missed.
    ui::widgets::lift_text_on_selection(f.buffer_mut(), &app.theme);
    ui::sanitize::scrub_buffer(f.buffer_mut());
    if ui::monochrome::requested() {
        ui::monochrome::strip(f.buffer_mut(), app.theme.bg);
    }
}

/// Kick off a one-shot traceroute so the topology view's ISP gateway hop is
/// populated without requiring the user to press T first. Its target is a
/// public server, so `third_party_probes = false` leaves it to the T press.
fn start_startup_trace(app: &App) {
    if app.user_config.third_party_probes {
        app.traceroute_runner
            .run(crate::collectors::traceroute::STARTUP_TARGET);
    }
}

// Backends name their own error type since ratatui 0.30; anyhow takes any of
// them that can cross threads.
pub async fn run<B: Backend>(
    terminal: &mut Terminal<B>,
    remote: Option<&crate::remote::RemotePublisher>,
    sandbox_mode: crate::sandbox::Mode,
    view: Option<ViewMode>,
    demo: bool,
) -> Result<()>
where
    B::Error: Send + Sync + 'static,
{
    // Before anything else, so a signal from here on saves the session and
    // hands the shell back instead of killing the process.
    let shutdown = shutdown_signal(true);
    tokio::pin!(shutdown);
    #[cfg(unix)]
    shutdown_deadline();
    let mut app = App::prepare()?;
    app.ui.config_notice_until = Some(std::time::Instant::now() + CONFIG_NOTICE_FOR);
    crate::runtime::bootstrap::start(
        &mut app,
        if demo {
            crate::runtime::bootstrap::SessionKind::Demo
        } else {
            crate::runtime::bootstrap::SessionKind::Tui
        },
        sandbox_mode,
    )?;
    if demo {
        // Live capture needs CAP_NET_RAW, so without a recorded conversation
        // the packets tab is blank in the demo — on the machines most likely
        // to be running it.
        app.packet_collector.seed_demo_capture();
        app.ui.scroll.packet_selected = Some(6);
        app.ui.current_tab = Tab::Diagnose;
    }
    // CLI wins over the saved config: `--view dense` is a decision about this
    // run, not a change to the user's default.
    if let Some(v) = view {
        app.ui.view_mode = v;
        // Keep the settings modal honest: it renders the in-memory config, and
        // showing "full" while the screen is plainly Dense makes the row look
        // broken. A save does not write it, unless the View row is changed too.
        app.user_config.set_view_for_this_run(v.name());
    }

    let tick_rate = app.user_config.refresh_rate_ms.clamp(100, 5000);
    let mut events = EventHandler::start(tick_rate);

    // Initial data collection
    crate::runtime::bootstrap::prime_collectors(&mut app);
    start_startup_trace(&app);

    // Event loop design:
    //   1. Render  — draw current app state to the terminal
    //   2. Wait    — block on the next AppEvent (key, mouse, or tick), or a
    //                shutdown signal
    //   3. Key/Mouse → update app state directly (synchronous, no I/O)
    //   4. Tick    → app.tick() refreshes all collectors and feeds background threads
    //   5. Handle whatever else is already queued the same way, so a burst of
    //      input costs one frame rather than one each
    // Each iteration is: render → wait → handle → repeat. While it waits, the
    // graphs already drawn go on moving; that repaints them and nothing else. See `graph::motion`.
    // Collectors run on background threads and share state via Arc<Mutex<T>>.
    'frames: loop {
        let now = app.start_frame();
        crate::graph::motion::begin(now, app.graph_pace());
        let drawn = present(terminal, |f| {
            draw_frame(f, &mut app);
            crate::graph::motion::end(f.buffer_mut(), now);
        });
        if let Err(error) = drawn {
            // A hangup fails the frame's write, the one the TUI is blocked in
            // when a frozen SSH session drops. Its SIGHUP comes from the
            // kernel before the write fails when netwatch leads the session,
            // or a moment later from a shell that leads it and passes its own
            // on. That signal is why the draw failed, so answer it. Without
            // one, the session is still saved.
            let wait = std::time::Duration::from_millis(500);
            if tokio::time::timeout(wait, &mut shutdown).await.is_ok() {
                answer_shutdown(&mut app);
                return Ok(());
            }
            ui::tty::restore();
            finish_session(&mut app);
            return Err(error.into());
        }

        let mut spent = std::time::Duration::ZERO;
        let mut event = loop {
            // A terminal that takes long to accept a frame gets fewer, so that
            // drawing never has more than a fifth of the time.
            let next = crate::graph::motion::next_frame(std::time::Instant::now())
                .map(|wait| wait.max(spent * 4));
            tokio::select! {
                biased;
                _ = &mut shutdown => {
                    answer_shutdown(&mut app);
                    return Ok(());
                }
                event = events.next() => break event?,
                _ = tokio::time::sleep(next.unwrap_or_default()), if next.is_some() => {
                    let start = std::time::Instant::now();
                    let mut whole = true;
                    let drawn = present(terminal, |f| {
                        whole = crate::graph::motion::repaint(f.buffer_mut(), start);
                        if !whole {
                            draw_frame(f, &mut app);
                        }
                    });
                    // The full draw reports a failed write, and answers a
                    // changed size.
                    if drawn.is_err() || !whole {
                        continue 'frames;
                    }
                    spent = start.elapsed();
                }
            }
        };
        // Bound each batch so continuous input cannot starve rendering or signals.
        for index in 0..64 {
            if handle_event(&mut app, event, remote) {
                finish_session(&mut app);
                return Ok(());
            }
            if index == 63 {
                break;
            }
            match events.try_next() {
                Some(next) => event = next,
                None => break,
            }
        }

        // Sync the config's refresh_rate_ms into the EventHandler each
        // iteration. Idempotent atomic store — saving "Refresh Rate (ms)"
        // in the settings popup now takes effect on the next poll cycle
        // without a restart.
        events.set_tick_rate(app.user_config.refresh_rate_ms);
    }
}

/// Draw one frame, shown whole. Without the bracket a terminal paints the
/// frame as its bytes arrive, and a tab switch — where most cells change — can
/// be on screen half-drawn: the new tab's title over the old tab's table.
/// Terminals that do not know the sequence ignore it.
fn present<B: Backend>(
    terminal: &mut Terminal<B>,
    draw: impl FnOnce(&mut Frame),
) -> Result<(), B::Error> {
    let _ = crossterm::queue!(
        std::io::stdout(),
        crossterm::terminal::BeginSynchronizedUpdate
    );
    let drawn = terminal.draw(draw).map(|_| ());
    let _ = crossterm::execute!(
        std::io::stdout(),
        crossterm::terminal::EndSynchronizedUpdate
    );
    drawn
}

/// Apply one event to the app. True when it ends the session.
fn handle_event(
    app: &mut App,
    event: AppEvent,
    remote: Option<&crate::remote::RemotePublisher>,
) -> bool {
    match event {
        AppEvent::Key(key) => return handle_key(app, key),
        AppEvent::Mouse(mouse) => {
            if app.capture_export.is_none() {
                handle_mouse(app, mouse);
            }
        }
        AppEvent::Tick => {
            app.tick();
            if let Some(publisher) = remote {
                publisher.update(
                    &app.traffic.interfaces(),
                    &app.health_prober,
                    &app.connection_collector,
                );
            }
        }
    }
    false
}

/// Hand the shell back, then save the session. The shell first: if saving
/// hangs, the SIGKILL that follows still leaves a usable terminal.
fn answer_shutdown(app: &mut App) {
    ui::tty::restore();
    SHUTDOWN_ANSWERED.store(true, std::sync::atomic::Ordering::SeqCst);
    finish_session(app);
}

/// What every session does on its way out, however it was asked to stop, and
/// when the TUI can no longer draw.
fn finish_session(app: &mut App) {
    app.packet_collector.stop_capture();
    app.egress_profiler.persist_now();
    // Preserve unresolved legacy recovery and save live baselines.
    app.shutdown_diagnose();
    app.uptime.stop();
}

// ---------------------------------------------------------------------------
// Headless daemon mode (Workstream B)
// ---------------------------------------------------------------------------

/// Set true the first time any thread panics. Background collector panics are
/// otherwise masked by [`safe_lock`]'s poison recovery (the UI keeps rendering
/// stale data); this gives the daemon a real liveness signal to attest to the
/// backend so a stalled agent surfaces as "data degraded" instead of going
/// silently quiet.
static COLLECTOR_PANICKED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static PANIC_HOOK_INIT: std::sync::Once = std::sync::Once::new();

/// Install a panic hook (idempotently) that records thread panics, then chains
/// to the previous hook so existing logging/abort behavior is preserved.
fn install_collector_panic_flag() {
    PANIC_HOOK_INIT.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            COLLECTOR_PANICKED.store(true, std::sync::atomic::Ordering::Relaxed);
            tracing::error!(target: "netwatch::daemon", panic = %info, "a thread panicked; marking collectors degraded");
            prev(info);
        }));
    });
}

fn collectors_panicked() -> bool {
    COLLECTOR_PANICKED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Resolve when the process is asked to terminate: SIGTERM or SIGINT (unix)
/// or Ctrl-C (Windows), and with `hangup` also SIGHUP or the console closing.
/// The daemon passes false and keeps SIGHUP's default action; the TUI passes
/// true, since a hangup there means its terminal has gone.
///
/// The listeners register when this is called, not when the future is first
/// polled, and a signal that arrives between polls waits for the next one. So
/// call it once, before the work it should interrupt, and poll that future
/// every time round. A listener that fails to register leaves its signal's
/// default action, as before.
#[cfg(unix)]
fn shutdown_signal(hangup: bool) -> impl std::future::Future<Output = ()> {
    use tokio::signal::unix::{signal, Signal, SignalKind};
    async fn recv(signal: &mut Option<Signal>) -> Option<()> {
        signal.as_mut()?.recv().await
    }
    let mut term = signal(SignalKind::terminate()).ok();
    let mut int = signal(SignalKind::interrupt()).ok();
    let mut hup = hangup.then(|| signal(SignalKind::hangup()).ok()).flatten();
    async move {
        tokio::select! {
            Some(()) = recv(&mut term) => {}
            Some(()) = recv(&mut int) => {}
            Some(()) = recv(&mut hup) => {}
            else => std::future::pending().await,
        }
    }
}

#[cfg(windows)]
fn shutdown_signal(hangup: bool) -> impl std::future::Future<Output = ()> {
    use tokio::signal::windows::{ctrl_c, ctrl_close};
    let mut ctrl_c = ctrl_c().ok();
    let mut close = hangup.then(|| ctrl_close().ok()).flatten();
    async move {
        tokio::select! {
            Some(()) = async { ctrl_c.as_mut()?.recv().await } => {}
            Some(()) = async { close.as_mut()?.recv().await } => {}
            else => std::future::pending().await,
        }
    }
}

/// Set once the TUI has answered a shutdown signal and handed the terminal
/// back. On Unix, [`shutdown_deadline`]'s thread reads it.
static SHUTDOWN_ANSWERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// End the process by a shutdown signal's default action if the TUI has not
/// answered the signal within 5 seconds. [`shutdown_signal`] is only polled
/// between frames, on the thread that draws, so a TUI blocked writing to a
/// terminal that has stopped reading (a frozen SSH session) never answers,
/// and nothing but SIGKILL would end it. A thread of its own waits for the
/// same signals beside those listeners, which still get every one. If the
/// thread cannot start, the TUI waits as it would without it.
#[cfg(unix)]
fn shutdown_deadline() {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    let Ok(mut signals) = signal_hook::iterator::Signals::new([SIGTERM, SIGINT, SIGHUP]) else {
        return;
    };
    let _ = std::thread::Builder::new()
        .name("shutdown-deadline".into())
        .spawn(move || {
            // Started before main drops anything and never confined, so it
            // would keep every capability netwatch started with.
            crate::sandbox::worker::relinquish("shutdown-deadline");
            if let Some(signal) = signals.forever().next() {
                std::thread::sleep(std::time::Duration::from_secs(5));
                if !SHUTDOWN_ANSWERED.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = signal_hook::low_level::emulate_default_handler(signal);
                }
            }
        });
}

/// Run netwatch as a headless agent: the same collectors as the TUI, no
/// rendering. Streams to the remote backend (if configured) and flushes its
/// durable queue on SIGTERM/Ctrl-C before exiting. This is the fleet-agent
/// entry point — `netwatch daemon`.
pub async fn run_headless(
    remote: Option<&crate::remote::RemotePublisher>,
    metrics: Option<&crate::metrics::MetricsExporter>,
    flow_log: Option<crate::collectors::flow_log::FlowLogConfig>,
    sandbox_mode: crate::sandbox::Mode,
) -> Result<()> {
    install_collector_panic_flag();

    let mut app = App::prepare()?;
    crate::runtime::bootstrap::start(
        &mut app,
        crate::runtime::bootstrap::SessionKind::Daemon,
        sandbox_mode,
    )?;

    let tick_rate = app.user_config.refresh_rate_ms.clamp(100, 5000);

    // Prime the collectors so the first published snapshot isn't empty.
    crate::runtime::bootstrap::prime_collectors(&mut app);

    // Started after priming, so the first table it sees is a real one.
    let mut flows =
        flow_log.map(|config| crate::collectors::flow_log::DaemonFlowLog::start(&config, &mut app));

    tracing::info!(
        target: "netwatch::daemon",
        tick_rate_ms = tick_rate,
        remote = remote.is_some(),
        metrics = metrics.is_some(),
        flow_log = flows.is_some(),
        "netwatch daemon started"
    );

    let shutdown = shutdown_signal(false);
    tokio::pin!(shutdown);
    let mut ticker = tokio::time::interval(std::time::Duration::from_millis(tick_rate));
    // If a tick is missed (e.g. a long collector cycle), skip rather than
    // burst-fire to catch up — we want steady cadence, not backlog replay.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                app.tick();
                if let Some(flows) = &mut flows {
                    flows.tick(&mut app);
                }
                let healthy = !collectors_panicked();
                if let Some(publisher) = remote {
                    publisher.update(
                        &app.traffic.interfaces(),
                        &app.health_prober,
                        &app.connection_collector,
                    );
                    publisher.set_collectors_ok(healthy);
                }
                if let Some(exporter) = metrics {
                    exporter.update(
                        &app.traffic.interfaces(),
                        &app.health_prober,
                        &app.connection_collector,
                        &app.packet_collector,
                        app.egress_profiler.violation_totals_sorted(),
                    );
                    exporter.set_collectors_ok(healthy);
                }
            }
            _ = &mut shutdown => {
                tracing::info!(target: "netwatch::daemon", "shutdown signal received; draining");
                break;
            }
        }
    }

    // Graceful shutdown: close the open flows, stop capture, then flush
    // whatever is still buffered.
    if let Some(flows) = flows {
        flows.finish(&app);
    }
    finish_session(&mut app);
    if let Some(publisher) = remote {
        publisher.shutdown(std::time::Duration::from_secs(8));
    }
    tracing::info!(target: "netwatch::daemon", "netwatch daemon stopped");
    Ok(())
}

/// Put the cursor on the next finding the packet list shows, or the previous.
///
/// It searched the whole ring, so with a display filter on it could select a
/// packet the list was hiding, and it scrolled to that packet's place in the
/// ring rather than in the list.
fn step_finding(app: &mut App, forward: bool) {
    let found = {
        let packets = app.packet_collector.get_packets();
        let resends = ui::packets::resends(app, &packets);
        let shown = ui::packets::visible_packets(app, &packets);
        let mut findings = shown
            .iter()
            .enumerate()
            .filter(|(_, p)| ui::packets::is_finding(p, &resends))
            .map(|(row, p)| (row, p.id));
        match (app.ui.scroll.packet_selected, forward) {
            (at, true) => findings.find(|(_, id)| *id > at.unwrap_or(0)),
            (at, false) => findings
                .take_while(|(_, id)| *id < at.unwrap_or(u64::MAX))
                .last(),
        }
    };
    if let Some((row, id)) = found {
        app.ui.scroll.packet_selected = Some(id);
        app.ui.scroll.packet_scroll = row;
        app.ui.packet_follow = false;
    }
}

/// Clamp a scroll position after applying a signed delta.
/// `max` is the highest allowed index (inclusive).
fn clamp_scroll(current: usize, delta: isize, max: usize) -> usize {
    ((current as isize + delta).max(0) as usize).min(max)
}

/// Samples retained per (process, host) group for the in-row sparklines.
///
/// Public because the Lite view labels that column with the window it actually
/// covers, which is this many samples — *not* the chart width. The two series
/// have different depths and mislabelling one for the other is exactly the bug
/// the derived label exists to prevent.
pub const TOP_CONN_HISTORY_LEN: usize = 30;

/// Capture this tick's per-(process, host) RX rate into the rolling history
/// used by the Dashboard's Top Connections sparkline. Evicts groups that
/// disappear from the connection list to keep the map bounded.
/// Lite's complete key surface.
///
/// Six keys are advertised in the footer (`q p / ↵ L ?`); navigation and `Esc`
/// are deliberately unadvertised because they're conventions from
/// `less`/`vim`/`top`. The `?` overlay lists everything.
/// Step to the next view and remember it as the new default.
///
/// One implementation called from every key handler. `V` is advertised in all
/// three views' help, but the binding was copy-pasted per handler and Lite's
/// copy was never written — so the cycle silently dead-ended there, in the one
/// view whose help screen also promised it.
fn cycle_view(app: &mut App) {
    app.ui.view_mode = app.ui.view_mode.next();
    app.user_config.view = app.ui.view_mode.name().to_string();
    // Leaving Lite closes its detail pane, exactly as `L` does — otherwise it
    // reopens on whatever row is selected when you cycle back around.
    if app.ui.view_mode != ViewMode::Lite {
        app.ui.lite.detail_open = false;
    }
}

/// Dense's key surface.
///
/// Deliberately small, for the same reason Lite's is: the view advertises its
/// bindings in the box borders, and a binding that isn't written on the screen
/// may as well not exist. Everything here appears in a footer somewhere.
fn handle_dense_key(app: &mut App, key: crossterm::event::KeyEvent) -> bool {
    // Rows as drawn — headers plus the children of open groups — so the
    // cursor cannot run past a folded group into rows nobody is seeing.
    let conn_count = crate::ui::dense::visible_conn_count(app);
    match key.code {
        // Space folds here as it does on every other tree; pause is `p`.
        KeyCode::Enter | KeyCode::Char(' ') => app.toggle_dense_fold(),
        KeyCode::Char('z') => {
            app.ui.dense_collapsed.toggle_all();
            app.ui.scroll.connection_scroll = 0;
        }
        KeyCode::Char('q') => return true,
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return true,
        KeyCode::Char('V') | KeyCode::Char('v') => cycle_view(app),
        KeyCode::Char('L') => app.ui.view_mode = ViewMode::Lite,
        // Esc backs out one level: a zoomed box first, then the view.
        KeyCode::Esc if app.ui.dense_zoom.is_some() => app.ui.dense_zoom = None,
        KeyCode::Esc => app.ui.view_mode = ViewMode::Full,
        // The number on a box's border is its key: zoom it, or restore the
        // grid if it is already zoomed.
        KeyCode::Char(c @ '1'..='4') => {
            let which = crate::ui::dense::DenseBox::from_key(c);
            app.ui.dense_zoom = if app.ui.dense_zoom == which {
                None
            } else {
                which
            };
        }
        KeyCode::Char('?') => app.ui.show_help = true,
        KeyCode::Char('p') => app.toggle_pause(),
        KeyCode::Char(',') => {
            app.ui.show_settings = !app.ui.show_settings;
            app.ui.settings_editing = false;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.ui.scroll.connection_scroll = app.ui.scroll.connection_scroll.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            // Clamp to the live row count so the detail panel can never point
            // at a connection that has already closed.
            let last = conn_count.saturating_sub(1);
            app.ui.scroll.connection_scroll = (app.ui.scroll.connection_scroll + 1).min(last);
        }
        KeyCode::Home => app.ui.scroll.connection_scroll = 0,
        KeyCode::End => app.ui.scroll.connection_scroll = conn_count.saturating_sub(1),
        _ => {}
    }
    false
}

fn handle_lite_key(app: &mut App, key: crossterm::event::KeyEvent) -> bool {
    use crate::ui::lite;

    // Filter input swallows printable keys, so it has to be checked first.
    if app.ui.lite.filter_input {
        match key.code {
            KeyCode::Esc => {
                app.ui.lite.filter_input = false;
                app.ui.lite.filter_text.clear();
                app.ui.lite.selected = 0;
                app.ui.lite.offset = 0;
            }
            // Commit the filter but keep it applied — the list stays narrowed
            // so ↵ can then open detail on a match.
            KeyCode::Enter => app.ui.lite.filter_input = false,
            KeyCode::Backspace => {
                app.ui.lite.filter_text.pop();
                app.ui.lite.selected = 0;
                app.ui.lite.offset = 0;
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return true,
            KeyCode::Char(c) => {
                app.ui.lite.filter_text.push(c);
                app.ui.lite.selected = 0;
                app.ui.lite.offset = 0;
            }
            _ => {}
        }
        return false;
    }

    let talkers = lite::filter_talkers(lite::collect_talkers(app), &app.ui.lite.filter_text);
    let count = talkers.len();
    // Below the grid, render shows "too small" instead of a layout, and
    // `Layout::new` underflows, so there are no visible rows to page through.
    let area = app.ui.last_area;
    let visible = if area.width < lite::GRID_W || area.height < lite::GRID_H {
        0
    } else {
        lite::Layout::new(area).visible_talkers(app.ui.lite.detail_open)
    };

    match key.code {
        KeyCode::Char('q') => return true,
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return true,
        KeyCode::Char('L') => {
            app.ui.view_mode = ViewMode::Full;
            app.ui.lite.detail_open = false;
            app.ui.lite.filter_input = false;
        }
        KeyCode::Char('V') | KeyCode::Char('v') => cycle_view(app),
        KeyCode::Char('?') => app.ui.show_help = true,
        KeyCode::Char('p') => app.toggle_pause(),
        KeyCode::Char('/') => {
            app.ui.lite.filter_input = true;
            app.ui.lite.filter_text.clear();
        }
        KeyCode::Enter => app.ui.lite.detail_open = !app.ui.lite.detail_open,
        KeyCode::Esc => {
            // Esc unwinds one layer at a time: detail, then the filter.
            if app.ui.lite.detail_open {
                app.ui.lite.detail_open = false;
            } else if !app.ui.lite.filter_text.is_empty() {
                app.ui.lite.filter_text.clear();
                app.ui.lite.selected = 0;
                app.ui.lite.offset = 0;
            }
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if count > 0 {
                app.ui.lite.selected = (app.ui.lite.selected + 1).min(count - 1);
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.ui.lite.selected = app.ui.lite.selected.saturating_sub(1);
        }
        _ => {}
    }

    clamp_lite_scroll(app, count, visible);
    false
}

/// Keep the selection inside the visible window, and — when detail is open —
/// far enough from the bottom that its three rows fit before the prompt row.
fn clamp_lite_scroll(app: &mut App, count: usize, visible: u16) {
    let lite = &mut app.ui.lite;
    if count == 0 {
        lite.selected = 0;
        lite.offset = 0;
        return;
    }
    lite.selected = lite.selected.min(count - 1);
    let visible = visible.max(1) as usize;

    if lite.selected < lite.offset {
        lite.offset = lite.selected;
    }
    // The detail block consumes rows *below* the selected row, so when it's
    // open the selection must sit at least DETAIL_ROWS above the window
    // bottom. `visible` already excludes those rows, so the same arithmetic
    // covers both cases.
    if lite.selected >= lite.offset + visible {
        lite.offset = lite.selected + 1 - visible;
    }
    let max_offset = count.saturating_sub(visible);
    lite.offset = lite.offset.min(max_offset);
}

fn update_top_conn_history(
    history: &mut HashMap<(String, String), VecDeque<u64>>,
    conns: &[Connection],
) {
    // Each group's rate, and whether its sample has been taken.
    let mut current_groups: HashMap<(&str, &str), (f64, Cell<bool>)> =
        HashMap::with_capacity(conns.len());
    for c in conns {
        if c.state == "LISTEN" || c.state == "CLOSED" || c.remote_addr.is_empty() {
            continue;
        }
        let proc = c.process_name.as_deref().unwrap_or("—");
        let host = top_conn_host(&c.remote_addr);
        let entry = current_groups.entry((proc, host)).or_default();
        entry.0 += c.rx_rate.unwrap_or(0.0);
    }

    let push = |buf: &mut VecDeque<u64>, rate: f64| {
        buf.push_back(rate.round() as u64);
        if buf.len() > TOP_CONN_HISTORY_LEN + SPARE_SAMPLES {
            buf.pop_front();
        }
    };
    // Most groups are already in the history. A pair of Strings to look each
    // one up took most of this pass on a 10,000-row table.
    history.retain(|(proc, host), buf| {
        let Some((rate, taken)) = current_groups.get(&(proc.as_str(), host.as_str())) else {
            return false;
        };
        taken.set(true);
        push(buf, *rate);
        true
    });
    for (&(proc, host), (rate, taken)) in &current_groups {
        if !taken.get() {
            let key = (proc.to_string(), host.to_string());
            push(history.entry(key).or_default(), *rate);
        }
    }
}

/// Strip the trailing :port from a remote_addr; preserves IPv6 brackets.
/// Must match the grouping key used in `dashboard::render_top_connections`.
/// The host half of a `top_conn_history` key.
///
/// `pub(crate)` because every view that looks that cache up must key it
/// exactly the same way — Dense split addresses with its own helper, which
/// strips the brackets this keeps, so the sparkline lookup missed on every
/// IPv6 row and those rows drew a flat baseline as if they were idle.
pub(crate) fn top_conn_host(addr: &str) -> &str {
    if let Some(stripped) = addr.strip_prefix('[') {
        if let Some(end) = stripped.find("]:") {
            // Through the closing bracket: the `[` and the `]` are one byte each.
            return &addr[..end + 2];
        }
    }
    if let Some(colon) = addr.rfind(':') {
        &addr[..colon]
    } else {
        addr
    }
}

/// Samples retained per (process, pid) for the Processes tab's chart.
///
/// As many as an interface keeps, so the chart can draw one sample per
/// sub-column as every other throughput chart does. At sixty, a wide chart
/// had to repeat each sample across two or three columns and a one-second
/// burst became a solid block.
pub const TOP_PROC_HISTORY_LEN: usize = tick_history_len(1000);
/// Kept beyond what a graph's window holds. Its left edge is still sliding
/// off the oldest sample when the next one arrives.
pub const SPARE_SAMPLES: usize = 4;
const IFACE_EVENTS_CAP: usize = 200;

#[derive(Debug, Clone)]
pub struct IfaceChangeEvent {
    pub when: std::time::Instant,
    pub name: String,
    pub kind: IfaceChangeKind,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfaceChangeKind {
    Up,
    Down,
    IpChanged,
    Added,
    Removed,
}

/// Add each radio's signal, counted up from the floor of the graph.
fn update_signal_history(
    history: &mut HashMap<String, VecDeque<u64>>,
    interfaces: &[crate::collectors::traffic::InterfaceTraffic],
) {
    history.retain(|name, _| interfaces.iter().any(|i| i.name == *name));
    for i in interfaces {
        let Some(dbm) = i.signal_dbm else {
            continue;
        };
        let above = (dbm - crate::ui::interfaces::SIGNAL_FLOOR_DBM).max(0) as u64;
        let buf = history.entry(i.name.clone()).or_default();
        buf.push_back(above);
        if buf.len() > TOP_PROC_HISTORY_LEN {
            buf.pop_front();
        }
    }
}

/// Samples of the kernel's round trip kept per process: one a dump, and a dump
/// every [`HEALTH_PROBE_TICKS`] refreshes.
const PROC_RTT_SAMPLES: usize = TOP_PROC_HISTORY_LEN / HEALTH_PROBE_TICKS as usize;

/// Add one kernel dump to each process's round trip and retransmits.
fn update_proc_tcp(
    known: &mut HashMap<(String, Option<u32>), crate::state::ProcTcp>,
    conns: &[Connection],
    flows: &crate::collectors::tcp_info::FlowMap,
) {
    use crate::collectors::tcp_info::normalize_endpoint;
    /// Shortest round trip in microseconds, and retransmits.
    type Seen = (Option<u32>, u64);
    let mut now: HashMap<(Option<&str>, Option<u32>), Seen> = HashMap::new();
    for c in conns {
        let info = (c.state == "ESTABLISHED")
            .then(|| {
                flows.get(&(
                    normalize_endpoint(&c.local_addr),
                    normalize_endpoint(&c.remote_addr),
                ))
            })
            .flatten();
        let seen = now
            .entry((c.process_name.as_deref(), c.pid))
            .or_insert((None, 0));
        if let Some(info) = info {
            // Loopback is microseconds away and would be every program's best.
            let local = addr_parts(&c.remote_addr)
                .0
                .is_some_and(crate::collectors::flow_log::is_loopback);
            let rtt = info.rtt_us.filter(|&us| us > 0 && !local);
            seen.0 = [seen.0, rtt].into_iter().flatten().min();
            seen.1 += u64::from(info.total_retrans.unwrap_or(0));
        }
    }
    let now: HashMap<(String, Option<u32>), Seen> = now
        .into_iter()
        .map(|((name, pid), v)| {
            let name = crate::collectors::connections::process_label(name, pid);
            ((name, pid), v)
        })
        .collect();
    known.retain(|k, _| now.contains_key(k));
    for (key, (rtt, retransmits)) in now {
        let p = known.entry(key).or_default();
        p.rtt_ms = rtt.map(|us| f64::from(us) / 1000.0);
        p.retransmits = retransmits;
        match rtt {
            Some(us) => {
                p.since.get_or_insert_with(std::time::Instant::now);
                p.rtt_history.push_back(u64::from(us));
            }
            // No connection to time. A gap in the middle draws as one.
            None if !p.rtt_history.is_empty() => p.rtt_history.push_back(0),
            None => {}
        }
        if p.rtt_history.len() > PROC_RTT_SAMPLES {
            p.rtt_history.pop_front();
        }
    }
}

/// Capture one direction's per-(process, pid) rate into a rolling 60-sample
/// history used by the Process drill-in chart. Mirrors
/// update_top_conn_history but keyed by pid.
fn update_top_proc_history(
    history: &mut HashMap<(String, Option<u32>), VecDeque<u64>>,
    conns: &[Connection],
    rate: impl Fn(&Connection) -> Option<f64>,
) {
    let mut current: HashMap<(String, Option<u32>), f64> = HashMap::new();
    for c in conns {
        // The rows the table counts, UDP among them: QUIC is most of a browser.
        if c.state == "LISTEN" || c.state == "CLOSED" {
            continue;
        }
        let name = crate::collectors::connections::process_label(c.process_name.as_deref(), c.pid);
        let entry = current.entry((name, c.pid)).or_insert(0.0);
        *entry += rate(c).unwrap_or(0.0);
    }
    history.retain(|k, _| current.contains_key(k));
    for (key, rate) in current {
        let buf = history.entry(key).or_default();
        buf.push_back(rate.round() as u64);
        if buf.len() > TOP_PROC_HISTORY_LEN {
            buf.pop_front();
        }
    }
}

/// Diff a refreshed `interface_info` snapshot against the previous one and
/// append change events. Caller is responsible for swapping `prev` with the
/// new snapshot afterwards.
fn diff_interfaces(
    prev: &[InterfaceInfo],
    curr: &[InterfaceInfo],
    events: &mut VecDeque<IfaceChangeEvent>,
) {
    use std::collections::HashSet;
    let now = std::time::Instant::now();
    let prev_names: HashSet<&str> = prev.iter().map(|i| i.name.as_str()).collect();
    let curr_names: HashSet<&str> = curr.iter().map(|i| i.name.as_str()).collect();

    for iface in curr {
        if !prev_names.contains(iface.name.as_str()) {
            events.push_back(IfaceChangeEvent {
                when: now,
                name: iface.name.clone(),
                kind: IfaceChangeKind::Added,
                detail: iface.ipv4.clone().unwrap_or_else(|| "—".into()),
            });
            continue;
        }
        let p = prev.iter().find(|i| i.name == iface.name).unwrap();
        if p.is_up != iface.is_up {
            events.push_back(IfaceChangeEvent {
                when: now,
                name: iface.name.clone(),
                kind: if iface.is_up {
                    IfaceChangeKind::Up
                } else {
                    IfaceChangeKind::Down
                },
                detail: iface.ipv4.clone().unwrap_or_default(),
            });
        }
        if p.ipv4 != iface.ipv4 {
            events.push_back(IfaceChangeEvent {
                when: now,
                name: iface.name.clone(),
                kind: IfaceChangeKind::IpChanged,
                detail: format!(
                    "{} → {}",
                    p.ipv4.clone().unwrap_or_else(|| "—".into()),
                    iface.ipv4.clone().unwrap_or_else(|| "—".into())
                ),
            });
        }
    }
    for iface in prev {
        if !curr_names.contains(iface.name.as_str()) {
            events.push_back(IfaceChangeEvent {
                when: now,
                name: iface.name.clone(),
                kind: IfaceChangeKind::Removed,
                detail: String::new(),
            });
        }
    }

    while events.len() > IFACE_EVENTS_CAP {
        events.pop_front();
    }
}

fn handle_mouse(app: &mut App, mouse: crossterm::event::MouseEvent) {
    let col = mouse.column;
    let row = mouse.row;
    let area = app.ui.last_area;

    match mouse.kind {
        MouseEventKind::Down(MouseButton::Left) => {
            // Header row: click on tabs (row 0 or 1 within header area)
            if row < 3 {
                if let Some(tab) = ui::widgets::tab_at_column(col, area.width, app.ui.current_tab) {
                    app.ui.current_tab = tab;
                    return;
                }
            }

            // Content area: click to select a row
            // Header is 3 rows, footer is 3 rows, content borders add 1+1
            let content_top = 3 + 1; // header + table border top
            let content_bottom = area.height.saturating_sub(3); // above footer
            if row >= content_top && row < content_bottom {
                let clicked_row = (row - content_top) as usize;
                match app.ui.current_tab {
                    Tab::Connections if !app.ui.traceroute_view_open => {
                        // Map the screen click to a connection index. The
                        // Connections tab has a chip row + detail strip the
                        // generic content_top/content_bottom above doesn't
                        // know about, so we re-compute the table's actual
                        // inner rect via the same helper the renderer uses.
                        // This also fixes the bug (issue #28) where the
                        // selection was being set to `connection_scroll +
                        // visible_row` — i.e. relative to the previously
                        // selected row, not to the visible window — which
                        // made clicks land on rows further down than the
                        // one the user clicked.
                        let inner = crate::ui::connections::table_inner_area(
                            area,
                            crate::ui::connections::visible_row_count(app),
                        );
                        if row < inner.y || row >= inner.y + inner.height {
                            return;
                        }
                        let row_within = (row - inner.y) as usize;
                        if row_within == 0 {
                            return; // table column-header row
                        }
                        let visible_row = row_within - 1;

                        // Against the *row* list, not the connection list —
                        // under a group mode those differ by the header rows,
                        // and indexing the wrong one is issue #28 again.
                        let view = crate::ui::connections::current_view(app);
                        let rows = view.rows(&app.ui.connection_collapsed);
                        if rows.is_empty() {
                            return;
                        }
                        let visible_rows = inner.height.saturating_sub(1) as usize;
                        let max_idx = rows.len().saturating_sub(1);
                        let selected = app.ui.scroll.connection_scroll.min(max_idx);
                        let window_top = crate::ui::connections::compute_window_top(
                            selected,
                            rows.len(),
                            visible_rows,
                        );
                        let idx = (window_top + visible_row).min(max_idx);
                        // Clicking a header folds it, matching the Egress
                        // tab's chevron behaviour.
                        let clicked_header = matches!(
                            rows.get(idx),
                            Some(crate::ui::connections::ConnRow::Parent { .. })
                        );
                        let key = match rows.get(idx) {
                            Some(crate::ui::connections::ConnRow::Parent { group, .. }) => {
                                Some(group.key.clone())
                            }
                            _ => None,
                        };
                        drop(rows);
                        drop(view);
                        app.ui.scroll.connection_scroll = idx;
                        if clicked_header {
                            if let Some(k) = key {
                                app.ui.connection_collapsed.toggle(&k);
                            }
                        }
                    }
                    Tab::Packets if !app.ui.stream_view_open => {
                        if clicked_row > 0 {
                            let visible_row = clicked_row - 1;
                            let packets = app.packet_collector.get_packets();
                            // Index into the filtered view (what's on screen),
                            // not the full capture, so clicking a row selects
                            // the packet actually shown there.
                            let visible = crate::ui::packets::visible_packets(app, &packets);
                            let scroll_base = if app.ui.packet_follow {
                                let visible_height =
                                    (content_bottom - content_top).saturating_sub(1) as usize;
                                visible.len().saturating_sub(visible_height)
                            } else {
                                app.ui.scroll.packet_scroll
                            };
                            let idx = scroll_base + visible_row;
                            if let Some(pkt) = visible.get(idx) {
                                app.ui.packet_follow = false;
                                app.ui.scroll.packet_scroll = idx;
                                app.ui.scroll.packet_selected = Some(pkt.id);
                            }
                        }
                    }
                    Tab::Topology if !app.ui.traceroute_view_open => {
                        crate::ui::topology::click(app, area, col, row);
                    }
                    Tab::Timeline => {
                        crate::ui::timeline::click(app, area, row);
                    }
                    Tab::Processes => {
                        let inner = crate::ui::processes::table_inner_area(
                            area,
                            crate::ui::processes::rows(app).len(),
                        );
                        if mouse.row > inner.y && mouse.row < inner.bottom() {
                            let rows = crate::ui::processes::rows(app);
                            let total = rows.len();
                            let visible = inner.height.saturating_sub(1) as usize;
                            let selected =
                                app.ui.scroll.process_scroll.min(total.saturating_sub(1));
                            let top = crate::ui::processes::window_top(selected, total, visible);
                            let index = top + (mouse.row - inner.y - 1) as usize;
                            if let Some(row) = rows.get(index) {
                                app.ui.scroll.process_scroll = index;
                                // Clicking a program folds it, as on
                                // Connections and Egress.
                                if row.collapsed.is_some() {
                                    app.ui.process_collapsed.toggle(&row.proc.process_name);
                                }
                            }
                        }
                    }
                    Tab::Egress => {
                        let Some(at) = crate::ui::egress::row_at(app, area, row) else {
                            return;
                        };
                        app.ui.scroll.egress_scroll = at.index;
                        // The chevron is in the leading columns of a row that
                        // folds; anywhere else just selects.
                        if at.folds && col <= area.x + 3 {
                            crate::ui::egress::toggle_fold(app);
                        }
                    }
                    _ => {}
                }
            }
        }
        MouseEventKind::ScrollUp => {
            scroll_tab(app, -3);
            if app.ui.show_help {
                app.ui.scroll.help_scroll = clamp_scroll(app.ui.scroll.help_scroll, -3, usize::MAX);
            }
        }
        MouseEventKind::ScrollDown => {
            scroll_tab(app, 3);
            if app.ui.show_help {
                app.ui.scroll.help_scroll += 3;
            }
        }
        _ => {}
    }
}

/// Apply a scroll delta to whichever list the active tab displays.
/// `delta` is signed: negative = scroll up, positive = scroll down.
/// Bounded scrolling (where a max is known) clamps at the last item;
/// unbounded lists (Stats, Insights) are left unclamped.
fn scroll_tab(app: &mut App, delta: isize) {
    match app.ui.current_tab {
        Tab::Connections => {
            if app.ui.traceroute_view_open {
                app.ui.scroll.traceroute_scroll =
                    clamp_scroll(app.ui.scroll.traceroute_scroll, delta, usize::MAX);
            } else {
                // Clamp against the visible rows so PgDn/arrows can't land
                // on rows the user isn't seeing (issue #26) — which under a
                // group mode means rows including headers, not connections.
                let max = crate::ui::connections::visible_row_count(app).saturating_sub(1);
                app.ui.scroll.connection_scroll =
                    clamp_scroll(app.ui.scroll.connection_scroll, delta, max);
            }
        }
        Tab::Packets => {
            if app.ui.stream_view_open {
                app.ui.scroll.stream_scroll =
                    clamp_scroll(app.ui.scroll.stream_scroll, delta, usize::MAX);
            } else {
                app.ui.packet_follow = false;
                let packets = app.packet_collector.get_packets();
                // Scroll/select within the filtered view, not the full list,
                // so a filter that hides packets can't be scrolled past into
                // out-of-filter rows.
                let visible = crate::ui::packets::visible_packets(app, &packets);
                let max = visible.len().saturating_sub(1);
                app.ui.scroll.packet_scroll = clamp_scroll(app.ui.scroll.packet_scroll, delta, max);
                if let Some(pkt) = visible.get(app.ui.scroll.packet_scroll) {
                    app.ui.scroll.packet_selected = Some(pkt.id);
                }
            }
        }
        Tab::Stats => {
            app.ui.scroll.stats_scroll =
                clamp_scroll(app.ui.scroll.stats_scroll, delta, usize::MAX);
        }
        Tab::Topology => {
            if app.ui.traceroute_view_open {
                app.ui.scroll.traceroute_scroll =
                    clamp_scroll(app.ui.scroll.traceroute_scroll, delta, usize::MAX);
            } else {
                let max = crate::ui::topology::selectable_peers(app)
                    .len()
                    .saturating_sub(1);
                app.ui.scroll.topology_scroll =
                    clamp_scroll(app.ui.scroll.topology_scroll, delta, max);
            }
        }
        Tab::Timeline => {
            crate::ui::timeline::move_selection(app, delta);
        }
        Tab::Processes => {
            let max = crate::ui::processes::rows(app).len().saturating_sub(1);
            app.ui.scroll.process_scroll = clamp_scroll(app.ui.scroll.process_scroll, delta, max);
        }
        Tab::Diagnose if app.diagnose.show_coverage => {
            let max = app.diagnose.engine.coverage().rules.len().saturating_sub(1);
            app.diagnose.coverage_selected =
                clamp_scroll(app.diagnose.coverage_selected, delta, max);
        }
        Tab::Diagnose => {
            let max = app.diagnose.engine.open_count().saturating_sub(1);
            app.diagnose.selected = clamp_scroll(app.diagnose.selected, delta, max);
        }
        Tab::Interfaces => {
            // Clamp against the filtered rows the table draws, not every
            // interface, or the cursor runs past the end under a filter.
            let max = crate::ui::interfaces::visible_count(app).saturating_sub(1);
            // Unset stands for the first row, which is drawn selected.
            let at = app.ui.selected_interface.unwrap_or(0);
            app.ui.selected_interface = Some(clamp_scroll(at, delta, max));
        }
        Tab::Egress => {
            // Clamp against the rows the tree actually draws — process rows
            // plus the destinations of expanded groups — not the raw
            // destination count, or the cursor runs off the end whenever a
            // group is collapsed or a filter is applied.
            let max = crate::ui::egress::visible_rows(app).len().saturating_sub(1);
            app.ui.scroll.egress_scroll = clamp_scroll(app.ui.scroll.egress_scroll, delta, max);
        }
        Tab::Dashboard => {
            // Clamp against the rows the panel draws — headers plus the
            // children of expanded groups — so the cursor can't run past a
            // folded group into rows nobody is seeing.
            let max = crate::ui::dashboard::visible_row_count(app).saturating_sub(1);
            app.ui.scroll.dashboard_conn_scroll =
                match (app.ui.scroll.dashboard_conn_scroll, delta < 0) {
                    // Off the top puts the panel back in read-only mode
                    // rather than pinning the cursor to row 0.
                    (Some(0) | None, true) => None,
                    (None, false) => Some(0),
                    (Some(i), _) => Some(clamp_scroll(i, delta, max)),
                };
        }
    }
}

// ── Key event handlers ─────────────────────────────────────────────────────
//
// The event loop in `run()` delegates to `handle_key`, which routes to one
// of four mode-specific handlers depending on which overlay is active.
// Returns `true` if the application should exit.

/// Routes the key, then decides whether a quit stands. With `confirm_quit`
/// on, `q` raises a prompt and the next key answers it; Ctrl+C always quits
/// at once, since a user reaching for it means it.
pub(crate) fn handle_key(app: &mut App, key: crossterm::event::KeyEvent) -> bool {
    if app.ui.quit_pending {
        app.ui.quit_pending = false;
        return confirms_quit(key.code);
    }
    if !route_key(app, key) {
        return false;
    }
    if is_ctrl_c(key) || !app.user_config.confirm_quit {
        return true;
    }
    app.ui.quit_pending = true;
    false
}

fn is_ctrl_c(key: crossterm::event::KeyEvent) -> bool {
    key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL)
}

/// Whether a key answers "yes" to the quit prompt. `q` counts, so quitting
/// on purpose is `q q`; anything else cancels.
fn confirms_quit(code: KeyCode) -> bool {
    matches!(
        code,
        KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Char('q') | KeyCode::Enter
    )
}

fn route_key(app: &mut App, key: crossterm::event::KeyEvent) -> bool {
    // The export preview owns every key while it is open, in every view,
    // except Ctrl+C, which quits from anywhere. Quitting drops the dialog,
    // and that cancels a write in progress and removes its temporary file.
    if let Some(dialog) = app.capture_export.as_mut() {
        if is_ctrl_c(key) {
            return true;
        }
        if let Some(status) = dialog.key(key) {
            app.capture_export = None;
            app.ui.export_status = Some(status);
            app.ui.export_status_tick = 0;
        }
        return false;
    }
    // Overlays intercept first
    if app.ui.show_help {
        return handle_help_key(app, key);
    }
    if app.ui.show_capture_help {
        // Capture may have started since, and then nothing is drawn: a key
        // must not go to a panel that is not there.
        if crate::ui::widgets::capture_failure(app).is_some() {
            return handle_capture_help_key(app, key);
        }
        app.ui.show_capture_help = false;
    }
    // The settings modal owns input whenever it is open, in every view. It has
    // to: the View row switches the live view, so if the per-view handlers ran
    // first, changing the setting to Lite would hand the next keystroke to
    // Lite's handler and leave the open modal with no way to control it.
    if app.ui.show_settings {
        return handle_settings_key(app, key);
    }
    // The palette owns the keyboard while it is open. A command is the key
    // it names, sent through this same function once the palette has closed.
    if app.ui.palette.open {
        if is_ctrl_c(key) {
            return true;
        }
        return match ui::palette::handle_key(&mut app.ui.palette, app.ui.current_tab, key.code) {
            ui::palette::Outcome::Run(code) => route_key(
                app,
                crossterm::event::KeyEvent::new(code, KeyModifiers::NONE),
            ),
            ui::palette::Outcome::Stay | ui::palette::Outcome::Closed => false,
        };
    }
    // Lite owns its whole key surface — the full TUI's ~40 bindings would
    // undermine the point of the view. Handled after the help overlay so `?`
    // still works, and before everything else.
    if app.ui.view_mode == ViewMode::Lite {
        return handle_lite_key(app, key);
    }
    if app.ui.view_mode == ViewMode::Dense {
        return handle_dense_key(app, key);
    }
    if app.ui.show_memory_stats {
        // Tiny dedicated handler — Esc / M / q close, Ctrl-C quits.
        match key.code {
            KeyCode::Esc | KeyCode::Char('M') | KeyCode::Char('q') => {
                app.ui.show_memory_stats = false
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return true,
            _ => {}
        }
        return false;
    }
    if app.ui.sort_picker.is_open() {
        // auto-close if tab changed to a non-sortable tab (e.g. via mouse)
        if sort_columns_for_tab(app.ui.current_tab).is_empty() {
            app.ui.sort_picker.close();
        } else {
            let cols = sort_columns_for_tab(app.ui.current_tab);
            let action = app.ui.sort_picker.handle_key(key, cols);
            match action {
                ui::sort_picker::PickerAction::Select(col_idx) => {
                    let tab = app.ui.current_tab;
                    app.ui
                        .sort_states
                        .entry(tab)
                        .and_modify(|s| s.column = col_idx)
                        .or_insert(TabSortState {
                            column: col_idx,
                            ascending: true,
                        });
                    // Egress renders from its own mode enum rather than a
                    // column index, so the pick has to land there too.
                    // `ui::egress::COLUMNS` is declared in `EgressSort::ALL`
                    // order precisely so this is an index lookup.
                    if tab == Tab::Egress {
                        if let Some(mode) = crate::state::EgressSort::ALL.get(col_idx) {
                            app.ui.egress_sort = *mode;
                            app.ui.scroll.egress_scroll = 0;
                        }
                    }
                }
                ui::sort_picker::PickerAction::ToggleDirection => {
                    let tab = app.ui.current_tab;
                    if let Some(state) = app.ui.sort_states.get_mut(&tab) {
                        state.ascending = !state.ascending;
                    }
                }
                ui::sort_picker::PickerAction::Close | ui::sort_picker::PickerAction::None => {}
            }
            return false;
        }
    }
    // Text input modes
    if app.ui.packet_filter_input && app.ui.current_tab == Tab::Packets {
        handle_filter_input(app, key);
        return false;
    }
    if app.ui.connection_filter_input && app.ui.current_tab == Tab::Connections {
        handle_connection_filter_input(app, key);
        return false;
    }
    if app.ui.egress_filter_input && app.ui.current_tab == Tab::Egress {
        handle_egress_filter_input(app, key);
        return false;
    }
    // Ahead of `handle_main_key`, so the confirmation swallows `y` before the
    // yank binding sees it — and so any other key cancels rather than doing
    // something unrelated while a destructive prompt is on screen.
    if app.ui.egress_pending_removal.is_some() && app.ui.current_tab == Tab::Egress {
        if confirms_removal(key.code) {
            app.confirm_egress_removal();
        } else {
            app.cancel_egress_removal();
        }
        return false;
    }

    // Drill-through. `↵` on a process, a timeline event or a topology peer
    // opens Connections on it, and `↵` on a connection opens Packets on it:
    // each of those is a step into the thing under the cursor, and `esc`
    // should be the step back out. It used to do nothing, and the way back
    // was remembering which digit you came from. The path is kept only for
    // `↵` moves; a tab chosen by its digit is a new place, not a deeper one.
    if key.code == KeyCode::Esc && esc_steps_back(app) {
        if let Some(back) = app.ui.drill_path.pop() {
            // The filter the drill applied belongs to the drill.
            if app.ui.current_tab == Tab::Packets {
                app.ui.packet_filter_active = None;
                app.ui.packet_filter_text.clear();
            } else if app.ui.current_tab == Tab::Connections {
                app.ui.connection_filter_active = None;
                app.ui.connection_filter_text.clear();
            }
            app.ui.current_tab = back;
            return false;
        }
    }
    let before = app.ui.current_tab;
    let quit = handle_main_key(app, key);
    let after = app.ui.current_tab;
    if after != before {
        if key.code == KeyCode::Enter {
            if !app.ui.drill_path.contains(&after) {
                app.ui.drill_path.push(before);
            }
        } else {
            app.ui.drill_path.clear();
        }
    }
    quit
}

/// Open Connections on one host. The filter is Connections' own: `↵` on
/// Topology and Timeline used to set the Packets one, so it opened the whole
/// list and left Packets filtered.
fn open_connections_to(app: &mut App, ip: &str) {
    app.ui.connection_filter_text = ip.to_string();
    app.ui.connection_filter_active = Some(ip.to_string());
    app.ui.connection_filter_input = false;
    app.ui.scroll.connection_scroll = 0;
    app.ui.current_tab = Tab::Connections;
}

/// Whether `esc` is free to mean "back one drill level": there is a level to
/// go back to, and nothing on this tab has a narrower claim on the key.
fn esc_steps_back(app: &App) -> bool {
    if app.ui.drill_path.is_empty() {
        return false;
    }
    match app.ui.current_tab {
        Tab::Packets => !app.ui.stream_view_open,
        Tab::Connections => !app.ui.traceroute_view_open,
        // `esc` clears the traceroute here.
        Tab::Topology => false,
        // And puts the cursor back on now here.
        Tab::Timeline => app.ui.scroll.timeline_cursor.is_none(),
        _ => true,
    }
}

/// Whether a key answers "yes" to the egress removal prompt.
///
/// Only an explicit yes counts; everything else cancels, so a stray keystroke
/// against a destructive prompt is always the safe outcome. `Enter` is
/// deliberately *not* a yes — on this tab it is the add-to-policy binding, and
/// a key that adds in one state and deletes in another is how people delete
/// things they meant to keep.
fn confirms_removal(code: KeyCode) -> bool {
    matches!(code, KeyCode::Char('y') | KeyCode::Char('Y'))
}

fn handle_capture_help_key(app: &mut App, key: crossterm::event::KeyEvent) -> bool {
    match key.code {
        _ if is_ctrl_c(key) => return true,
        KeyCode::Char('y') => {
            if let Some(command) = crate::ui::capture_help::command(app) {
                app.ui.export_status = Some(match crate::clipboard::copy(&command) {
                    Ok(tool) => format!("Copied the commands via {tool}"),
                    Err(e) => format!("Copy failed: {e}"),
                });
                app.ui.export_status_tick = 0;
                app.ui.show_capture_help = false;
            }
        }
        KeyCode::Char('C') | KeyCode::Char('q') | KeyCode::Esc | KeyCode::Enter => {
            app.ui.show_capture_help = false;
        }
        _ => {}
    }
    false
}

fn handle_help_key(app: &mut App, key: crossterm::event::KeyEvent) -> bool {
    match key.code {
        // `q` closes, like Esc: pressed on an overlay it means "close this"
        // far more often than "quit netwatch" (#94).
        KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q') => {
            app.ui.show_help = false;
            app.ui.scroll.help_scroll = 0;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.ui.scroll.help_scroll = app.ui.scroll.help_scroll.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            app.ui.scroll.help_scroll += 1;
        }
        // The overlay lists `PgUp/PgDn` among the keys that scroll, and is
        // itself six pages long. They did nothing here.
        KeyCode::PageUp => {
            app.ui.scroll.help_scroll = app.ui.scroll.help_scroll.saturating_sub(10);
        }
        KeyCode::PageDown | KeyCode::Char(' ') => {
            app.ui.scroll.help_scroll += 10;
        }
        KeyCode::Home => app.ui.scroll.help_scroll = 0,
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return true,
        _ => {}
    }
    false
}

fn handle_settings_key(app: &mut App, key: crossterm::event::KeyEvent) -> bool {
    if app.ui.settings_editing {
        match key.code {
            KeyCode::Enter => {
                let value = app.ui.settings_edit_buf.clone();
                let cursor = app.ui.settings_cursor;
                match ui::settings::apply_edit(&mut app.user_config, cursor, &value) {
                    Ok(()) => {
                        app.ui.show_geo = app.user_config.show_geo;
                        app.ui.packet_follow = app.user_config.packet_follow;
                        app.ui.timeline_window = app.user_config.timeline_window_enum();
                        app.theme = crate::theme::by_name(&app.user_config.theme);
                        app.graph_style = crate::graph::by_name(&app.user_config.graph_style);
                        if (ui::settings::cursor::AI_INSIGHTS..=ui::settings::cursor::AI_ENDPOINT)
                            .contains(&cursor)
                        {
                            app.insights_collector = if app.user_config.insights_enabled {
                                Some(crate::collectors::insights::InsightsCollector::new(
                                    &app.user_config.insights_model,
                                    &app.user_config.insights_endpoint,
                                ))
                            } else {
                                None
                            };
                            if let Some(collector) = &mut app.insights_collector {
                                collector.start();
                            }
                        }
                        app.ui.settings_status = Some("✓ Applied".into());
                        app.ui.settings_status_tick = 0;
                    }
                    Err(msg) => {
                        app.ui.settings_status = Some(format!("✗ {}", msg));
                        app.ui.settings_status_tick = 0;
                    }
                }
                app.ui.settings_editing = false;
            }
            KeyCode::Esc => {
                app.ui.settings_editing = false;
            }
            KeyCode::Backspace => {
                app.ui.settings_edit_buf.pop();
            }
            KeyCode::Char(c) => {
                app.ui.settings_edit_buf.push(c);
            }
            _ => {}
        }
    } else {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                app.ui.show_settings = false;
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return true,
            KeyCode::Up | KeyCode::Char('k') => {
                app.ui.settings_cursor = app.ui.settings_cursor.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if app.ui.settings_cursor + 1 < ui::settings::SETTINGS_COUNT {
                    app.ui.settings_cursor += 1;
                }
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char('h') | KeyCode::Char('l')
                if app.ui.settings_cursor == ui::settings::cursor::THEME =>
            {
                let names = crate::theme::THEME_NAMES;
                let current = names
                    .iter()
                    .position(|&n| n == app.user_config.theme)
                    .unwrap_or(0);
                let forward = matches!(key.code, KeyCode::Right | KeyCode::Char('l'));
                let next = if forward {
                    (current + 1) % names.len()
                } else {
                    (current + names.len() - 1) % names.len()
                };
                app.user_config.theme = names[next].to_string();
                app.theme = crate::theme::by_name(names[next]);
                app.ui.settings_status = Some(format!("Theme: {}", names[next]));
                app.ui.settings_status_tick = 0;
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char('h') | KeyCode::Char('l')
                if app.ui.settings_cursor == ui::settings::cursor::VIEW =>
            {
                let names = VIEW_MODE_NAMES;
                let current = names
                    .iter()
                    .position(|&n| n == app.user_config.view)
                    .unwrap_or(0);
                let forward = matches!(key.code, KeyCode::Right | KeyCode::Char('l'));
                let next = if forward {
                    (current + 1) % names.len()
                } else {
                    (current + names.len() - 1) % names.len()
                };
                app.user_config.view = names[next].to_string();
                // Switch live, not on restart: a view setting you can't see the
                // effect of is a setting you can't evaluate. `S` still saves.
                app.ui.view_mode = ViewMode::by_name(names[next]);
                app.ui.settings_status = Some(format!("View: {}", names[next]));
                app.ui.settings_status_tick = 0;
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char('h') | KeyCode::Char('l')
                if app.ui.settings_cursor == ui::settings::cursor::DEFAULT_TAB =>
            {
                let names = ui::settings::TAB_NAMES;
                let current = names
                    .iter()
                    .position(|&n| n == app.user_config.default_tab)
                    .unwrap_or(0);
                let forward = matches!(key.code, KeyCode::Right | KeyCode::Char('l'));
                let next = if forward {
                    (current + 1) % names.len()
                } else {
                    (current + names.len() - 1) % names.len()
                };
                app.user_config.default_tab = names[next].to_string();
                app.ui.settings_status = Some(format!("Default tab: {}", names[next]));
                app.ui.settings_status_tick = 0;
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char('h') | KeyCode::Char('l')
                if app.ui.settings_cursor == ui::settings::cursor::GRAPH_STYLE =>
            {
                let names = crate::graph::GRAPH_STYLE_NAMES;
                let current = names
                    .iter()
                    .position(|&n| n == app.user_config.graph_style)
                    .unwrap_or(0);
                let forward = matches!(key.code, KeyCode::Right | KeyCode::Char('l'));
                let next = if forward {
                    (current + 1) % names.len()
                } else {
                    (current + names.len() - 1) % names.len()
                };
                app.user_config.graph_style = names[next].to_string();
                app.graph_style = crate::graph::by_name(names[next]);
                app.ui.settings_status = Some(format!("Graph style: {}", names[next]));
                app.ui.settings_status_tick = 0;
            }
            KeyCode::Left
            | KeyCode::Right
            | KeyCode::Char('h')
            | KeyCode::Char('l')
            | KeyCode::Char(' ')
                if app.ui.settings_cursor == ui::settings::cursor::GRAPH_MOTION =>
            {
                app.user_config.graph_motion = !app.user_config.graph_motion;
                app.ui.settings_status = Some(
                    if app.user_config.graph_motion {
                        "Graph updates: smooth, moving all the time"
                    } else {
                        "Graph updates: tick, one step per sample"
                    }
                    .to_string(),
                );
                app.ui.settings_status_tick = 0;
            }
            KeyCode::Left
            | KeyCode::Right
            | KeyCode::Char('h')
            | KeyCode::Char('l')
            | KeyCode::Char(' ')
                if app.ui.settings_cursor == ui::settings::cursor::GRAPH_FADE =>
            {
                app.user_config.graph_fade = !app.user_config.graph_fade;
                app.ui.settings_status = Some(format!(
                    "Graph fade: {}",
                    if app.user_config.graph_fade {
                        "on"
                    } else {
                        "off"
                    }
                ));
                app.ui.settings_status_tick = 0;
            }
            KeyCode::Left
            | KeyCode::Right
            | KeyCode::Char('h')
            | KeyCode::Char('l')
            | KeyCode::Char(' ')
                if app.ui.settings_cursor == ui::settings::cursor::GROUPS_COLLAPSED =>
            {
                app.user_config.groups_start_collapsed = !app.user_config.groups_start_collapsed;
                // Apply to the live screens too. A preference that only takes
                // effect next launch reads as a broken toggle when the tab
                // behind the overlay visibly disagrees with it.
                if app.user_config.groups_start_collapsed {
                    app.ui.egress_collapsed.collapse_all();
                    app.ui.connection_collapsed.collapse_all();
                    app.ui.process_collapsed.collapse_all();
                    app.ui.dense_collapsed.collapse_all();
                } else {
                    app.ui.egress_collapsed.expand_all();
                    app.ui.connection_collapsed.expand_all();
                    app.ui.process_collapsed.expand_all();
                    app.ui.dense_collapsed.expand_all();
                }
                app.ui.settings_status = Some(format!(
                    "Groups start folded: {}",
                    if app.user_config.groups_start_collapsed {
                        "on"
                    } else {
                        "off"
                    }
                ));
                app.ui.settings_status_tick = 0;
            }
            KeyCode::Left
            | KeyCode::Right
            | KeyCode::Char('h')
            | KeyCode::Char('l')
            | KeyCode::Char(' ')
                if app.ui.settings_cursor == ui::settings::cursor::CONFIRM_QUIT =>
            {
                app.user_config.confirm_quit = !app.user_config.confirm_quit;
                app.ui.settings_status = Some(format!(
                    "Confirm quit: {}",
                    if app.user_config.confirm_quit {
                        "on"
                    } else {
                        "off"
                    }
                ));
                app.ui.settings_status_tick = 0;
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char('h') | KeyCode::Char('l')
                if app.ui.settings_cursor == ui::settings::cursor::SANDBOX =>
            {
                // Sandbox modes cycle: on → strict → off → on. The live
                // sandbox state can't be changed at runtime (Landlock is
                // one-way, dropped caps can't be regained), so this only
                // updates the persistent config — restart applies it.
                const MODES: &[&str] = &["on", "strict", "off"];
                let current = MODES
                    .iter()
                    .position(|m| *m == app.user_config.sandbox)
                    .unwrap_or(0);
                let forward = matches!(key.code, KeyCode::Right | KeyCode::Char('l'));
                let next = if forward {
                    (current + 1) % MODES.len()
                } else {
                    (current + MODES.len() - 1) % MODES.len()
                };
                app.user_config.sandbox = MODES[next].to_string();
                app.ui.settings_status =
                    Some(format!("Sandbox: {} (restart to apply)", MODES[next]));
                app.ui.settings_status_tick = 0;
            }
            KeyCode::Enter => {
                app.ui.settings_editing = true;
                app.ui.settings_edit_buf =
                    ui::settings::get_edit_value(&app.user_config, app.ui.settings_cursor);
            }
            KeyCode::Char('S') => match app.user_config.save() {
                Ok(()) => {
                    let path = NetwatchConfig::path()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default();
                    app.ui.settings_status = Some(format!("✓ Saved to {}", path));
                    app.ui.settings_status_tick = 0;
                }
                Err(e) => {
                    app.ui.settings_status = Some(format!("✗ Save failed: {}", e));
                    app.ui.settings_status_tick = 0;
                }
            },
            _ => {}
        }
    }
    false
}

fn handle_filter_input(app: &mut App, key: crossterm::event::KeyEvent) {
    match key.code {
        KeyCode::Enter => {
            app.ui.packet_filter_input = false;
            if app.ui.packet_filter_text.trim().is_empty() {
                app.ui.packet_filter_active = None;
            } else {
                app.ui.packet_filter_active = Some(app.ui.packet_filter_text.clone());
            }
        }
        KeyCode::Esc => {
            app.ui.packet_filter_input = false;
            app.ui.packet_filter_text = app.ui.packet_filter_active.clone().unwrap_or_default();
        }
        KeyCode::Backspace => {
            app.ui.packet_filter_text.pop();
        }
        KeyCode::Char(c) => {
            app.ui.packet_filter_text.push(c);
        }
        _ => {}
    }
}

fn handle_connection_filter_input(app: &mut App, key: crossterm::event::KeyEvent) {
    match key.code {
        KeyCode::Enter => {
            app.ui.connection_filter_input = false;
            if app.ui.connection_filter_text.trim().is_empty() {
                app.ui.connection_filter_active = None;
            } else {
                app.ui.connection_filter_active = Some(app.ui.connection_filter_text.clone());
            }
            app.ui.scroll.connection_scroll = 0;
        }
        KeyCode::Esc => {
            app.ui.connection_filter_input = false;
            app.ui.connection_filter_text =
                app.ui.connection_filter_active.clone().unwrap_or_default();
        }
        KeyCode::Backspace => {
            app.ui.connection_filter_text.pop();
        }
        KeyCode::Char(c) => {
            app.ui.connection_filter_text.push(c);
        }
        _ => {}
    }
}

fn handle_egress_filter_input(app: &mut App, key: crossterm::event::KeyEvent) {
    match key.code {
        KeyCode::Enter => {
            app.ui.egress_filter_input = false;
            app.ui.egress_filter_active = if app.ui.egress_filter_text.trim().is_empty() {
                None
            } else {
                Some(app.ui.egress_filter_text.clone())
            };
            app.ui.scroll.egress_scroll = 0;
        }
        KeyCode::Esc => {
            // Esc abandons the edit *and* the filter — matching the Procs
            // tab, where Esc means "show me everything again".
            app.ui.egress_filter_input = false;
            app.ui.egress_filter_text.clear();
            app.ui.egress_filter_active = None;
            app.ui.scroll.egress_scroll = 0;
        }
        KeyCode::Backspace => {
            app.ui.egress_filter_text.pop();
            app.ui.egress_filter_active = if app.ui.egress_filter_text.is_empty() {
                None
            } else {
                Some(app.ui.egress_filter_text.clone())
            };
            app.ui.scroll.egress_scroll = 0;
        }
        KeyCode::Char(c) => {
            // Live-apply so the tree narrows as the user types.
            app.ui.egress_filter_text.push(c);
            app.ui.egress_filter_active = Some(app.ui.egress_filter_text.clone());
            app.ui.scroll.egress_scroll = 0;
        }
        _ => {}
    }
}

/// Handles keys during normal navigation (no overlay active, no text input mode).
/// Returns `true` if the application should exit.
fn handle_main_key(app: &mut App, key: crossterm::event::KeyEvent) -> bool {
    match key.code {
        KeyCode::Char('q') => return true,
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return true,
        KeyCode::Char('?') => {
            app.ui.show_help = !app.ui.show_help;
            app.ui.scroll.help_scroll = 0;
        }
        KeyCode::Char(':') => app.ui.palette.open(),
        KeyCode::Char('M') => {
            // Capital M — debug overlay for bounded-collection sizes.
            // Intentionally only the uppercase variant so it doesn't
            // collide with any future lowercase `m` binding.
            app.ui.show_memory_stats = !app.ui.show_memory_stats;
        }
        KeyCode::Char('C') => {
            if crate::ui::widgets::capture_failure(app).is_some() {
                app.ui.show_capture_help = true;
            } else {
                app.ui.export_status = Some("Nothing to set up: capture was not refused".into());
                app.ui.export_status_tick = 0;
            }
        }
        KeyCode::Char('g') => app.ui.show_geo = !app.ui.show_geo,
        KeyCode::Char('P') => {
            // Shift+P — promote the observed egress baseline into a policy
            // file (Horizon 3: observe → *promote* → warn-on-drift).
            app.promote_egress_policy();
        }
        // `t` is not the theme. It was, on the six tabs that had no `t` of
        // their own, which made one key a per-tab control on four tabs and a
        // global repaint on the rest: pressing it for a time range one tab
        // over changed every colour on the screen. The theme is in `,`.
        KeyCode::Char(',') => {
            app.ui.show_settings = !app.ui.show_settings;
            app.ui.settings_editing = false;
            if app.ui.show_settings && app.ui.current_tab == Tab::Diagnose {
                app.ui.settings_cursor = ui::settings::cursor::AI_INSIGHTS;
            }
        }
        KeyCode::Char('p') => app.toggle_pause(),
        KeyCode::Char('r')
            if app.ui.current_tab != Tab::Diagnose || !app.diagnose.show_coverage =>
        {
            app.traffic.update();
            if let Ok(info) = crate::platform::collect_interface_info() {
                app.interface_info = info;
            }
            app.connection_collector.update();
            app.config_collector.update();
            let gateway = app.config_collector.config.gateway.clone();
            let dns = app.config_collector.config.primary_dns();
            app.health_prober.probe(gateway.as_deref(), dns.as_deref());
        }
        KeyCode::Char('R') => match app.incident_recorder.state() {
            crate::collectors::incident::RecorderState::Off => {
                app.arm_incident_recorder();
            }
            crate::collectors::incident::RecorderState::Armed => {
                app.disarm_incident_recorder();
            }
            crate::collectors::incident::RecorderState::Frozen => {
                app.arm_incident_recorder();
            }
        },
        KeyCode::Char('F') => {
            app.freeze_incident_recorder("manual freeze");
        }
        KeyCode::Char('E') => {
            app.preview_incident_bundle();
        }
        // The other half of the Lite toggle; `handle_lite_key` owns Lite→Full.
        KeyCode::Char('L') => app.ui.view_mode = ViewMode::Lite,
        // `V` walks full → lite → dense → full. `L` still jumps straight to
        // Lite, so nobody's muscle memory breaks.
        KeyCode::Char('V') | KeyCode::Char('v') => cycle_view(app),
        // Confirmation for a remediation that will change host state. It has
        // to come before every other binding: while a prompt is up, `y` must
        // mean "yes", not "copy summary".
        KeyCode::Char('y') | KeyCode::Enter
            if app.ui.current_tab == Tab::Diagnose && app.diagnose.pending_apply.is_some() =>
        {
            apply_pending_remediation(app);
        }
        KeyCode::Char('n') | KeyCode::Esc
            if app.ui.current_tab == Tab::Diagnose && app.diagnose.pending_apply.is_some() =>
        {
            app.diagnose.pending_apply = None;
            app.diagnose.set_status("not applied");
        }
        KeyCode::Enter if app.ui.current_tab == Tab::Diagnose && !app.diagnose.show_coverage => {
            stage_remediation(app);
        }
        KeyCode::Char('a')
            if app.ui.current_tab == Tab::Diagnose && !app.diagnose.show_coverage =>
        {
            if let Some(id) = selected_issue_id(app) {
                if app.diagnose.engine.ack(&id) {
                    app.diagnose
                        .set_status(format!("{id} acknowledged — still open, just quiet"));
                }
            }
        }
        KeyCode::Char('m')
            if app.ui.current_tab == Tab::Diagnose && !app.diagnose.show_coverage =>
        {
            if let Some(id) = selected_issue_id(app) {
                if app.diagnose.engine.mute(&id, 60) {
                    // The time it comes back, which the muted row repeats.
                    let until = app
                        .diagnose
                        .engine
                        .get(&id)
                        .and_then(|i| i.state.muted_until())
                        .map(crate::diagnose::issue::hh_mm)
                        .unwrap_or_default();
                    app.diagnose
                        .set_status(format!("{id} muted until {until} — still watched"));
                }
            }
        }
        KeyCode::Char('[') | KeyCode::Char(']')
            if app.ui.current_tab == Tab::Diagnose && app.diagnose.show_coverage =>
        {
            let len = app.user_config.diagnose_targets.len().max(1);
            app.diagnose.target_selected = if key.code == KeyCode::Char(']') {
                (app.diagnose.target_selected + 1) % len
            } else {
                (app.diagnose.target_selected + len - 1) % len
            };
        }
        KeyCode::Char('r') if app.ui.current_tab == Tab::Diagnose && app.diagnose.show_coverage => {
            let reload = || -> Result<crate::config::NetwatchConfig, String> {
                let path = crate::config::NetwatchConfig::path()
                    .ok_or("configuration path unavailable")?;
                let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                let config = crate::config::NetwatchConfig::from_toml(&text, &path)
                    .map_err(|e| e.to_string())?;
                let errors = crate::diagnose::targets::validation_errors(&config.diagnose_targets);
                if !errors.is_empty() {
                    return Err(errors.join("; "));
                }
                Ok(config)
            };
            match reload() {
                Ok(config) => {
                    app.diagnose.target_prober.cancel();
                    app.diagnose.active_prober.cancel();
                    app.user_config.reload_diagnose_settings(config);
                    app.diagnose.target_selected = 0;
                    app.diagnose.set_status(
                        "Diagnose configuration reloaded; changed targets learn separate baselines",
                    );
                }
                Err(e) => app
                    .diagnose
                    .set_status(format!("configuration unchanged: {e}")),
            }
        }
        KeyCode::Char('d')
            if app.ui.current_tab == Tab::Diagnose
                && app.diagnose.show_coverage
                && app
                    .diagnose
                    .engine
                    .coverage()
                    .rules
                    .get(app.diagnose.coverage_selected)
                    .is_some_and(|r| r.rule.starts_with("target.")) =>
        {
            if let Some(target) = app
                .user_config
                .diagnose_targets
                .get_mut(app.diagnose.target_selected)
            {
                target.enabled = !target.enabled;
                match app.user_config.save() {
                    Ok(()) => {
                        app.diagnose.target_prober.cancel();
                        app.diagnose.set_status("target enabled state saved");
                    }
                    Err(e) => {
                        app.user_config.diagnose_targets[app.diagnose.target_selected].enabled =
                            !app.user_config.diagnose_targets[app.diagnose.target_selected].enabled;
                        app.diagnose
                            .set_status(format!("target setting not saved: {e}"));
                    }
                }
            }
        }
        KeyCode::Char('x') if app.ui.current_tab == Tab::Diagnose && app.diagnose.show_coverage => {
            app.diagnose.tests.cancel_all();
            app.traceroute_runner.clear();
            app.diagnose.active_prober.cancel();
            app.diagnose.target_prober.cancel();
            app.diagnose
                .set_status("active and target probes cancelled");
        }
        KeyCode::Char('t') if app.ui.current_tab == Tab::Diagnose && app.diagnose.show_coverage => {
            let message = app.start_coverage_test().unwrap_or_else(|error| error);
            app.diagnose.set_status(message);
        }
        KeyCode::Char('t') if app.ui.current_tab == Tab::Diagnose => {
            if let Some(id) = selected_issue_id(app) {
                let suggestion = app.diagnose.engine.get(&id).and_then(|i| {
                    crate::diagnose::next_test::suggest(
                        i,
                        app.diagnose.capability,
                        app.user_config.third_party_probes,
                        &i.last_seen,
                    )
                });
                let status = match suggestion {
                    Some(s) => app
                        .start_diagnose_test(&id, s.test.id)
                        .unwrap_or_else(|e| e),
                    None => "no test would separate the remaining causes".to_string(),
                };
                app.diagnose.set_status(status);
            }
        }
        KeyCode::Char('d')
            if app.ui.current_tab == Tab::Diagnose && !app.diagnose.show_coverage =>
        {
            if let Some(id) = selected_issue_id(app) {
                let step = app
                    .diagnose
                    .engine
                    .get(&id)
                    .and_then(crate::ui::diagnose::first_manual_step);
                let status = match step {
                    Some(step) => app.mark_diagnose_step_done(&id, step).unwrap_or_else(|e| e),
                    None => "this issue has no step to carry out by hand".to_string(),
                };
                app.diagnose.set_status(status);
            }
        }
        KeyCode::Char('c') if app.ui.current_tab == Tab::Diagnose => {
            app.diagnose.show_coverage = !app.diagnose.show_coverage;
        }
        KeyCode::Char('o') if app.ui.current_tab == Tab::Diagnose => {
            app.diagnose.show_report = !app.diagnose.show_report;
        }
        KeyCode::Char('y') if app.ui.current_tab == Tab::Diagnose => {
            let summary = diagnose_summary(app);
            match crate::clipboard::copy(&summary) {
                Ok(via) => app.diagnose.set_status(format!("summary copied ({via})")),
                Err(e) => app.diagnose.set_status(format!("copy failed: {e}")),
            }
        }
        KeyCode::Char('Y') if app.ui.current_tab == Tab::Diagnose => {
            let issues = app.diagnose.engine.primary();
            let at = app.diagnose.selected.min(issues.len().saturating_sub(1));
            let command = issues.get(at).and_then(|issue| {
                crate::ui::diagnose::copyable(issue, app.diagnose.capability).map(str::to_string)
            });
            let status = match command.map(|c| crate::clipboard::copy(&c)) {
                Some(Ok(via)) => format!("command copied ({via})"),
                Some(Err(e)) => format!("copy failed: {e}"),
                None => "this issue has no command to copy".into(),
            };
            app.diagnose.set_status(status);
        }
        KeyCode::Char('e') if app.ui.current_tab == Tab::Diagnose => {
            export_diagnose_report(app);
        }
        KeyCode::Char('1') => app.ui.current_tab = Tab::Dashboard,
        KeyCode::Char('2') => app.ui.current_tab = Tab::Connections,
        KeyCode::Char('3') => app.ui.current_tab = Tab::Interfaces,
        KeyCode::Char('4') => app.ui.current_tab = Tab::Packets,
        KeyCode::Char('5') => app.ui.current_tab = Tab::Stats,
        KeyCode::Char('6') => app.ui.current_tab = Tab::Topology,
        KeyCode::Char('7') => app.ui.current_tab = Tab::Timeline,
        KeyCode::Char('8') => app.ui.current_tab = Tab::Processes,
        KeyCode::Char('9') => app.ui.current_tab = Tab::Diagnose,
        KeyCode::Char('0') => app.ui.current_tab = Tab::Egress,
        // Stream view controls (intercept before other Packets keys)
        KeyCode::Esc if app.ui.current_tab == Tab::Packets && app.ui.stream_view_open => {
            app.ui.stream_view_open = false;
            app.ui.stream_view_index = None;
            app.ui.scroll.stream_scroll = 0;
            app.ui.stream_view_focus_packet = None;
        }
        KeyCode::Char('h') if app.ui.current_tab == Tab::Packets && app.ui.stream_view_open => {
            app.ui.stream_hex_mode = !app.ui.stream_hex_mode;
        }
        KeyCode::Char('i') if app.ui.current_tab == Tab::Diagnose => {
            if let Some(ref collector) = app.insights_collector {
                let packets = app.packet_collector.get_packets();
                let conns = app.connection_collector.connections();
                let health = app.health_prober.status();
                let interfaces = app.traffic.interfaces();
                let (rx_bps, tx_bps) = interfaces.iter().fold((0.0f64, 0.0f64), |(rx, tx), i| {
                    (rx + i.rx_rate, tx + i.tx_rate)
                });
                let rx_str = crate::ui::widgets::format_bytes_rate(rx_bps);
                let tx_str = crate::ui::widgets::format_bytes_rate(tx_bps);
                let snapshot = crate::collectors::insights::NetworkSnapshot::build(
                    &packets, &conns, &health, &rx_str, &tx_str,
                );
                collector.submit_snapshot(snapshot);
            }
        }
        KeyCode::Char('a') if app.ui.current_tab == Tab::Packets && app.ui.stream_view_open => {
            app.ui.stream_direction_filter = StreamDirectionFilter::Both;
        }
        KeyCode::Right if app.ui.current_tab == Tab::Packets && app.ui.stream_view_open => {
            app.ui.stream_direction_filter = StreamDirectionFilter::AtoB;
        }
        KeyCode::Left if app.ui.current_tab == Tab::Packets && app.ui.stream_view_open => {
            app.ui.stream_direction_filter = StreamDirectionFilter::BtoA;
        }
        KeyCode::Up | KeyCode::Char('k')
            if app.ui.current_tab == Tab::Packets && app.ui.stream_view_open =>
        {
            app.ui.scroll.stream_scroll = app.ui.scroll.stream_scroll.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j')
            if app.ui.current_tab == Tab::Packets && app.ui.stream_view_open =>
        {
            app.ui.scroll.stream_scroll += 1;
        }
        KeyCode::Char('s') if app.ui.current_tab == Tab::Packets && !app.ui.stream_view_open => {
            if let Some(sel_id) = app.ui.scroll.packet_selected {
                // Only a packet the list shows, as for `W`.
                let idx = ui::packets::selected_packet(app, &app.packet_collector.get_packets())
                    .and_then(|p| {
                        p.stream_index
                            .map(|i| (i, p.capture.as_ref().map(|m| m.session.to_string())))
                    });
                if let Some((idx, session)) = idx {
                    app.ui.stream_view_open = true;
                    app.ui.stream_view_index = Some(idx);
                    app.ui.stream_view_session = session;
                    app.ui.stream_direction_filter = StreamDirectionFilter::Both;
                    app.ui.stream_hex_mode = false;
                    // Remember which packet was selected so the stream view
                    // highlights it, and scroll so its bytes are on screen.
                    app.ui.stream_view_focus_packet = Some(sel_id);
                    let focus_line = app
                        .packet_collector
                        .get_stream_in_session(idx, app.ui.stream_view_session.as_deref())
                        .and_then(|s| {
                            crate::ui::packets::build_stream_lines(
                                &s,
                                false,
                                StreamDirectionFilter::Both,
                                Some(sel_id),
                                &app.theme,
                            )
                            .1
                        });
                    app.ui.scroll.stream_scroll = focus_line.map_or(0, |l| l.saturating_sub(2));
                }
            }
        }
        KeyCode::Char('c') if app.ui.current_tab == Tab::Packets => {
            if app.packet_collector.capture_requested() {
                app.packet_collector.stop_capture();
            } else {
                let iface = app.capture_interface.clone();
                let bpf = app.bpf_filter_active.as_deref();
                app.packet_collector.start_capture(&iface, bpf);
            }
        }
        KeyCode::Char('i') if app.ui.current_tab == Tab::Packets => {
            // Cycling while capturing restarts the capture on the new
            // interface (keeping the buffer and BPF filter) — a silent
            // no-op here left users stuck on the wrong NIC (issue #43).
            let was_capturing = app.packet_collector.capture_requested();
            if was_capturing {
                app.packet_collector.stop_capture();
            }
            app.cycle_capture_interface();
            if was_capturing {
                let iface = app.capture_interface.clone();
                let bpf = app.bpf_filter_active.clone();
                app.packet_collector.start_capture(&iface, bpf.as_deref());
            }
        }
        // `x` narrows the list to the expert findings. It used to *clear the
        // capture*, which is a destructive action on an unshifted letter next
        // to `s` and `c` — and the design hands `x` to a harmless filter, so
        // anyone learning the keymap from the screen would have wiped their
        // buffer. Clearing now needs the shift key, like every other
        // irreversible action in the tool.
        KeyCode::Char('x') if app.ui.current_tab == Tab::Packets => {
            app.ui.packet_expert_only = !app.ui.packet_expert_only;
            app.ui.scroll.packet_scroll = 0;
        }
        KeyCode::Char('X') if app.ui.current_tab == Tab::Packets => {
            app.packet_collector.clear();
            app.ui.scroll.packet_scroll = 0;
            app.ui.scroll.packet_selected = None;
            app.caches.bookmarks.clear();
            app.ui.export_status = Some("Capture cleared".into());
        }
        KeyCode::Char('m') if app.ui.current_tab == Tab::Packets && !app.ui.stream_view_open => {
            // Only a packet the list shows, as for `W`.
            let shown = ui::packets::selected_packet(app, &app.packet_collector.get_packets())
                .map(|p| p.id);
            if let Some(sel_id) = shown {
                if !app.caches.bookmarks.remove(&sel_id) {
                    app.caches.bookmarks.insert(sel_id);
                }
            }
        }
        KeyCode::Char('n') if app.ui.current_tab == Tab::Packets && !app.ui.stream_view_open => {
            step_finding(app, true);
        }
        KeyCode::Char(']') if app.ui.current_tab == Tab::Packets && !app.ui.stream_view_open => {
            let packets = app.packet_collector.get_packets();
            let current_id = app.ui.scroll.packet_selected.unwrap_or(0);
            if let Some((idx, pkt)) = packets
                .iter()
                .enumerate()
                .find(|(_, p)| p.id > current_id && app.caches.bookmarks.contains(&p.id))
            {
                app.ui.scroll.packet_selected = Some(pkt.id);
                app.ui.scroll.packet_scroll = idx;
                app.ui.packet_follow = false;
            }
        }
        KeyCode::Char('[') if app.ui.current_tab == Tab::Packets && !app.ui.stream_view_open => {
            let packets = app.packet_collector.get_packets();
            let current_id = app.ui.scroll.packet_selected.unwrap_or(u64::MAX);
            if let Some((idx, pkt)) = packets
                .iter()
                .enumerate()
                .rev()
                .find(|(_, p)| p.id < current_id && app.caches.bookmarks.contains(&p.id))
            {
                app.ui.scroll.packet_selected = Some(pkt.id);
                app.ui.scroll.packet_scroll = idx;
                app.ui.packet_follow = false;
            }
        }
        KeyCode::Char('N') if app.ui.current_tab == Tab::Packets && !app.ui.stream_view_open => {
            step_finding(app, false);
        }
        KeyCode::Char('f') if app.ui.current_tab == Tab::Packets => {
            app.ui.packet_follow = !app.ui.packet_follow;
        }
        KeyCode::Char('f') if app.ui.current_tab == Tab::Interfaces => {
            app.ui.interface_filter = app.ui.interface_filter.cycle();
            app.ui.selected_interface = None;
        }
        KeyCode::Char('f')
            if app.ui.current_tab == Tab::Connections
                && !app.ui.connection_filter_input
                && !app.ui.traceroute_view_open =>
        {
            app.ui.connection_state_filter = app.ui.connection_state_filter.cycle();
            app.ui.scroll.connection_scroll = 0;
        }
        KeyCode::Char('G')
            if app.ui.current_tab == Tab::Connections
                && !app.ui.connection_filter_input
                && !app.ui.traceroute_view_open =>
        {
            app.ui.connection_group = app.ui.connection_group.cycle();
        }
        KeyCode::Char('t') if app.ui.current_tab == Tab::Dashboard => {
            app.ui.dashboard_log_scale = !app.ui.dashboard_log_scale;
        }
        // One setting: the two draw the same chart.
        KeyCode::Char('t') if app.ui.current_tab == Tab::Interfaces => {
            app.ui.dashboard_log_scale = !app.ui.dashboard_log_scale;
        }
        KeyCode::Char('t') if app.ui.current_tab == Tab::Stats => {
            app.ui.stats_range = app.ui.stats_range.cycle();
        }
        KeyCode::Char('f') if app.ui.current_tab == Tab::Timeline => {
            app.ui.timeline_filter = app.ui.timeline_filter.cycle();
        }
        KeyCode::Char('w') if app.ui.current_tab == Tab::Packets => {
            // What the list shows: the display filter and `x` both apply.
            let shown = {
                let packets = app.packet_collector.get_packets();
                ui::packets::visible_packets(app, &packets)
                    .into_iter()
                    .cloned()
                    .collect()
            };
            app.capture_export = Some(ui::capture_export::Dialog::new(
                ui::capture_export::Selection::Packets(shown),
                export_dir(),
            ));
            app.ui.export_status_tick = 0;
        }
        KeyCode::Char('W') if app.ui.current_tab == Tab::Packets && !app.ui.stream_view_open => {
            // Only a packet the list shows. A selection the display filter or
            // `x` hides stays set, and must not send its addresses anywhere.
            let packets = app.packet_collector.get_packets();
            if let Some(pkt) = ui::packets::selected_packet(app, &packets) {
                app.whois_cache.request(&pkt.src_ip);
                app.whois_cache.request(&pkt.dst_ip);
            }
        }
        KeyCode::Char('W') if app.ui.current_tab == Tab::Connections => {
            // Operate on what the user sees, not the unfiltered list — and
            // on a connection, never a group header.
            if let Some(conn) = crate::ui::connections::selected_connection(app) {
                let (remote_ip, _) = parse_addr_parts(&conn.remote_addr);
                if let Some(ip) = remote_ip {
                    app.whois_cache.request(&ip);
                }
            }
        }
        KeyCode::Char('T')
            if app.ui.current_tab == Tab::Connections && !app.ui.traceroute_view_open =>
        {
            if let Some(conn) = crate::ui::connections::selected_connection(app) {
                let (remote_ip, _) = parse_addr_parts(&conn.remote_addr);
                if let Some(ip) = remote_ip {
                    app.traceroute_runner.run(&ip);
                    app.ui.traceroute_view_open = true;
                    app.ui.scroll.traceroute_scroll = 0;
                }
            }
        }
        KeyCode::Esc if app.ui.current_tab == Tab::Connections && app.ui.traceroute_view_open => {
            app.ui.traceroute_view_open = false;
            app.traceroute_runner.clear();
        }
        KeyCode::Char('/')
            if app.ui.current_tab == Tab::Connections && !app.ui.traceroute_view_open =>
        {
            app.ui.connection_filter_input = true;
            app.ui.connection_filter_text =
                app.ui.connection_filter_active.clone().unwrap_or_default();
        }
        KeyCode::Esc
            if app.ui.current_tab == Tab::Connections
                && !app.ui.traceroute_view_open
                && app.ui.connection_filter_active.is_some() =>
        {
            app.ui.connection_filter_active = None;
            app.ui.connection_filter_text.clear();
            app.ui.scroll.connection_scroll = 0;
        }
        KeyCode::Char('e') if app.ui.current_tab == Tab::Egress => {
            let ts = jiff::ZonedDateTime::now().strftime("%Y%m%d_%H%M%S");
            let path = export_dir().join(format!("netwatch_egress_{ts}.ndjson"));
            match app.egress_profiler.export_ndjson(&path) {
                Ok(n) => {
                    app.ui.export_status =
                        Some(format!("Exported {n} egress records → {}", path.display()));
                }
                Err(e) => {
                    app.ui.export_status = Some(format!("Egress export failed: {e}"));
                }
            }
            app.ui.export_status_tick = 0;
        }
        KeyCode::Char('e')
            if app.ui.current_tab == Tab::Connections || app.ui.current_tab == Tab::Processes =>
        {
            let conns = app.connection_collector.connections();
            let ts = jiff::ZonedDateTime::now().strftime("%Y%m%d_%H%M%S");
            let dir = export_dir();
            let json_path = dir
                .join(format!("netwatch_connections_{ts}.json"))
                .to_string_lossy()
                .into_owned();
            let csv_path = dir
                .join(format!("netwatch_connections_{ts}.csv"))
                .to_string_lossy()
                .into_owned();
            match crate::collectors::connections::export_json(&conns, &json_path) {
                Ok(n) => {
                    let _ = crate::collectors::connections::export_csv(&conns, &csv_path);
                    app.ui.export_status = Some(format!("Exported {n} connections to JSON + CSV"));
                }
                Err(e) => {
                    app.ui.export_status = Some(format!("Export failed: {e}"));
                }
            }
            app.ui.export_status_tick = 0;
        }
        KeyCode::Char('H') if app.ui.current_tab == Tab::Egress => {
            app.ui.egress_show_history = !app.ui.egress_show_history;
            app.ui.scroll.egress_scroll = 0;
        }
        KeyCode::Char('d') if app.ui.current_tab == Tab::Egress => {
            app.ui.egress_detail = !app.ui.egress_detail;
        }
        KeyCode::Char('/') if app.ui.current_tab == Tab::Egress => {
            app.ui.egress_filter_input = true;
            app.ui.egress_filter_text = app.ui.egress_filter_active.clone().unwrap_or_default();
        }
        KeyCode::Char(' ') if app.ui.current_tab == Tab::Egress => {
            crate::ui::egress::toggle_fold(app);
        }
        KeyCode::Char(' ') if app.ui.current_tab == Tab::Connections => {
            app.toggle_connection_fold();
        }
        KeyCode::Char(' ') if app.ui.current_tab == Tab::Processes => {
            app.toggle_process_fold();
        }
        KeyCode::Char(' ') if app.ui.current_tab == Tab::Dashboard => {
            crate::ui::dashboard::toggle_fold(app);
        }
        // Fold/unfold everything. One key rather than two because the state
        // is binary at the screen level: either you want the overview or you
        // want the detail. Resets the cursor, since the row it pointed at has
        // almost certainly moved.
        KeyCode::Char('z') if app.ui.current_tab == Tab::Egress => {
            let collapsed = app.ui.egress_collapsed.toggle_all();
            // Both lists go the same way.
            if collapsed {
                app.ui.egress_review_collapsed.collapse_all();
            } else {
                app.ui.egress_review_collapsed.expand_all();
            }
            app.ui.scroll.egress_scroll = 0;
            app.ui.export_status = Some(if collapsed {
                "Folded all processes".into()
            } else {
                "Expanded all processes".into()
            });
            app.ui.export_status_tick = 0;
        }
        KeyCode::Char('z') if app.ui.current_tab == Tab::Connections => {
            app.ui.connection_collapsed.toggle_all();
            app.ui.scroll.connection_scroll = 0;
        }
        KeyCode::Char('z') if app.ui.current_tab == Tab::Processes => {
            app.ui.process_collapsed.toggle_all();
            app.ui.scroll.process_scroll = 0;
        }
        KeyCode::Char('z') if app.ui.current_tab == Tab::Dashboard => {
            crate::ui::dashboard::toggle_every_fold(app);
        }
        // Must stay ahead of the unguarded sort arms below — match arms are
        // ordered, and a guarded Egress arm placed after an unguarded one
        // silently never fires.
        KeyCode::Char('x') | KeyCode::Delete if app.ui.current_tab == Tab::Egress => {
            app.request_egress_removal();
        }
        KeyCode::Char('s') => {
            let tab = app.ui.current_tab;
            let keys = sort_columns_for_tab(tab);
            if !keys.is_empty() {
                let current_col = app.ui.sort_states.get(&tab).map(|s| s.column).unwrap_or(0);
                app.ui.sort_picker.open(current_col, keys.len());
            }
        }
        KeyCode::Char('S') => {
            let tab = app.ui.current_tab;
            if let Some(state) = app.ui.sort_states.get_mut(&tab) {
                state.ascending = !state.ascending;
            }
        }
        KeyCode::Left | KeyCode::Right if app.ui.current_tab == Tab::Timeline => {
            crate::ui::timeline::move_cursor(app, key.code == KeyCode::Right);
        }
        KeyCode::Esc if app.ui.current_tab == Tab::Timeline => {
            app.ui.scroll.timeline_cursor = None;
        }
        KeyCode::Char('t') if app.ui.current_tab == Tab::Timeline => {
            app.ui.timeline_window = app.ui.timeline_window.next();
        }
        KeyCode::Enter if app.ui.current_tab == Tab::Egress => {
            app.promote_selected_egress();
        }
        KeyCode::Enter if app.ui.current_tab == Tab::Timeline => {
            // The remote of the row under the cursor, from the list the table
            // draws. This used to rebuild its own list of connections in a
            // different order — active first, oldest first — and index it
            // with the table's cursor, so `↵` opened whichever connection
            // happened to share the row number.
            if let Some(host) = crate::ui::timeline::selected_remote(app) {
                open_connections_to(app, host.trim_matches(|c| c == '[' || c == ']'));
            }
        }
        KeyCode::Enter if app.ui.current_tab == Tab::Dashboard => {
            crate::ui::dashboard::toggle_fold(app);
        }
        KeyCode::Enter if app.ui.current_tab == Tab::Connections => {
            // A group header has no single flow to drill into, so Enter does
            // the other obvious thing there rather than nothing at all.
            let Some(conn) = crate::ui::connections::selected_connection(app) else {
                app.toggle_connection_fold();
                return false;
            };
            {
                let filter = build_connection_filter(&conn);
                app.ui.packet_filter_text = filter.clone();
                app.ui.packet_filter_active = Some(filter);
                app.ui.packet_filter_input = false;
                app.ui.scroll.packet_scroll = 0;
                app.ui.packet_follow = false;
                app.ui.current_tab = Tab::Packets;
            }
        }
        KeyCode::Enter if app.ui.current_tab == Tab::Interfaces => {
            if let Some(filter) = crate::ui::interfaces::connections_filter(app) {
                open_connections_to(app, &filter);
            }
        }
        KeyCode::Enter if app.ui.current_tab == Tab::Processes => {
            match crate::ui::processes::selected_program(app) {
                Some(name) => open_connections_to(app, &name),
                None => app.toggle_process_fold(),
            }
        }
        KeyCode::Enter if app.ui.current_tab == Tab::Topology && !app.ui.traceroute_view_open => {
            if let Some(ip) = crate::ui::topology::selected_peer(app) {
                open_connections_to(app, &ip);
            }
        }
        KeyCode::Char('T') if app.ui.current_tab == Tab::Topology => {
            if let Some(ip) = crate::ui::topology::selected_peer(app) {
                app.traceroute_runner.run(&ip);
                app.ui.scroll.traceroute_scroll = 0;
            }
        }
        KeyCode::Esc if app.ui.current_tab == Tab::Topology => {
            app.traceroute_runner.clear();
        }
        KeyCode::Enter if app.ui.current_tab == Tab::Packets => {
            let packets = app.packet_collector.get_packets();
            if !packets.is_empty() {
                let visible_height = 20usize;
                let total = packets.len();
                let offset = if app.ui.packet_follow && total > visible_height {
                    total - visible_height
                } else {
                    app.ui
                        .scroll
                        .packet_scroll
                        .min(total.saturating_sub(visible_height))
                };
                if let Some(pkt) = packets.get(offset) {
                    app.ui.scroll.packet_selected = Some(pkt.id);
                }
            }
        }
        KeyCode::Up | KeyCode::Char('k') => scroll_tab(app, -1),
        KeyCode::Down | KeyCode::Char('j') => scroll_tab(app, 1),
        KeyCode::PageUp => scroll_tab(app, -(PAGE_SCROLL as isize)),
        KeyCode::PageDown => scroll_tab(app, PAGE_SCROLL as isize),
        KeyCode::Char('/') if app.ui.current_tab == Tab::Packets && !app.ui.stream_view_open => {
            app.ui.packet_filter_input = true;
            app.ui.packet_filter_text = app.ui.packet_filter_active.clone().unwrap_or_default();
        }
        KeyCode::Esc
            if app.ui.current_tab == Tab::Packets
                && !app.ui.stream_view_open
                && app.ui.packet_filter_active.is_some() =>
        {
            app.ui.packet_filter_active = None;
            app.ui.packet_filter_text.clear();
        }
        // `y` (yank) on a selected packet → copy its detail block to
        // the system clipboard. Useful for grabbing JA4 strings, SNI
        // hostnames, or the full protocol breakdown without screen-
        // scraping the TUI. Status feedback rides the existing
        // export_status banner so the user sees confirmation.
        KeyCode::Char('y') if app.ui.current_tab == Tab::Packets && !app.ui.stream_view_open => {
            yank_selected_packet(app);
        }
        // `d` toggles the detail pane between default (16 lines) and
        // expanded (fills remaining space). The default slot is too
        // tight for packets with JA4 + ECH + geo + whois all populated.
        KeyCode::Char('d') if app.ui.current_tab == Tab::Packets && !app.ui.stream_view_open => {
            app.ui.packet_detail_expanded = !app.ui.packet_detail_expanded;
        }
        _ => {}
    }
    false
}

fn yank_selected_packet(app: &mut App) {
    let Some(pid) = app.ui.scroll.packet_selected else {
        app.ui.export_status = Some("No packet selected — move the cursor onto a row first".into());
        app.ui.export_status_tick = 0;
        return;
    };
    let packets = app.packet_collector.get_packets();
    let Some(pkt) = crate::ui::packets::selected_packet(app, &packets) else {
        app.ui.export_status = Some(format!("Packet #{pid} not found in current view"));
        app.ui.export_status_tick = 0;
        return;
    };
    let h3_bodies = app.packet_collector.quic_h3_bodies_for_packet(pkt);
    let text = crate::ui::packets::format_packet_for_clipboard(pkt, &h3_bodies);
    match crate::clipboard::copy(&text) {
        Ok(tool) => {
            app.ui.export_status = Some(format!(
                "Copied packet #{pid} detail to clipboard via {tool}"
            ));
        }
        Err(e) => {
            app.ui.export_status = Some(format!("Clipboard copy failed: {e}"));
        }
    }
    app.ui.export_status_tick = 0;
}

/// Refresh ticks between health probes.
///
/// The gateway / dns / internet histories advance once per probe while the
/// traffic histories advance once per tick, so one health sample spans
/// `HEALTH_PROBE_TICKS` traffic samples. Anything plotting them on a shared
/// time axis has to know that; it was a bare `5` in the tick loop and a second
/// bare `5` in the Timeline tab, which is two places to get it wrong.
pub const HEALTH_PROBE_TICKS: u32 = 5;

/// Wall-clock span every rolling history retains.
///
/// The dashboard stacks throughput and the latency probes on one time axis, so
/// they have to hold the *same amount of past* — otherwise the shorter series
/// stops extending part-way across the panel while its neighbours keep going,
/// and the stack stops meaning anything. That is what happened: traffic kept
/// 600 samples at one per tick (10 minutes) while the health probes kept 60 at
/// one per five ticks (5 minutes), so on a 10-minute panel the latency tracks
/// were frozen at the halfway mark for the life of the session.
///
/// Retention is therefore expressed once, in seconds, and each collector
/// converts it using its own cadence. `histories_cover_the_same_window`
/// asserts they land on the same number.
pub const HISTORY_WINDOW_SECS: u64 = 600;

/// Samples a per-tick history needs to cover [`HISTORY_WINDOW_SECS`].
pub const fn tick_history_len(refresh_ms: u64) -> usize {
    let tick_secs = if refresh_ms < 1000 {
        1
    } else {
        refresh_ms / 1000
    };
    (HISTORY_WINDOW_SECS / tick_secs) as usize
}

/// Samples a per-probe history needs to cover [`HISTORY_WINDOW_SECS`].
pub const fn probe_history_len(refresh_ms: u64) -> usize {
    let tick_secs = if refresh_ms < 1000 {
        1
    } else {
        refresh_ms / 1000
    };
    let probe_secs = tick_secs * HEALTH_PROBE_TICKS as u64;
    (HISTORY_WINDOW_SECS / probe_secs) as usize
}

#[cfg(test)]
mod quit_key_tests {
    use super::*;

    fn key(code: KeyCode) -> crossterm::event::KeyEvent {
        crossterm::event::KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn app(confirm_quit: bool) -> App {
        App::prepare_with_config(NetwatchConfig {
            confirm_quit,
            ..Default::default()
        })
    }

    #[test]
    fn q_quits_at_once_by_default() {
        let mut app = app(false);
        assert!(handle_key(&mut app, key(KeyCode::Char('q'))));
    }

    #[test]
    fn with_confirm_quit_q_asks_and_the_next_key_answers() {
        for view in [ViewMode::Full, ViewMode::Dense, ViewMode::Lite] {
            for yes in [KeyCode::Char('q'), KeyCode::Char('y'), KeyCode::Enter] {
                let mut app = app(true);
                app.ui.view_mode = view;
                assert!(!handle_key(&mut app, key(KeyCode::Char('q'))), "{view:?}");
                assert!(app.ui.quit_pending);
                assert!(handle_key(&mut app, key(yes)), "{view:?} {yes:?}");
            }
            for no in [KeyCode::Esc, KeyCode::Char('n'), KeyCode::Char('?')] {
                let mut app = app(true);
                app.ui.view_mode = view;
                handle_key(&mut app, key(KeyCode::Char('q')));
                assert!(!handle_key(&mut app, key(no)), "{view:?} {no:?}");
                assert!(!app.ui.quit_pending);
                // The cancelling key is swallowed, not acted on.
                assert!(!app.ui.show_help, "{view:?} {no:?}");
            }
        }
    }

    #[test]
    fn ctrl_c_quits_even_with_confirm_quit() {
        let mut app = app(true);
        let ctrl_c = crossterm::event::KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(handle_key(&mut app, ctrl_c));
        app.ui.show_settings = true;
        assert!(handle_key(&mut app, ctrl_c));
    }

    /// The export preview takes every key while open, `q` included, so it
    /// closes the preview; Ctrl+C still quits from it.
    #[test]
    fn the_export_preview_owns_keys_except_ctrl_c() {
        let mut app = app(false);
        app.ui.view_mode = ViewMode::Full;
        app.ui.current_tab = Tab::Packets;
        assert!(!handle_key(&mut app, key(KeyCode::Char('w'))));
        assert!(app.capture_export.is_some());
        assert!(!handle_key(&mut app, key(KeyCode::Char('?'))));
        assert!(!app.ui.show_help, "the preview kept the key");
        assert!(!handle_key(&mut app, key(KeyCode::Char('q'))));
        assert!(app.capture_export.is_none());
        assert_eq!(app.ui.export_status.as_deref(), Some("Export cancelled"));

        handle_key(&mut app, key(KeyCode::Char('w')));
        let ctrl_c = crossterm::event::KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(handle_key(&mut app, ctrl_c));
    }

    /// `w` freezes the packets the list shows: with `x` on, only findings.
    #[test]
    fn w_exports_the_packets_the_list_shows() {
        use crate::collectors::packets::ExpertSeverity;
        let mut app = app(false);
        app.ui.view_mode = ViewMode::Full;
        app.ui.current_tab = Tab::Packets;
        app.packet_collector.seed_demo_capture();
        let (total, findings) = {
            let mut packets = app.packet_collector.packets.write().unwrap();
            for (i, p) in packets.iter_mut().enumerate() {
                p.expert = if i % 3 == 0 {
                    ExpertSeverity::Warn
                } else {
                    ExpertSeverity::Chat
                };
            }
            (packets.len(), packets.len().div_ceil(3))
        };
        assert!(findings < total);
        for (expert_only, shown) in [(false, total), (true, findings)] {
            app.ui.packet_expert_only = expert_only;
            handle_key(&mut app, key(KeyCode::Char('w')));
            // Demo packets were never captured, so each is counted as omitted.
            let summary = app.capture_export.take().unwrap().summary();
            assert_eq!(summary.packets + summary.omitted, shown, "{expert_only}");
        }
    }

    /// `W` looks up the packet the list shows. It searched the whole capture,
    /// so a selection the display filter had hidden, which the detail pane no
    /// longer showed, still sent its addresses to rdap.org.
    #[test]
    fn shift_w_skips_a_packet_the_list_hides() {
        let mut app = app(false);
        app.ui.view_mode = ViewMode::Full;
        app.ui.current_tab = Tab::Packets;
        app.packet_collector.seed_demo_capture();
        // Packet 3 is the SYN to 93.184.216.34, which `dns` hides.
        app.ui.scroll.packet_selected = Some(3);
        for k in "/dns".chars().map(KeyCode::Char).chain([KeyCode::Enter]) {
            handle_key(&mut app, key(k));
        }
        assert_eq!(app.ui.packet_filter_active.as_deref(), Some("dns"));
        handle_key(&mut app, key(KeyCode::Char('W')));
        assert_eq!(app.whois_cache.queued_for_test(), Vec::<String>::new());

        // `x` hides it the same way.
        app.ui.packet_filter_active = None;
        app.ui.packet_expert_only = true;
        let mut packets = app.packet_collector.packets.write().unwrap();
        packets.iter_mut().find(|p| p.id == 3).unwrap().expert =
            crate::collectors::packets::ExpertSeverity::Chat;
        drop(packets);
        handle_key(&mut app, key(KeyCode::Char('W')));
        assert_eq!(app.whois_cache.queued_for_test(), Vec::<String>::new());

        app.ui.packet_expert_only = false;
        handle_key(&mut app, key(KeyCode::Char('W')));
        assert_eq!(app.whois_cache.queued_for_test(), ["93.184.216.34"]);
    }

    /// `s`, `m` and `y` act on the packet the detail pane shows, which is
    /// none when `x` hides the selection.
    #[test]
    fn stream_bookmark_and_yank_skip_a_packet_the_list_hides() {
        let mut app = app(false);
        app.ui.view_mode = ViewMode::Full;
        app.ui.current_tab = Tab::Packets;
        app.packet_collector.seed_demo_capture();
        app.ui.scroll.packet_selected = Some(3);
        app.ui.packet_expert_only = true;
        let mut packets = app.packet_collector.packets.write().unwrap();
        packets.iter_mut().find(|p| p.id == 3).unwrap().expert =
            crate::collectors::packets::ExpertSeverity::Chat;
        drop(packets);

        handle_key(&mut app, key(KeyCode::Char('m')));
        assert!(!app.caches.bookmarks.contains(&3));
        handle_key(&mut app, key(KeyCode::Char('s')));
        assert!(!app.ui.stream_view_open);
        // Hidden, `y` stops before it reaches the clipboard.
        handle_key(&mut app, key(KeyCode::Char('y')));
        assert_eq!(
            app.ui.export_status.as_deref(),
            Some("Packet #3 not found in current view")
        );

        app.ui.packet_expert_only = false;
        handle_key(&mut app, key(KeyCode::Char('m')));
        assert!(app.caches.bookmarks.contains(&3));
        handle_key(&mut app, key(KeyCode::Char('s')));
        assert!(app.ui.stream_view_open);
    }

    /// `n` searched the whole ring, so with a filter on it put the cursor on
    /// packets the list was hiding.
    #[test]
    fn n_walks_the_findings_the_list_shows() {
        let mut app = app(false);
        app.ui.view_mode = ViewMode::Full;
        app.ui.current_tab = Tab::Packets;
        app.packet_collector.seed_demo_capture();
        let press = |app: &mut App, c| {
            handle_key(app, key(KeyCode::Char(c)));
            app.ui.scroll.packet_selected
        };
        // The resend, then the reset, and no further.
        assert_eq!(press(&mut app, 'n'), Some(10));
        assert_eq!(press(&mut app, 'n'), Some(11));
        assert_eq!(press(&mut app, 'n'), Some(11));
        assert_eq!(press(&mut app, 'N'), Some(10));
        assert_eq!(press(&mut app, 'N'), Some(10));

        app.ui.scroll.packet_selected = None;
        app.ui.packet_filter_active = Some("dns".into());
        assert_eq!(press(&mut app, 'n'), None);
    }

    #[test]
    fn shift_e_previews_only_an_armed_or_frozen_recorder() {
        let mut app = app(false);
        app.ui.view_mode = ViewMode::Full;
        handle_key(&mut app, key(KeyCode::Char('E')));
        assert!(app.capture_export.is_none());
        assert!(app.ui.export_status.as_deref().unwrap().contains("Arm"));
        app.incident_recorder.arm();
        handle_key(&mut app, key(KeyCode::Char('E')));
        assert!(app.capture_export.is_some());
        // Previewing freezes the window, so the bundle is what was counted.
        assert!(!app.incident_recorder.is_armed());
    }

    /// #94: `q` pressed to dismiss an overlay closed netwatch instead.
    #[test]
    fn q_closes_an_overlay_instead_of_quitting() {
        let mut app = app(false);
        app.ui.view_mode = ViewMode::Full;
        app.ui.show_help = true;
        assert!(!handle_key(&mut app, key(KeyCode::Char('q'))));
        assert!(!app.ui.show_help);
        app.ui.show_settings = true;
        assert!(!handle_key(&mut app, key(KeyCode::Char('q'))));
        assert!(!app.ui.show_settings);
        app.ui.show_memory_stats = true;
        assert!(!handle_key(&mut app, key(KeyCode::Char('q'))));
        assert!(!app.ui.show_memory_stats);
        assert!(handle_key(&mut app, key(KeyCode::Char('q'))));
    }

    /// Lite's key handler sized its layout from the last frame without the
    /// minimum-size check render has, so any key in a terminal under ~40
    /// columns overflowed.
    #[test]
    fn lite_keys_survive_a_terminal_below_the_grid() {
        let mut app = app(false);
        app.ui.view_mode = ViewMode::Lite;
        for area in [Rect::new(0, 0, 0, 0), Rect::new(0, 0, 20, 10)] {
            app.ui.last_area = area;
            assert!(!handle_key(&mut app, key(KeyCode::Down)));
        }
    }

    #[test]
    fn the_prompt_draws_over_every_view() {
        use ratatui::{backend::TestBackend, Terminal};
        for view in [ViewMode::Full, ViewMode::Dense, ViewMode::Lite] {
            let mut app = app(true);
            app.ui.view_mode = view;
            handle_key(&mut app, key(KeyCode::Char('q')));
            let mut terminal = Terminal::new(TestBackend::new(140, 46)).unwrap();
            terminal.draw(|f| draw_frame(f, &mut app)).unwrap();
            let buf = terminal.backend().buffer();
            let text: String = (0..buf.area.height)
                .flat_map(|y| (0..buf.area.width).map(move |x| (x, y)))
                .map(|(x, y)| buf[(x, y)].symbol().to_string())
                .collect();
            assert!(text.contains("Quit netwatch?"), "{view:?}");
            assert!(text.contains("any other key"), "{view:?}");
        }
    }

    #[test]
    fn the_settings_row_toggles_confirm_quit() {
        let mut app = app(false);
        app.ui.show_settings = true;
        app.ui.settings_cursor = ui::settings::cursor::CONFIRM_QUIT;
        handle_key(&mut app, key(KeyCode::Right));
        assert!(app.user_config.confirm_quit);
        handle_key(&mut app, key(KeyCode::Char(' ')));
        assert!(!app.user_config.confirm_quit);
    }
}

#[cfg(test)]
mod settings_key_tests {
    use super::*;
    use crate::ui::settings::fixture;

    fn press(app: &mut App, code: KeyCode) {
        handle_key(
            app,
            crossterm::event::KeyEvent::new(code, KeyModifiers::NONE),
        );
    }

    /// Down the open settings overlay, Enter on each row loads that row's own
    /// value, and Enter again with nothing typed leaves the config as it was.
    /// Enter on GeoIP DB Path used to load the ASN path, and accepting it
    /// saved that path as `geoip_db`.
    #[test]
    fn enter_twice_on_every_row_leaves_the_config_alone() {
        let mut app = App::prepare_with_config(fixture::config());
        let before = format!("{:?}", app.user_config);
        app.ui.show_settings = true;
        assert_eq!(fixture::EDIT_VALUES.len(), ui::settings::SETTINGS_COUNT);
        for &(at, want) in fixture::EDIT_VALUES {
            assert_eq!(app.ui.settings_cursor, at);
            press(&mut app, KeyCode::Enter);
            assert!(app.ui.settings_editing);
            assert_eq!(app.ui.settings_edit_buf, want, "row {at}");
            press(&mut app, KeyCode::Enter);
            assert!(!app.ui.settings_editing);
            assert_eq!(
                app.ui.settings_status.as_deref(),
                Some("✓ Applied"),
                "row {at}"
            );
            assert_eq!(format!("{:?}", app.user_config), before, "row {at}");
            press(&mut app, KeyCode::Down);
        }
    }
}

#[cfg(test)]
pub(crate) fn sort_connections(conns: &mut [Connection], column: usize) {
    crate::ui::connections::sort(conns, column, true);
}
#[cfg(test)]
mod view_cycle_tests {
    use super::ViewMode;

    /// `V` is advertised in every view's help, so it must land somewhere from
    /// every view. The first cut implemented it in two handlers out of three.
    #[test]
    fn v_cycles_through_every_view_and_returns() {
        let mut seen = vec![ViewMode::Full];
        let mut v = ViewMode::Full;
        for _ in 0..3 {
            v = v.next();
            seen.push(v);
        }
        assert_eq!(
            seen,
            vec![
                ViewMode::Full,
                ViewMode::Lite,
                ViewMode::Dense,
                ViewMode::Full
            ],
            "the cycle must visit every view and close"
        );
    }

    /// Every view's name must round-trip, or the settings row and `--view`
    /// disagree with what `V` just set.
    #[test]
    fn every_view_name_round_trips() {
        for name in super::VIEW_MODE_NAMES {
            assert_eq!(ViewMode::by_name(name).name(), *name);
        }
        let mut v = ViewMode::Full;
        for _ in 0..3 {
            assert!(super::VIEW_MODE_NAMES.contains(&v.name()));
            v = v.next();
        }
    }
}

#[cfg(test)]
mod tests {
    /// The startup trace goes to a public server on every TUI start, so the
    /// switch has to cover it. With it on, the same call starts a real trace,
    /// which a test should not.
    #[test]
    fn the_startup_trace_waits_for_t_with_third_party_probes_off() {
        use crate::collectors::traceroute::TracerouteStatus;
        let app = super::App::prepare_with_config(crate::config::NetwatchConfig {
            third_party_probes: false,
            ..Default::default()
        });
        super::start_startup_trace(&app);
        let result = app.traceroute_runner.result.lock().unwrap();
        assert!(matches!(result.status, TracerouteStatus::Idle));
    }

    /// The Full view's verdicts and Diagnose's TCP rules read the kernel's
    /// TCP state, so no view may go without it.
    #[test]
    fn every_view_reads_the_kernels_tcp_state() {
        if !crate::collectors::tcp_info::platform_supported() {
            return;
        }
        for view in [
            super::ViewMode::Full,
            super::ViewMode::Lite,
            super::ViewMode::Dense,
        ] {
            // Nothing for the prober to send to.
            let mut app = super::App::prepare_with_config(crate::config::NetwatchConfig {
                third_party_probes: false,
                ..Default::default()
            });
            app.config_collector.config.gateway = None;
            app.config_collector.config.dns_servers.clear();
            app.ui.view_mode = view;
            assert!(app.tcp_info.outcome().is_none());
            app.start_probe_cycle();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while app.tcp_info.outcome().is_none() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{view:?} never asked the kernel"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    }

    /// Traffic from before a sleep was drawn as if it led straight up to now.
    #[test]
    fn graphs_start_again_after_a_sleep() {
        use std::time::Duration;
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        let t0 = app.clocks.0;
        let wall = app.clocks.1;
        let full = Duration::from_secs(300);
        app.user_config.graph_motion = true;
        app.session_started_at = t0;
        app.graph_origin = t0;
        let later = |s: u64| t0 + Duration::from_secs(s);
        app.notice_sleep(later(200), wall + Duration::from_secs(201));
        assert_eq!(app.graph_span(full).at(later(200)).as_secs(), 200);
        app.notice_sleep(later(201), wall + Duration::from_secs(45_000));
        assert_eq!(app.graph_span(full).at(later(231)).as_secs(), 30);
        // The clock being put back is not a sleep.
        app.notice_sleep(later(232), wall);
        assert_eq!(app.graph_span(full).at(later(241)).as_secs(), 40);
    }

    /// `p` stopped the refreshes and left the capture filling the list.
    #[test]
    fn pause_reaches_the_capture_in_every_view() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        for view in [ViewMode::Full, ViewMode::Lite, ViewMode::Dense] {
            let mut app = App::prepare_with_config(NetwatchConfig::default());
            app.ui.view_mode = view;
            for paused in [true, false] {
                let p = KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE);
                handle_key(&mut app, p);
                assert_eq!(app.ui.paused, paused);
                assert_eq!(app.packet_collector.is_paused(), paused);
            }
        }
    }

    #[test]
    fn preparing_an_app_does_not_start_capture_or_optional_workers() {
        let config = crate::config::NetwatchConfig {
            insights_enabled: true,
            insights_endpoint: "http://127.0.0.1:1".into(),
            tls_keylog_path: "/nonexistent/netwatch-pr04-keylog".into(),
            ..Default::default()
        };
        let app = super::App::prepare_with_config(config);
        assert!(!app.workers_started);
        assert!(!app
            .packet_collector
            .capturing
            .load(std::sync::atomic::Ordering::SeqCst));
        assert!(app.packet_collector.error.lock().unwrap().is_none());
        assert!(matches!(
            *app.insights_collector.as_ref().unwrap().get_status(),
            crate::collectors::insights::InsightsStatus::Idle
        ));
        #[cfg(feature = "ebpf")]
        assert!(app.conn_tracker.is_none());
        #[cfg(target_os = "macos")]
        assert!(app.pktap_handle.is_none());
    }

    /// The shutdown-deadline thread starts before main drops anything and
    /// never enters, so it gives up every capability itself.
    #[cfg(target_os = "linux")]
    #[test]
    fn shutdown_deadline_thread_holds_no_capability() {
        if !crate::sandbox::audit::as_root_in_user_namespace(
            "app::tests::shutdown_deadline_thread_holds_no_capability",
        ) {
            return;
        }
        super::shutdown_deadline();
        // Its four sets as procfs shows them. It drops once it is running, so
        // they are read until they are empty or 3 seconds pass. The kernel
        // keeps the first 15 bytes of its name.
        let sets = || {
            std::fs::read_dir("/proc/self/task")
                .unwrap()
                .flatten()
                .find(|task| {
                    std::fs::read_to_string(task.path().join("comm"))
                        .is_ok_and(|comm| comm.trim_end() == "shutdown-deadli")
                })
                .and_then(|task| std::fs::read_to_string(task.path().join("status")).ok())
                .map(|status| {
                    status
                        .lines()
                        .filter(|line| {
                            ["CapPrm:", "CapEff:", "CapInh:", "CapAmb:"]
                                .iter()
                                .any(|set| line.starts_with(set))
                        })
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
        };
        let empty = |sets: &[String]| {
            sets.len() == 4 && sets.iter().all(|line| line.ends_with("\t0000000000000000"))
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut seen = sets();
        while !seen.as_deref().is_some_and(empty) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
            seen = sets();
        }
        assert!(seen.as_deref().is_some_and(empty), "{seen:?}");
    }

    use super::*;
    use crate::collectors::process_bandwidth::ProcessBandwidth;
    use crate::collectors::traffic::InterfaceTraffic;
    use crate::sort::*;

    // look up a column index by name for readable test assertions
    fn col(tab: Tab, name: &str) -> usize {
        sort_columns_for_tab(tab)
            .iter()
            .position(|c| c.name == name)
            .unwrap_or_else(|| panic!("no column {:?} in {:?}", name, tab))
    }

    fn conn(process: Option<&str>) -> Connection {
        Connection {
            protocol: "TCP".into(),
            local_addr: "127.0.0.1:0".into(),
            remote_addr: "0.0.0.0:0".into(),
            state: "ESTABLISHED".into(),
            pid: None,
            process_name: process.map(|s| s.to_string()),
            handshake_rtt_us: None,
            rx_rate: None,
            tx_rate: None,
            attribution: Default::default(),
            evidence: Default::default(),
            app_protocol: None,
            retransmits: 0,
            out_of_order: 0,
        }
    }

    /// Only an explicit yes deletes a policy rule. In particular `Enter` must
    /// not — it is the add-to-policy key on this same tab, and one keystroke
    /// meaning both "add" and "delete" is a trap.
    #[test]
    fn only_an_explicit_yes_confirms_a_policy_removal() {
        assert!(confirms_removal(KeyCode::Char('y')));
        assert!(confirms_removal(KeyCode::Char('Y')));
        for code in [
            KeyCode::Enter,
            KeyCode::Esc,
            KeyCode::Char('n'),
            KeyCode::Char('x'),
            KeyCode::Char('q'),
            KeyCode::Down,
        ] {
            assert!(!confirms_removal(code), "{code:?} must not delete a rule");
        }
    }

    #[test]
    fn process_name_sort_is_case_insensitive() {
        // Mixed-case names should interleave in dictionary order regardless of
        // case — on macOS this is the common case ("Finder", "facetime",
        // "kernel_task") and byte-wise sort scatters them.
        let mut conns = vec![
            conn(Some("finder")),
            conn(Some("Apple")),
            conn(Some("zoom")),
            conn(Some("Brave")),
        ];
        sort_connections(&mut conns, col(Tab::Connections, "Process"));
        let order: Vec<_> = conns
            .iter()
            .map(|c| c.process_name.as_deref().unwrap())
            .collect();
        assert_eq!(order, vec!["Apple", "Brave", "finder", "zoom"]);
    }

    #[test]
    fn process_name_sort_is_stable_on_case_only_difference() {
        // When two names differ only in case, lowercase wins the tiebreaker
        // (byte-wise cmp: 'A' < 'a'), but the important property is that the
        // order is deterministic frame-to-frame.
        let mut a = vec![conn(Some("finder")), conn(Some("Finder"))];
        let mut b = vec![conn(Some("Finder")), conn(Some("finder"))];
        sort_connections(&mut a, col(Tab::Connections, "Process"));
        sort_connections(&mut b, col(Tab::Connections, "Process"));
        let names = |v: &[Connection]| -> Vec<String> {
            v.iter().map(|c| c.process_name.clone().unwrap()).collect()
        };
        assert_eq!(names(&a), names(&b));
    }

    // -- cmp_ip_addr --

    #[test]
    fn ip_sort_ipv4_numeric_ordering() {
        use std::cmp::Ordering;
        assert_eq!(cmp_ip_addr("1.2.3.4:80", "10.0.0.1:80"), Ordering::Less);
        assert_eq!(
            cmp_ip_addr("10.0.0.1:80", "192.168.1.1:443"),
            Ordering::Less
        );
        assert_eq!(
            cmp_ip_addr("192.168.1.1:80", "1.2.3.4:80"),
            Ordering::Greater
        );
    }

    #[test]
    fn ip_sort_same_ip_port_tiebreaker() {
        use std::cmp::Ordering;
        assert_eq!(cmp_ip_addr("1.2.3.4:80", "1.2.3.4:443"), Ordering::Less);
        assert_eq!(cmp_ip_addr("1.2.3.4:443", "1.2.3.4:80"), Ordering::Greater);
        assert_eq!(cmp_ip_addr("1.2.3.4:80", "1.2.3.4:80"), Ordering::Equal);
    }

    #[test]
    fn ip_sort_ipv6_ordering() {
        use std::cmp::Ordering;
        assert_eq!(cmp_ip_addr("[::1]:80", "[::2]:80"), Ordering::Less);
        assert_eq!(cmp_ip_addr("[fe80::1]:80", "[fe80::2]:80"), Ordering::Less);
    }

    #[test]
    fn ip_sort_ipv4_before_ipv6() {
        use std::cmp::Ordering;
        assert_eq!(cmp_ip_addr("1.2.3.4:80", "[::1]:80"), Ordering::Less);
        assert_eq!(cmp_ip_addr("[::1]:80", "1.2.3.4:80"), Ordering::Greater);
    }

    #[test]
    fn ip_sort_wildcard_and_empty_sort_first() {
        use std::cmp::Ordering;
        assert_eq!(cmp_ip_addr("*:*", "1.2.3.4:80"), Ordering::Less);
        assert_eq!(cmp_ip_addr("", "1.2.3.4:80"), Ordering::Less);
        assert_eq!(cmp_ip_addr("*:*", "*:*"), Ordering::Equal);
        assert_eq!(cmp_ip_addr("1.2.3.4:80", "*:*"), Ordering::Greater);
    }

    // -- cmp_case_insensitive --

    #[test]
    fn case_insensitive_basic_ordering() {
        use std::cmp::Ordering;
        assert_eq!(cmp_case_insensitive("apple", "Banana"), Ordering::Less);
        assert_eq!(cmp_case_insensitive("Banana", "apple"), Ordering::Greater);
        assert_eq!(cmp_case_insensitive("Apple", "apple"), Ordering::Less);
        assert_eq!(cmp_case_insensitive("apple", "Apple"), Ordering::Greater);
    }

    // -- cmp_f64 --

    #[test]
    fn f64_cmp_basic() {
        use std::cmp::Ordering;
        assert_eq!(cmp_f64(1.0, 2.0), Ordering::Less);
        assert_eq!(cmp_f64(2.0, 1.0), Ordering::Greater);
        // Not 3.14: clippy reads that as an approximation of PI, and the
        // value here is arbitrary — any non-integral pair proves equality.
        assert_eq!(cmp_f64(2.75, 2.75), Ordering::Equal);
    }

    #[test]
    fn f64_cmp_nan_sorts_after_everything() {
        use std::cmp::Ordering;
        // total_cmp places NaN after infinity
        assert_eq!(cmp_f64(f64::NAN, 1.0), Ordering::Greater);
        assert_eq!(cmp_f64(1.0, f64::NAN), Ordering::Less);
        assert_eq!(cmp_f64(f64::NAN, f64::NAN), Ordering::Equal);
    }

    // -- sort_connections --

    fn conn_full(
        process: Option<&str>,
        pid: Option<u32>,
        local: &str,
        remote: &str,
        rx: Option<f64>,
        tx: Option<f64>,
    ) -> Connection {
        Connection {
            protocol: "TCP".into(),
            local_addr: local.into(),
            remote_addr: remote.into(),
            state: "ESTABLISHED".into(),
            pid,
            process_name: process.map(|s| s.to_string()),
            handshake_rtt_us: None,
            rx_rate: rx,
            tx_rate: tx,
            attribution: Default::default(),
            evidence: Default::default(),
            app_protocol: None,
            retransmits: 0,
            out_of_order: 0,
        }
    }

    #[test]
    fn sort_connections_by_pid() {
        let mut conns = vec![
            conn_full(None, Some(300), "0:0", "0:0", None, None),
            conn_full(None, Some(100), "0:0", "0:0", None, None),
            conn_full(None, None, "0:0", "0:0", None, None),
            conn_full(None, Some(200), "0:0", "0:0", None, None),
        ];
        sort_connections(&mut conns, col(Tab::Connections, "PID"));
        let pids: Vec<_> = conns.iter().map(|c| c.pid).collect();
        assert_eq!(pids, vec![None, Some(100), Some(200), Some(300)]);
    }

    #[test]
    fn sort_connections_by_remote_addr_uses_numeric_ip() {
        let mut conns = vec![
            conn_full(None, None, "0:0", "192.168.1.1:443", None, None),
            conn_full(None, None, "0:0", "1.2.3.4:80", None, None),
            conn_full(None, None, "0:0", "10.0.0.1:80", None, None),
        ];
        sort_connections(&mut conns, col(Tab::Connections, "Remote Address"));
        let addrs: Vec<_> = conns.iter().map(|c| c.remote_addr.as_str()).collect();
        assert_eq!(addrs, vec!["1.2.3.4:80", "10.0.0.1:80", "192.168.1.1:443"]);
    }

    /// Enter on a connection filters the Packets tab to its peer. The filter
    /// has to name the peer as capture does, whichever way the platform
    /// printed the row: v4-mapped, zoned, or macOS `lsof`'s link-local form
    /// with no opening bracket, which used to lose its first character.
    #[test]
    fn a_connection_filter_names_the_peer_as_capture_does() {
        use crate::collectors::packets::{parse_filter, FilterExpr};
        for (remote, peer, port) in [
            ("[2001:db8::20]:22", "2001:db8::20", 22),
            ("[::ffff:192.0.2.10]:443", "192.0.2.10", 443),
            ("[fe80::1%eth0]:22", "fe80::1", 22),
            (
                "fe80:16::aede:48ff:fe00:1122]:1024",
                "fe80::aede:48ff:fe00:1122",
                1024,
            ),
            ("192.0.2.10:443", "192.0.2.10", 443),
        ] {
            let c = conn_full(None, None, "0:0", remote, None, None);
            let filter = parse_filter(&build_connection_filter(&c)).unwrap();
            let FilterExpr::And(ip, p) = filter else {
                panic!("{remote}: {filter:?}");
            };
            assert!(
                matches!(*ip, FilterExpr::Ip(ref ip) if ip == peer),
                "{remote}: {ip:?}"
            );
            assert!(
                matches!(*p, FilterExpr::Port(n) if n == port),
                "{remote}: {p:?}"
            );
        }
    }

    /// `Enter` on the Topology tab acts on the peer the graph highlights.
    /// The key handlers once kept their own copy of the graph's partition and
    /// sort, and the two read macOS `lsof`'s bracketless link-local row
    /// differently: the graph drew `e80:16::…` among internet peers while the
    /// key handlers put `fe80:16::…` among LAN peers, so with the cursor on
    /// 203.0.113.5, `Enter` filtered to the link-local peer and `T` traced it.
    #[test]
    fn topology_enter_acts_on_the_highlighted_peer() {
        use ratatui::{backend::TestBackend, Terminal};
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        app.ui.view_mode = ViewMode::Full;
        let link_local = "fe80:16::aede:48ff:fe00:1122";
        app.connection_collector.publish_for_test(vec![
            conn_full(
                None,
                None,
                "0:0",
                &format!("{link_local}]:49152"),
                None,
                None,
            ),
            conn_full(None, None, "0:0", "203.0.113.5:443", None, None),
            conn_full(None, None, "0:0", "192.168.1.1:53", None, None),
        ]);
        let mut highlighted = Vec::new();
        for cursor in 0..3 {
            app.ui.current_tab = Tab::Topology;
            app.ui.scroll.topology_scroll = cursor;
            let mut terminal = Terminal::new(TestBackend::new(140, 46)).unwrap();
            terminal
                .draw(|f| crate::ui::topology::render(f, &app, f.area()))
                .unwrap();
            let buf = terminal.backend().buffer();
            let screen: Vec<String> = (0..buf.area.height)
                .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect())
                .collect();
            let peer = screen
                .iter()
                .find_map(|line| line.split_once("▸ ")?.1.split_whitespace().next())
                .unwrap_or_else(|| panic!("no cursor:\n{}", screen.join("\n")))
                .to_string();
            let key = crossterm::event::KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
            handle_key(&mut app, key);
            assert_eq!(app.ui.current_tab, Tab::Connections);
            assert_eq!(
                app.ui.connection_filter_active.as_deref(),
                Some(peer.as_str()),
                "cursor {cursor}"
            );
            assert!(app.ui.packet_filter_active.is_none());
            highlighted.push(peer);
        }
        // The link-local peer is a LAN peer, drawn under its whole address.
        assert_eq!(highlighted, ["203.0.113.5", "192.168.1.1", link_local]);
        let esc = crossterm::event::KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        handle_key(&mut app, esc);
        assert_eq!(app.ui.current_tab, Tab::Topology);
        assert!(app.ui.connection_filter_active.is_none());
    }

    #[test]
    fn sort_connections_by_rate_descending() {
        let mut conns = vec![
            conn_full(None, None, "0:0", "0:0", Some(100.0), Some(50.0)),
            conn_full(None, None, "0:0", "0:0", Some(500.0), Some(500.0)),
            conn_full(None, None, "0:0", "0:0", None, None),
            conn_full(None, None, "0:0", "0:0", Some(200.0), Some(100.0)),
        ];
        crate::ui::connections::sort(&mut conns, col(Tab::Connections, "Down/Up"), false);
        let totals: Vec<f64> = conns
            .iter()
            .map(|c| c.rx_rate.unwrap_or(0.0) + c.tx_rate.unwrap_or(0.0))
            .collect();
        assert_eq!(totals, vec![1000.0, 300.0, 150.0, 0.0]);
    }

    #[test]
    fn sort_connections_by_rate_ascending() {
        let mut conns = vec![
            conn_full(None, None, "0:0", "0:0", Some(500.0), Some(500.0)),
            conn_full(None, None, "0:0", "0:0", None, None),
            conn_full(None, None, "0:0", "0:0", Some(100.0), Some(50.0)),
        ];
        crate::ui::connections::sort(&mut conns, col(Tab::Connections, "Down/Up"), true);
        let totals: Vec<f64> = conns
            .iter()
            .map(|c| c.rx_rate.unwrap_or(0.0) + c.tx_rate.unwrap_or(0.0))
            .collect();
        assert_eq!(totals, vec![0.0, 150.0, 1000.0]);
    }

    // -- tab configuration --

    #[test]
    fn each_sortable_tab_has_keys() {
        let sortable = [Tab::Connections, Tab::Interfaces, Tab::Processes];
        for tab in &sortable {
            assert!(
                !sort_columns_for_tab(*tab).is_empty(),
                "{:?} should have sort columns",
                tab
            );
        }
    }

    #[test]
    fn non_sortable_tabs_have_no_keys() {
        // Dashboard was reduced to a non-tabular landing view in the redesign,
        // so it now has no sort columns either.
        let non_sortable = [
            Tab::Dashboard,
            Tab::Packets,
            Tab::Stats,
            Tab::Topology,
            Tab::Timeline,
            Tab::Diagnose,
        ];
        for tab in &non_sortable {
            assert!(
                sort_columns_for_tab(*tab).is_empty(),
                "{:?} should have no sort columns",
                tab
            );
        }
    }

    #[test]
    fn default_sort_column_is_zero() {
        for (tab, state) in &default_sort_states() {
            match tab {
                Tab::Processes => assert_eq!(
                    state.column, 5,
                    "Processes default column should be 5 (Total Rate)"
                ),
                Tab::Interfaces => assert_eq!(
                    state.column, 3,
                    "Interfaces default column should be 3 (RX/s)"
                ),
                Tab::Egress => {
                    assert_eq!(state.column, 4, "Egress default column should be 4 (Risk)")
                }
                _ => assert_eq!(state.column, 0, "{:?} default column should be 0", tab),
            }
        }
    }

    #[test]
    fn default_sort_states_are_ascending() {
        for (tab, state) in &default_sort_states() {
            match tab {
                // Egress joins these two: every one of its sort modes is
                // "most interesting first" — biggest volume, most recent,
                // highest risk — so its natural order is descending and `S`
                // flips it, exactly as on Processes and Interfaces.
                Tab::Processes | Tab::Interfaces | Tab::Egress => assert!(
                    !state.ascending,
                    "{:?} default should be descending (top traffic first)",
                    tab
                ),
                _ => assert!(state.ascending, "{:?} default should be ascending", tab),
            }
        }
    }

    #[test]
    fn every_connection_column_has_a_comparator() {
        // sorting by a column with no comparator arm silently falls through
        // to Ordering::Equal — this test catches that by verifying the sort
        // actually reorders data for every column
        let make = || {
            let mut a = conn_full(
                Some("zz"),
                Some(300),
                "10.0.0.1:80",
                "192.168.1.1:443",
                Some(100.0),
                Some(50.0),
            );
            a.protocol = "UDP".into();
            a.state = "LISTEN".into();
            let mut b = conn_full(
                Some("aa"),
                Some(100),
                "1.2.3.4:80",
                "10.0.0.1:80",
                Some(500.0),
                Some(500.0),
            );
            b.protocol = "TCP".into();
            b.state = "ESTABLISHED".into();
            vec![a, b]
        };
        for (i, col) in sort_columns_for_tab(Tab::Connections).iter().enumerate() {
            let mut data = make();
            crate::ui::connections::sort(&mut data, i, true);
            let mut rev = make();
            crate::ui::connections::sort(&mut rev, i, false);
            assert_ne!(
                data.iter()
                    .map(|c| c.process_name.as_deref().unwrap_or(""))
                    .collect::<Vec<_>>(),
                rev.iter()
                    .map(|c| c.process_name.as_deref().unwrap_or(""))
                    .collect::<Vec<_>>(),
                "column {:?} (index {}) sort has no effect — missing comparator?",
                col.name,
                i
            );
        }
    }

    // -- sort_connections_directed: ascending vs descending --

    #[test]
    fn sort_connections_descending_reverses_ascending() {
        let mut asc = vec![
            conn_full(Some("bravo"), None, "0:0", "0:0", None, None),
            conn_full(Some("alpha"), None, "0:0", "0:0", None, None),
            conn_full(Some("charlie"), None, "0:0", "0:0", None, None),
        ];
        let mut desc = asc.clone();
        crate::ui::connections::sort(&mut asc, col(Tab::Connections, "Process"), true);
        crate::ui::connections::sort(&mut desc, col(Tab::Connections, "Process"), false);
        let asc_names: Vec<_> = asc
            .iter()
            .map(|c| c.process_name.as_deref().unwrap())
            .collect();
        let desc_names: Vec<_> = desc
            .iter()
            .map(|c| c.process_name.as_deref().unwrap())
            .collect();
        assert_eq!(asc_names, vec!["alpha", "bravo", "charlie"]);
        assert_eq!(desc_names, vec!["charlie", "bravo", "alpha"]);
    }

    // -- sort_interfaces --

    fn iface(name: &str, rx_rate: f64, tx_rate: f64) -> InterfaceTraffic {
        InterfaceTraffic {
            name: name.into(),
            rx_rate,
            tx_rate,
            rx_bytes_total: 0,
            tx_bytes_total: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_errors: 0,
            tx_errors: 0,
            rx_drops: 0,
            tx_drops: 0,
            signal_dbm: None,
            tx_retries: None,
            rx_history: std::collections::VecDeque::new(),
            tx_history: std::collections::VecDeque::new(),
            sample_times: Default::default(),
        }
    }

    #[test]
    fn sort_interfaces_by_name() {
        let mut ifaces = vec![
            iface("en0", 0.0, 0.0),
            iface("awdl0", 0.0, 0.0),
            iface("lo0", 0.0, 0.0),
        ];
        crate::ui::interfaces::sort_interfaces(
            &mut ifaces,
            Tab::Interfaces,
            col(Tab::Interfaces, "Iface"),
            true,
            &[],
        );
        let names: Vec<_> = ifaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["awdl0", "en0", "lo0"]);
    }

    #[test]
    fn sort_interfaces_by_rx_rate_descending() {
        let mut ifaces = vec![
            iface("a", 100.0, 0.0),
            iface("b", 500.0, 0.0),
            iface("c", 200.0, 0.0),
        ];
        crate::ui::interfaces::sort_interfaces(
            &mut ifaces,
            Tab::Interfaces,
            col(Tab::Interfaces, "RX/s"),
            false,
            &[],
        );
        let rates: Vec<f64> = ifaces.iter().map(|i| i.rx_rate).collect();
        assert_eq!(rates, vec![500.0, 200.0, 100.0]);
    }

    #[test]
    fn every_dashboard_column_has_a_comparator() {
        use crate::platform::InterfaceInfo;
        let info = vec![
            InterfaceInfo {
                name: "zz".into(),
                ipv4: Some("10.0.0.1".into()),
                ipv6: Some("fe80::2".into()),
                mac: Some("ff:ff:ff:ff:ff:ff".into()),
                mtu: Some(9000),
                is_up: true,
                is_wireless: None,
            },
            InterfaceInfo {
                name: "aa".into(),
                ipv4: Some("1.2.3.4".into()),
                ipv6: Some("fe80::1".into()),
                mac: Some("00:00:00:00:00:00".into()),
                mtu: Some(1500),
                is_up: false,
                is_wireless: None,
            },
        ];
        let make = || {
            let mut a = iface("zz", 500.0, 500.0);
            a.rx_bytes_total = 10000;
            a.tx_bytes_total = 10000;
            let mut b = iface("aa", 100.0, 100.0);
            b.rx_bytes_total = 1000;
            b.tx_bytes_total = 1000;
            vec![a, b]
        };
        for (i, col) in sort_columns_for_tab(Tab::Dashboard).iter().enumerate() {
            let mut data = make();
            crate::ui::interfaces::sort_interfaces(&mut data, Tab::Dashboard, i, true, &info);
            let mut rev = make();
            crate::ui::interfaces::sort_interfaces(&mut rev, Tab::Dashboard, i, false, &info);
            assert_ne!(
                data.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
                rev.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
                "Dashboard column {:?} (index {}) has no comparator",
                col.name,
                i
            );
        }
    }

    #[test]
    fn every_interfaces_column_has_a_comparator() {
        use crate::platform::InterfaceInfo;
        // Names chosen so role_for() produces distinct roles ("wifi" vs.
        // "loopback") — otherwise the Role column would tie and the
        // comparator-presence assertion below would fail spuriously.
        let info = vec![
            InterfaceInfo {
                name: "en0".into(),
                ipv4: Some("10.0.0.1".into()),
                ipv6: Some("fe80::2".into()),
                mac: Some("ff:ff:ff:ff:ff:ff".into()),
                mtu: Some(9000),
                is_up: true,
                is_wireless: Some(true),
            },
            InterfaceInfo {
                name: "lo0".into(),
                ipv4: Some("1.2.3.4".into()),
                ipv6: Some("fe80::1".into()),
                mac: Some("00:00:00:00:00:00".into()),
                mtu: Some(1500),
                is_up: false,
                is_wireless: None,
            },
        ];
        let make = || {
            let mut a = iface("en0", 500.0, 500.0);
            a.rx_bytes_total = 10_000;
            a.tx_bytes_total = 10_000;
            a.rx_packets = 1000;
            a.tx_packets = 1000;
            a.rx_errors = 10;
            a.tx_errors = 10;
            let mut b = iface("lo0", 100.0, 100.0);
            b.rx_bytes_total = 1_000;
            b.tx_bytes_total = 1_000;
            b.rx_packets = 100;
            b.tx_packets = 100;
            b.rx_errors = 1;
            b.tx_errors = 1;
            vec![a, b]
        };
        for (i, col) in sort_columns_for_tab(Tab::Interfaces).iter().enumerate() {
            let mut data = make();
            crate::ui::interfaces::sort_interfaces(&mut data, Tab::Interfaces, i, true, &info);
            let mut rev = make();
            crate::ui::interfaces::sort_interfaces(&mut rev, Tab::Interfaces, i, false, &info);
            assert_ne!(
                data.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
                rev.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
                "Interfaces column {:?} (index {}) has no comparator",
                col.name,
                i
            );
        }
    }

    // -- sort_processes --

    #[test]
    fn every_processes_column_has_a_comparator() {
        let make = || {
            vec![
                ProcessBandwidth {
                    process_name: "zz".into(),
                    pid: Some(300),
                    connection_count: 10,
                    rx_rate: 500.0,
                    tx_rate: 500.0,
                    rx_bytes: 10000,
                    tx_bytes: 10000,
                    rtt_ms: Some(50.0),
                    cpu_percent: Some(25.0),
                },
                ProcessBandwidth {
                    process_name: "aa".into(),
                    pid: Some(100),
                    connection_count: 1,
                    rx_rate: 100.0,
                    tx_rate: 50.0,
                    rx_bytes: 1000,
                    tx_bytes: 1000,
                    rtt_ms: Some(10.0),
                    cpu_percent: Some(5.0),
                },
            ]
        };
        for (i, col) in sort_columns_for_tab(Tab::Processes).iter().enumerate() {
            let mut data = make();
            crate::ui::processes::sort(&mut data, i, true);
            let mut rev = make();
            crate::ui::processes::sort(&mut rev, i, false);
            assert_ne!(
                data.iter()
                    .map(|p| p.process_name.as_str())
                    .collect::<Vec<_>>(),
                rev.iter()
                    .map(|p| p.process_name.as_str())
                    .collect::<Vec<_>>(),
                "Processes column {:?} (index {}) has no comparator",
                col.name,
                i
            );
        }
    }

    #[test]
    fn sort_processes_by_name() {
        let mut procs = vec![
            ProcessBandwidth {
                process_name: "zoom".into(),
                pid: None,
                connection_count: 0,
                rx_rate: 0.0,
                tx_rate: 0.0,
                rx_bytes: 0,
                tx_bytes: 0,
                rtt_ms: None,
                cpu_percent: None,
            },
            ProcessBandwidth {
                process_name: "Apple".into(),
                pid: None,
                connection_count: 0,
                rx_rate: 0.0,
                tx_rate: 0.0,
                rx_bytes: 0,
                tx_bytes: 0,
                rtt_ms: None,
                cpu_percent: None,
            },
            ProcessBandwidth {
                process_name: "brave".into(),
                pid: None,
                connection_count: 0,
                rx_rate: 0.0,
                tx_rate: 0.0,
                rx_bytes: 0,
                tx_bytes: 0,
                rtt_ms: None,
                cpu_percent: None,
            },
        ];
        crate::ui::processes::sort(&mut procs, col(Tab::Processes, "Process"), true);
        let names: Vec<_> = procs.iter().map(|p| p.process_name.as_str()).collect();
        assert_eq!(names, vec!["Apple", "brave", "zoom"]);
    }

    #[test]
    fn sort_processes_by_total_rate_descending() {
        let mut procs = vec![
            ProcessBandwidth {
                process_name: "a".into(),
                pid: None,
                connection_count: 0,
                rx_rate: 100.0,
                tx_rate: 50.0,
                rx_bytes: 0,
                tx_bytes: 0,
                rtt_ms: None,
                cpu_percent: None,
            },
            ProcessBandwidth {
                process_name: "b".into(),
                pid: None,
                connection_count: 0,
                rx_rate: 500.0,
                tx_rate: 500.0,
                rx_bytes: 0,
                tx_bytes: 0,
                rtt_ms: None,
                cpu_percent: None,
            },
        ];
        crate::ui::processes::sort(&mut procs, col(Tab::Processes, "Total Rate"), false);
        let names: Vec<_> = procs.iter().map(|p| p.process_name.as_str()).collect();
        assert_eq!(names, vec!["b", "a"]);
    }

    // -- apply_direction --

    #[test]
    fn apply_direction_ascending_preserves_order() {
        use std::cmp::Ordering;
        assert_eq!(apply_direction(Ordering::Less, true), Ordering::Less);
        assert_eq!(apply_direction(Ordering::Greater, true), Ordering::Greater);
    }

    #[test]
    fn apply_direction_descending_reverses_order() {
        use std::cmp::Ordering;
        assert_eq!(apply_direction(Ordering::Less, false), Ordering::Greater);
        assert_eq!(apply_direction(Ordering::Greater, false), Ordering::Less);
        assert_eq!(apply_direction(Ordering::Equal, false), Ordering::Equal);
    }

    // ── RTT history cap tests ───────────────────────────────────────────

    /// The dashboard stacks these two series on one axis, so they must retain
    /// the same amount of past. They drifted once — traffic ten minutes,
    /// health five — and the symptom was a track that stopped extending
    /// half-way across the panel and stayed there.
    #[test]
    fn histories_cover_the_same_window() {
        for refresh_ms in [1000, 2000, 5000] {
            let tick_secs = (refresh_ms / 1000).max(1);
            let tick_cover = tick_history_len(refresh_ms) as u64 * tick_secs;
            let probe_cover =
                probe_history_len(refresh_ms) as u64 * tick_secs * HEALTH_PROBE_TICKS as u64;
            assert_eq!(
                tick_cover, probe_cover,
                "at {refresh_ms}ms the traffic history covers {tick_cover}s \
                 and the health history {probe_cover}s"
            );
            assert_eq!(tick_cover, HISTORY_WINDOW_SECS);
        }
    }

    #[test]
    fn a_probe_history_is_shorter_but_reaches_just_as_far_back() {
        // Fewer samples, same span — that is the whole point.
        assert!(probe_history_len(1000) < tick_history_len(1000));
        assert_eq!(
            probe_history_len(1000) as u32 * HEALTH_PROBE_TICKS,
            tick_history_len(1000) as u32
        );
    }

    #[test]
    fn rtt_history_caps_per_ip_samples() {
        let mut history: HashMap<String, VecDeque<f64>> = HashMap::new();
        let mut order: VecDeque<String> = VecDeque::new();
        // Push more than RTT_SPARKLINE_SAMPLES samples for the same IP.
        for i in 0..(RTT_SPARKLINE_SAMPLES * 3) {
            record_rtt_sample(&mut history, &mut order, "10.0.0.1", i as f64);
        }
        let q = history.get("10.0.0.1").unwrap();
        assert_eq!(q.len(), RTT_SPARKLINE_SAMPLES);
        // The freshest sample wins.
        let newest = (RTT_SPARKLINE_SAMPLES * 3 - 1) as f64;
        assert_eq!(*q.back().unwrap(), newest);
    }

    #[test]
    fn rtt_history_caps_total_ip_keys() {
        let mut history: HashMap<String, VecDeque<f64>> = HashMap::new();
        let mut order: VecDeque<String> = VecDeque::new();
        // 3× the IP cap, one sample each. History should hold exactly
        // MAX_RTT_HISTORY_IPS keys; the freshest insertions win.
        for i in 0..(MAX_RTT_HISTORY_IPS * 3) {
            let ip = format!("10.0.{}.{}", i / 256, i % 256);
            record_rtt_sample(&mut history, &mut order, &ip, 5.0);
            assert!(
                history.len() <= MAX_RTT_HISTORY_IPS,
                "rtt_history grew past MAX_RTT_HISTORY_IPS at iteration {}",
                i
            );
        }
        assert_eq!(history.len(), MAX_RTT_HISTORY_IPS);
        // First-inserted IP must have been evicted; latest-inserted IP
        // must still be present.
        assert!(!history.contains_key("10.0.0.0"));
        let last = MAX_RTT_HISTORY_IPS * 3 - 1;
        let last_ip = format!("10.0.{}.{}", last / 256, last % 256);
        assert!(history.contains_key(&last_ip));
    }

    #[test]
    fn rtt_history_repeated_ip_doesnt_consume_key_budget() {
        // Re-sampling an existing IP must not push it through the
        // FIFO eviction logic — otherwise a single chatty host could
        // displace all the others over time.
        let mut history: HashMap<String, VecDeque<f64>> = HashMap::new();
        let mut order: VecDeque<String> = VecDeque::new();
        // Fill to MAX_RTT_HISTORY_IPS with distinct IPs.
        for i in 0..MAX_RTT_HISTORY_IPS {
            record_rtt_sample(
                &mut history,
                &mut order,
                &format!("10.0.{}.{}", i / 256, i % 256),
                1.0,
            );
        }
        let order_len_before = order.len();
        // Now sample the first IP many times.
        for _ in 0..1000 {
            record_rtt_sample(&mut history, &mut order, "10.0.0.0", 2.0);
        }
        // Order queue length stays the same; no eviction triggered.
        assert_eq!(order.len(), order_len_before);
        assert_eq!(history.len(), MAX_RTT_HISTORY_IPS);
        assert!(history.contains_key("10.0.0.0"));
    }

    fn net_iface(name: &str, is_up: bool, ipv4: Option<&str>) -> InterfaceInfo {
        InterfaceInfo {
            name: name.into(),
            ipv4: ipv4.map(|s| s.to_string()),
            ipv6: None,
            mac: None,
            mtu: None,
            is_up,
            is_wireless: None,
        }
    }

    #[test]
    fn pick_capture_prefers_default_route_dev() {
        // Dual-NIC board (issue #43): eno1 enumerates first and has an
        // address, but the default route runs over eno2.
        let info = vec![
            net_iface("lo", true, Some("127.0.0.1")),
            net_iface("eno1", true, Some("192.168.5.2")),
            net_iface("eno2", true, Some("192.168.1.50")),
        ];
        assert_eq!(App::pick_capture_interface(&info, Some("eno2")), "eno2");
    }

    #[test]
    fn pick_capture_ignores_default_route_dev_that_is_down_or_unknown() {
        let info = vec![
            net_iface("lo", true, Some("127.0.0.1")),
            net_iface("eno1", true, Some("192.168.5.2")),
            net_iface("eno2", false, None),
        ];
        // Route dev is down (stale route) → fall back to first UP w/ IPv4.
        assert_eq!(App::pick_capture_interface(&info, Some("eno2")), "eno1");
        // Route dev isn't in the interface list at all.
        assert_eq!(App::pick_capture_interface(&info, Some("wg0")), "eno1");
    }

    #[test]
    fn pick_capture_falls_back_without_route_info() {
        let info = vec![
            net_iface("lo", true, Some("127.0.0.1")),
            net_iface("eno1", false, None),
            net_iface("eno2", true, Some("192.168.1.50")),
        ];
        assert_eq!(App::pick_capture_interface(&info, None), "eno2");
    }

    #[test]
    fn pick_capture_skips_loopback_even_as_last_resort() {
        let info = vec![
            net_iface("lo", true, Some("127.0.0.1")),
            net_iface("eno1", true, None),
        ];
        // No UP interface with IPv4 (besides lo) → any UP non-loopback.
        assert_eq!(App::pick_capture_interface(&info, None), "eno1");
    }
}

#[cfg(test)]
mod render_safety_tests {
    use super::*;
    use crate::ui::sanitize::is_unsafe;
    use ratatui::backend::TestBackend;

    /// An app showing one connection whose SNI and process name carry
    /// escape sequences, as if an ingest path had let them through.
    fn app_with_hostile_connection() -> App {
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        let mut conn = Connection {
            protocol: "TCP".into(),
            local_addr: "192.0.2.10:50000".into(),
            remote_addr: "203.0.113.7:443".into(),
            state: "ESTABLISHED".into(),
            pid: Some(4242),
            process_name: Some("sh\x1b]0;owned\x07".into()),
            handshake_rtt_us: None,
            rx_rate: Some(1000.0),
            tx_rate: Some(100.0),
            attribution: Default::default(),
            evidence: Default::default(),
            app_protocol: Some(crate::dpi::AppProtocol::Tls {
                sni: Some("\x1b]52;c;AAAA\x07".into()),
                alpn: Some("h2\u{202E}".into()),
                ech: false,
                ja4: None,
            }),
            retransmits: 0,
            out_of_order: 0,
        };
        conn.evidence.observe();
        app.connection_collector.publish_for_test(vec![conn]);
        app.ui.connection_group = ConnectionGroup::None;
        app
    }

    fn draw(app: &mut App) -> Buffer {
        let mut terminal = Terminal::new(TestBackend::new(200, 50)).unwrap();
        terminal.draw(|f| draw_frame(f, app)).unwrap();
        terminal.backend().buffer().clone()
    }

    fn rows(buf: &Buffer) -> Vec<String> {
        let width = buf.area.width as usize;
        buf.content
            .chunks(width)
            .map(|row| row.iter().map(|c| c.symbol()).collect())
            .collect()
    }

    /// The status line picks its glyph from words, and a notice may have none of
    /// them: a corrupt store's carries a parse error's text, and drew a green `✓`.
    #[test]
    fn a_recovery_notice_is_drawn_as_a_warning_whatever_it_says() {
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        app.ui.current_tab = Tab::Diagnose;
        for notice in [
            "resolver authority journal cannot be inspected: expected value at line 1 column 1; \
             preserved at /var/lib/netwatch/resolver-v2; review with sudo netwatch resolver status",
            "resolver authority journal cannot be inspected: Permission denied (os error 13); \
             preserved at /var/lib/netwatch/resolver-v2; review with sudo netwatch resolver status",
            "cannot inspect recovery-v2 at /state: unsupported version; evidence preserved",
            "recovery required for 2026-0908-02: an older netwatch may have left a change",
            "invalid or unsupported journal /cache/applied.json: expected value; original preserved",
        ] {
            app.diagnose.journal = crate::diagnose::remediation::Journal::with_notice(notice);
            let screen = rows(&draw(&mut app));
            let start = &notice[..24];
            let line = screen
                .iter()
                .find(|row| row.contains(start))
                .unwrap_or_else(|| panic!("{notice} is not on screen:\n{}", screen.join("\n")));
            assert!(line.contains(&format!("! {start}")), "{line}");
            assert!(!line.contains('✓') && !line.contains('✕'), "{line}");
        }
    }

    /// A refused capture is one line on the first screen, and `C` has the fix.
    #[test]
    fn the_dashboard_names_a_refused_capture_and_c_has_its_fix() {
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        app.ui.current_tab = Tab::Dashboard;
        let key = |c| crossterm::event::KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE);
        let notice = |app: &mut App| {
            rows(&draw(app))
                .into_iter()
                .find(|r| r.contains("capture off"))
        };
        assert_eq!(notice(&mut app), None);
        route_key(&mut app, key('C'));
        assert!(!app.ui.show_capture_help, "there is nothing to set up");

        *app.packet_collector.error.lock().unwrap() = Some(format!(
            "not permitted — {}",
            crate::platform::capture_fix()
        ));
        let row = notice(&mut app).expect("no capture notice on the dashboard");
        assert!(row.trim_end().ends_with("C set up"), "{row}");

        route_key(&mut app, key('C'));
        let screen = rows(&draw_at(&mut app, 200, 60));
        let shown = capture_help_rows(&screen).join(" ");
        assert!(shown.contains(crate::platform::capture_fix()), "{shown}");

        // Keys stay in the panel, and it goes with the failure.
        route_key(&mut app, key('2'));
        assert_eq!(app.ui.current_tab, Tab::Dashboard);
        *app.packet_collector.error.lock().unwrap() = None;
        route_key(&mut app, key('2'));
        assert_eq!(app.ui.current_tab, Tab::Connections);
        assert!(!app.ui.show_capture_help);
    }

    /// stderr is behind the TUI, so the first moments of a session say it, in
    /// every view, on one row that goes again and moves nothing.
    #[test]
    fn a_config_with_ignored_keys_says_so_on_the_bottom_row_for_a_while() {
        use std::time::{Duration, Instant};
        let config = NetwatchConfig::from_toml(
            "sandbox_mode = 'strict'\n[alerts]\ntypo = 1\n",
            std::path::Path::new("/etc/netwatch/config.toml"),
        )
        .unwrap();
        let mut app = App::prepare_with_config(config);
        let bottom = |app: &mut App, width| rows(&draw_at(app, width, 50)).pop().unwrap();

        let before = bottom(&mut app, 200);
        assert!(!before.contains("ignored"), "not until a session sets it");

        app.ui.config_notice_until = Some(Instant::now() + Duration::from_secs(60));
        // What the row says to press has to work in that view: Lite does not bind
        // `,`, and `L` takes it to the full view, which does.
        for (view, way) in [
            (ViewMode::Full, "  , settings"),
            (ViewMode::Lite, "  L then , settings"),
            (ViewMode::Dense, "  , settings"),
        ] {
            app.ui.view_mode = view;
            let row = bottom(&mut app, 200);
            for needle in ["config.toml: unknown key", "is ignored", "(+1 more)", way] {
                assert!(row.contains(needle), "{view:?}: {needle} in {row}");
            }
            let key =
                |code| crossterm::event::KeyEvent::new(code, crossterm::event::KeyModifiers::NONE);
            let keys: &[KeyCode] = if view == ViewMode::Lite {
                &[KeyCode::Char('L'), KeyCode::Char(',')]
            } else {
                &[KeyCode::Char(',')]
            };
            for code in keys {
                handle_key(&mut app, key(*code));
            }
            assert!(
                app.ui.show_settings,
                "{view:?}: {way} did not open Settings"
            );
            app.ui.show_settings = false;
        }
        // Narrow, the count and the way to the list survive the cut.
        app.ui.view_mode = ViewMode::Full;
        let row = bottom(&mut app, 60);
        assert!(
            row.contains("(+1 more)") && row.contains("settings"),
            "{row}"
        );

        app.ui.config_notice_until = Some(Instant::now() - Duration::from_secs(1));
        assert_eq!(bottom(&mut app, 200), before);
    }

    /// With nothing to say there is no row, whatever the clock says, and a key
    /// under `[experimental]` is not worth one.
    #[test]
    fn a_clean_config_shows_no_notice() {
        use std::time::{Duration, Instant};
        let config = NetwatchConfig::from_toml(
            "[experimental]\nsomething = 1\n",
            std::path::Path::new("/etc/netwatch/config.toml"),
        )
        .unwrap();
        assert_eq!(config.load_warnings.len(), 1);
        let mut app = App::prepare_with_config(config);
        let before = rows(&draw_at(&mut app, 200, 50)).pop().unwrap();
        app.ui.config_notice_until = Some(Instant::now() + Duration::from_secs(60));
        assert_eq!(rows(&draw_at(&mut app, 200, 50)).pop().unwrap(), before);
    }

    fn draw_at(app: &mut App, width: u16, height: u16) -> Buffer {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| draw_frame(f, app)).unwrap();
        terminal.backend().buffer().clone()
    }
    /// The rows inside the panel `C` opens.
    fn capture_help_rows(screen: &[String]) -> Vec<String> {
        let top = screen
            .iter()
            .position(|r| r.contains("turn capture on"))
            .unwrap_or_else(|| panic!("no panel:\n{}", screen.join("\n")));
        let before = screen[top].split("turn capture on").next().unwrap();
        let edge = before.chars().count() - 2;
        let width = 1 + screen[top]
            .chars()
            .skip(edge)
            .position(|c| c == '╮')
            .unwrap();
        screen[top + 1..]
            .iter()
            .map(|r| r.chars().skip(edge).take(width).collect::<String>())
            .take_while(|r| r.starts_with('│'))
            .map(|r| r.trim_matches(|c| c == '│' || c == ' ').to_string())
            .collect()
    }

    /// All of the recipe, broken only between commands, or a pointer to it.
    /// Through `draw_frame`, so these are the rows a reader really gets. Below
    /// 56 columns rows once broke inside commands, and pasting those ran
    /// `netwatch` inside `$(...)`. The Linux recipe on every OS, as the rows do
    /// not depend on which OS printed them.
    #[test]
    fn a_refused_capture_draws_the_whole_fix_or_a_pointer_at_every_size() {
        use crate::platform::{fix_commands, LINUX_CAPTURE_FIX};
        use crate::ui::widgets::CAPTURE_FIX_POINTER;
        let error = format!("not permitted — {LINUX_CAPTURE_FIX}");
        let (_, commands) = fix_commands(&error).unwrap();
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        *app.packet_collector.error.lock().unwrap() = Some(error.clone());
        app.ui.current_tab = Tab::Packets;

        let mut drew = std::collections::HashMap::new();
        for width in [
            50u16, 56, 57, 58, 60, 70, 76, 77, 78, 80, 90, 100, 120, 160, 200, 400,
        ] {
            for height in [10u16, 16, 20, 24, 30, 38, 43, 60] {
                let at = format!("{width}x{height}");
                app.ui.show_capture_help = false;
                let screen = rows(&draw_at(&mut app, width, height));
                assert!(
                    screen[1].trim_end().ends_with("C set up"),
                    "{at}: {}",
                    screen[1]
                );
                app.ui.show_capture_help = true;
                let screen = rows(&draw_at(&mut app, width, height));
                let panel = capture_help_rows(&screen);
                let screen = screen.join("\n");
                assert!(
                    panel.last().unwrap().ends_with("esc close"),
                    "{at}:\n{screen}"
                );
                if !panel.iter().any(|r| r.contains("sudo ")) {
                    assert!(
                        panel.join(" ").contains(CAPTURE_FIX_POINTER),
                        "{at} has neither the fix nor the pointer:\n{screen}"
                    );
                    assert!(panel.last().unwrap().contains("y copy"), "{at}");
                    drew.insert((width, height), "pointer");
                    continue;
                }
                assert!(panel[0].ends_with("not permitted. Run:"), "{at}:\n{screen}");
                // Every row is whole commands, so it ends in a command's `&&`
                // or is the last.
                let recipe: Vec<&String> =
                    panel[1..].iter().take_while(|r| !r.is_empty()).collect();
                let mut next = commands.iter();
                for row in &recipe {
                    let mut row = row.as_str();
                    while !row.is_empty() {
                        let command = next.next().expect("a command");
                        row = row
                            .strip_prefix(command)
                            .unwrap_or_else(|| panic!("{at} breaks inside {command}:\n{screen}"))
                            .trim_start();
                    }
                }
                assert!(next.next().is_none(), "{at}:\n{screen}");
                drew.insert((width, height), "whole");
            }
        }
        // Neither branch is vacuous.
        assert_eq!(drew[&(50, 24)], "pointer");
        assert_eq!(drew[&(120, 24)], "whole");
        assert_eq!(drew[&(200, 60)], "whole");
        for height in 1u16..10 {
            draw_at(&mut app, 50, height);
        }
    }

    fn unsafe_cells(buf: &Buffer) -> Vec<String> {
        buf.content
            .iter()
            .filter(|c| c.symbol().chars().any(is_unsafe))
            .map(|c| format!("{:?}", c.symbol()))
            .collect()
    }

    /// The review's case: a ClientHello with SNI `ESC ]52;c;AAAA BEL` wrote
    /// the viewer's clipboard as soon as its connection row was drawn. The SNI
    /// here skipped ingest, so nothing turned the ESC and BEL into `·`, and
    /// ratatui 0.30 leaves them out of the row.
    #[test]
    fn a_connection_row_with_an_osc52_sni_draws_no_control_character() {
        let mut app = app_with_hostile_connection();
        app.ui.current_tab = Tab::Connections;
        let buf = draw(&mut app);
        let text: String = buf.content.iter().map(|c| c.symbol()).collect();
        assert!(text.contains(" ]52;c;AAAA "), "row was not drawn");
        assert_eq!(unsafe_cells(&buf), Vec::<String>::new());
    }

    /// Ethernet + IPv4 + TCP 192.0.2.10:50000 -> 198.51.100.7:5555, PSH|ACK,
    /// carrying `payload`.
    fn tcp_frame(payload: &[u8]) -> Vec<u8> {
        let ip_len = u16::try_from(40 + payload.len()).unwrap().to_be_bytes();
        let mut f = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00];
        f.extend_from_slice(&[0x45, 0, ip_len[0], ip_len[1], 0, 0, 0x40, 0, 64, 6, 0, 0]);
        f.extend_from_slice(&[192, 0, 2, 10, 198, 51, 100, 7]);
        f.extend_from_slice(&50000u16.to_be_bytes());
        f.extend_from_slice(&5555u16.to_be_bytes());
        f.extend_from_slice(&[
            0, 0, 0x03, 0xe8, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0,
        ]);
        f.extend_from_slice(payload);
        f
    }

    /// Tabs in a cleartext payload show as `·` in the payload pane and the
    /// stream view. ratatui 0.30 leaves control characters out of laid-out
    /// text, so a raw tab vanished and `id\tname\tstatus` read as
    /// `idnamestatus`, with tab indentation gone. Under 0.27 each tab had a
    /// cell of its own, which the scrub turned into `·`.
    #[test]
    fn tabs_in_a_cleartext_payload_stay_visible() {
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        let id = app
            .packet_collector
            .ingest_frame_for_test(&tcp_frame(b"id\tname\tstatus\n\t\tindented\n"))
            .expect("the frame decodes");
        app.ui.current_tab = Tab::Packets;
        app.ui.scroll.packet_selected = Some(id);

        let screen = rows(&draw(&mut app));
        assert!(
            screen.iter().any(|r| r.contains("│ payload ")),
            "{screen:#?}"
        );
        for needle in ["id·name·status", "··indented"] {
            assert!(
                screen.iter().any(|r| r.contains(needle)),
                "payload pane lost {needle:?}: {screen:#?}"
            );
        }

        app.ui.stream_view_open = true;
        app.ui.stream_view_index = app.packet_collector.get_packets()[0].stream_index;
        assert!(
            app.ui.stream_view_index.is_some(),
            "the frame has no stream"
        );
        let screen = rows(&draw(&mut app));
        for needle in ["id·name·status", "··indented"] {
            assert!(
                screen
                    .iter()
                    .any(|r| r.contains(&format!("→ {needle}"))
                        || r.contains(&format!("← {needle}"))),
                "stream view lost {needle:?}: {screen:#?}"
            );
        }
    }

    /// tmux lets a pane shrink to one column. The Timeline's activity strip
    /// then has an inner area of width 0 at x=1, and tinted the cursor
    /// column at `buf[(1, y)]`, outside the buffer. ratatui 0.27's `get_mut`
    /// wrote into the next row in release builds; 0.30's indexing panics,
    /// which left the shell in raw mode on the alternate screen.
    #[test]
    fn no_view_panics_in_a_one_column_terminal() {
        let mut app = app_with_hostile_connection();
        let tabs = [
            Tab::Dashboard,
            Tab::Connections,
            Tab::Interfaces,
            Tab::Packets,
            Tab::Stats,
            Tab::Topology,
            Tab::Timeline,
            Tab::Processes,
            Tab::Diagnose,
            Tab::Egress,
        ];
        let views = tabs
            .into_iter()
            .map(|tab| (ViewMode::Full, tab))
            .chain([ViewMode::Lite, ViewMode::Dense].map(|v| (v, Tab::Dashboard)));
        for (view, tab) in views {
            app.ui.view_mode = view;
            app.ui.current_tab = tab;
            for height in 1..=50 {
                let mut terminal = Terminal::new(TestBackend::new(1, height)).unwrap();
                let drawn = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    terminal.draw(|f| draw_frame(f, &mut app)).map(|_| ())
                }));
                assert!(
                    matches!(drawn, Ok(Ok(()))),
                    "{view:?} {tab:?} at 1x{height}"
                );
            }
        }
    }

    #[test]
    fn no_view_draws_a_control_character() {
        let mut app = app_with_hostile_connection();
        let tabs = [
            Tab::Dashboard,
            Tab::Connections,
            Tab::Interfaces,
            Tab::Packets,
            Tab::Stats,
            Tab::Topology,
            Tab::Timeline,
            Tab::Processes,
            Tab::Diagnose,
            Tab::Egress,
        ];
        for tab in tabs {
            app.ui.current_tab = tab;
            assert_eq!(
                unsafe_cells(&draw(&mut app)),
                Vec::<String>::new(),
                "{tab:?}"
            );
        }
        for view in [ViewMode::Lite, ViewMode::Dense] {
            app.ui.view_mode = view;
            assert_eq!(
                unsafe_cells(&draw(&mut app)),
                Vec::<String>::new(),
                "{view:?}"
            );
        }
    }
}

#[cfg(test)]
mod diagnose_action_tests {
    use super::*;
    use crate::diagnose::issue::Capability;

    /// The fixture's issues on a live (not demo) Diagnose tab, running as
    /// root, with the cursor on the slow resolver.
    fn live_app_on_the_resolver_issue() -> App {
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        let (engine, baselines) = crate::diagnose::fixture::run();
        app.diagnose.selected = engine
            .primary()
            .iter()
            .position(|i| i.rule == "dns.slow_resolver")
            .expect("the fixture opens the resolver issue");
        app.diagnose.engine = engine;
        app.diagnose.baselines = baselines;
        app.diagnose.capability = Capability::Root;
        app.ui.current_tab = Tab::Diagnose;
        app
    }

    /// `y` copied `Verdict::line()`, which words the same state differently
    /// from the verdict row ("no visible issues" against "no issues
    /// found"). It now copies the row's words, with issues open and without.
    #[test]
    fn y_copies_the_words_on_screen() {
        use ratatui::{backend::TestBackend, Terminal};
        let screen = |app: &App| -> String {
            let mut terminal = Terminal::new(TestBackend::new(200, 40)).unwrap();
            terminal
                .draw(|f| crate::ui::diagnose::render(f, app, f.area()))
                .unwrap();
            let buf = terminal.backend().buffer().clone();
            (0..buf.area.height)
                .map(|y| {
                    (0..buf.area.width)
                        .map(|x| buf[(x, y)].symbol())
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        let mut app = live_app_on_the_resolver_issue();
        let summary = diagnose_summary(&app);
        assert!(summary.starts_with("3 issues · "), "{summary}");
        assert!(summary.contains("slow dns resolver"), "{summary}");
        assert!(!summary.contains("press 9"), "{summary}");
        assert!(screen(&app).contains(&summary), "{summary}");

        app.diagnose.engine =
            crate::diagnose::Engine::new(Box::new(crate::diagnose::engine::SystemClock));
        let summary = diagnose_summary(&app);
        assert!(
            summary.starts_with("no issues found · watching"),
            "{summary}"
        );
        assert!(screen(&app).contains(&format!("◌ {summary}")), "{summary}");
    }

    /// Live, `↵` used to apply at once and record "not applied" against the
    /// step. It now says what to do instead, stages nothing and records
    /// nothing, however often it is pressed.
    #[test]
    fn enter_in_live_mode_records_nothing() {
        let mut app = live_app_on_the_resolver_issue();
        assert!(!app.diagnose.is_demo());
        let id = selected_issue_id(&app).unwrap();
        for _ in 0..2 {
            handle_key(
                &mut app,
                crossterm::event::KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            );
        }
        assert_eq!(app.diagnose.pending_apply, None);
        assert_eq!(
            app.diagnose.status.as_deref(),
            Some("netwatch won't change this from here; run the command shown")
        );
        let issue = app.diagnose.engine.get(&id).unwrap();
        assert!(
            issue
                .remediation
                .iter()
                .any(|s| s.kind == crate::diagnose::issue::StepKind::Apply),
            "the step is still listed, with its command"
        );
        for step in &issue.remediation {
            assert_eq!(step.applied, None, "{}", step.text);
        }
    }

    /// `m` said "muted for 1h" and left the sum to the reader. It names the
    /// time the issue comes back, and the verdict row counts what it leaves
    /// out.
    #[test]
    fn m_names_the_time_the_mute_ends() {
        let mut app = live_app_on_the_resolver_issue();
        let id = selected_issue_id(&app).unwrap();
        handle_key(
            &mut app,
            crossterm::event::KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
        );
        // The fixture's clock stops at 06:51:20.
        assert_eq!(
            app.diagnose.status.as_deref(),
            Some(format!("{id} muted until 07:51 — still watched").as_str())
        );
        let summary = diagnose_summary(&app);
        assert!(summary.ends_with(" · 1 muted"), "{summary}");
    }
}

#[cfg(test)]
mod interface_list_tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn iface(name: String, busy: bool) -> crate::collectors::traffic::InterfaceTraffic {
        let rate = u64::from(busy);
        crate::collectors::traffic::InterfaceTraffic {
            name,
            rx_rate: 0.0,
            tx_rate: 0.0,
            rx_bytes_total: 0,
            tx_bytes_total: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_errors: 0,
            tx_errors: 0,
            rx_drops: 0,
            tx_drops: 0,
            signal_dbm: None,
            tx_retries: None,
            rx_history: VecDeque::from([rate]),
            tx_history: VecDeque::from([rate]),
            sample_times: VecDeque::new(),
        }
    }

    /// 40 VLANs, every other one idle, on the Interfaces tab with no sort.
    fn app_with_vlans() -> App {
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        let rows = (0..40)
            .map(|n| iface(format!("vlan{:03}", n), n % 2 == 0))
            .collect();
        app.traffic.publish_for_test(rows);
        app.ui.sort_states.remove(&Tab::Interfaces);
        app.ui.current_tab = Tab::Interfaces;
        app
    }

    fn screen(app: &mut App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(160, 40)).unwrap();
        terminal.draw(|f| draw_frame(f, app)).unwrap();
        let buf = terminal.backend().buffer();
        (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<String>()
                    + "\n"
            })
            .collect()
    }

    /// Issue #66: with more interfaces than rows, the selection scrolled off
    /// the bottom of the table and stayed there.
    #[test]
    fn selection_past_the_first_page_stays_on_screen() {
        let mut app = app_with_vlans();
        app.ui.interface_filter = InterfaceFilter::All;
        app.ui.selected_interface = Some(38);
        let text = screen(&mut app);
        assert!(
            text.contains("▸ vlan038"),
            "selected row not drawn:\n{text}"
        );
        assert!(!text.contains("vlan000"), "table did not scroll:\n{text}");
    }

    /// The cursor is clamped to the filtered rows, not every interface.
    #[test]
    fn cursor_stops_at_the_last_filtered_row() {
        let mut app = app_with_vlans();
        app.ui.interface_filter = InterfaceFilter::Idle;
        app.ui.selected_interface = Some(0);
        scroll_tab(&mut app, 100);
        assert_eq!(app.ui.selected_interface, Some(19));
    }
}

/// The Connections tab reads its rows from one cached view, so what could go
/// wrong is a view that outlives what it was built from. Each change here is
/// made as a user makes it, through the key and mouse handlers where one
/// exists, and each is followed by the same check of what the cursor is on.
#[cfg(test)]
mod conn_view_tests {
    use super::*;
    use crate::testutil::connections::synthetic_connections;
    use crate::ui::connections::{
        compute_window_top, current_view, fresh_view_for_test, selected_connection,
        selected_group_key, table_inner_area, ConnRow, ConnView,
    };
    use crossterm::event::{KeyEvent, MouseEvent};
    use ratatui::{backend::TestBackend, Terminal};

    fn press(app: &mut App, code: KeyCode) {
        assert!(!handle_key(app, KeyEvent::new(code, KeyModifiers::NONE)));
    }

    fn mouse(app: &mut App, kind: MouseEventKind, row: u16) {
        handle_mouse(
            app,
            MouseEvent {
                kind,
                column: 10,
                row,
                modifiers: KeyModifiers::NONE,
            },
        );
    }

    fn app_with(rows: Vec<Connection>) -> App {
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        app.ui.view_mode = ViewMode::Full;
        app.ui.current_tab = Tab::Connections;
        app.ui.connection_collapsed = crate::ui::tree::FoldState::new(false);
        app.ui.show_geo = false;
        // Rows lose their owner and rates 5 s after they were observed, and on
        // a busy machine these tests take longer. Hold the table's age at the
        // moment the rows were made.
        let observed = rows.iter().filter_map(|c| c.evidence.observed_at).min();
        app.connection_collector
            .set_paused_at(true, observed.unwrap_or_else(std::time::Instant::now));
        app.connection_collector.publish_for_test(rows);
        app
    }

    /// Each row of a view, as much of it as two views have to agree on.
    fn listing(view: &ConnView, app: &App) -> Vec<String> {
        view.rows(&app.ui.connection_collapsed)
            .iter()
            .map(|row| match row {
                ConnRow::Parent { group, collapsed } => format!(
                    "{} {collapsed} {} {}",
                    group.key, group.rollup.conns, group.rollup.rx_rate
                ),
                ConnRow::Conn { conn, .. } => {
                    format!(
                        "{} {} {:?}",
                        conn.local_addr, conn.remote_addr, conn.rx_rate
                    )
                }
            })
            .collect()
    }

    /// The cached view lists what a view built from scratch lists, and the
    /// row the cursor is on is the same to the table, the detail strip and
    /// the key handlers.
    fn check(app: &mut App, step: &str) {
        let fresh = fresh_view_for_test(app);
        assert_eq!(
            listing(&current_view(app), app),
            listing(&fresh, app),
            "{step}: the cached view is stale"
        );

        let mut terminal = Terminal::new(TestBackend::new(200, 50)).unwrap();
        terminal.draw(|f| draw_frame(f, app)).unwrap();
        let buffer = terminal.backend().buffer();
        let line = |y: u16| -> String {
            (0..buffer.area.width)
                .map(|x| buffer[(x, y)].symbol())
                .collect()
        };
        let screen: Vec<String> = (0..buffer.area.height).map(line).collect();

        let rows = fresh.rows(&app.ui.connection_collapsed);
        let inner = table_inner_area(buffer.area, rows.len());
        let highlighted = (inner.y + 1..inner.y + inner.height)
            .find(|&y| buffer[(inner.x + 1, y)].bg == app.theme.selection_bg);
        if rows.is_empty() {
            assert_eq!(highlighted, None, "{step}: a highlight on an empty table");
            assert_eq!(selected_connection(app).map(|c| c.local_addr), None);
            assert_eq!(selected_group_key(app), None, "{step}");
            assert!(screen.iter().any(|l| l.contains("No connections match")));
            return;
        }
        let selected = app.ui.scroll.connection_scroll.min(rows.len() - 1);
        let visible = inner.height as usize - 1;
        let top = compute_window_top(selected, rows.len(), visible);
        let y = inner.y + 1 + (selected - top) as u16;
        assert_eq!(
            highlighted,
            Some(y),
            "{step}: the highlight is on another row"
        );
        let drawn = &screen[y as usize];

        match &rows[selected] {
            ConnRow::Parent { group, .. } => {
                assert!(selected_connection(app).is_none(), "{step}");
                assert_eq!(selected_group_key(app).as_ref(), Some(&group.key), "{step}");
                let name = crate::ui::connections::group_name(&group.key);
                assert!(drawn.contains(name), "{step}: {drawn}");
                let title = format!(
                    " detail  {}  {} ",
                    name,
                    crate::ui::widgets::plural(group.rollup.conns, "connection")
                );
                assert!(
                    screen.iter().any(|l| l.contains(&title)),
                    "{step}: no {title}"
                );
            }
            ConnRow::Conn { conn, .. } => {
                let chosen = selected_connection(app).expect("the cursor is on a connection");
                assert_eq!(chosen.local_addr, conn.local_addr, "{step}");
                assert_eq!(chosen.remote_addr, conn.remote_addr, "{step}");
                // Under `group: remote` a child shows only its port, and the
                // parent the host.
                let cell = match app.ui.connection_group {
                    ConnectionGroup::Remote => conn
                        .remote_addr
                        .rsplit_once(':')
                        .map_or(String::new(), |(_, port)| format!(":{port}")),
                    _ => conn.remote_addr.clone(),
                };
                assert!(drawn.contains(&cell), "{step}: {cell} not on {drawn}");
                // Each row has its own local address, so this is one row.
                let flow = format!("{}  →  {}", conn.local_addr, conn.remote_addr);
                assert!(
                    screen.iter().any(|l| l.contains(&flow)),
                    "{step}: the detail strip does not show {flow}"
                );
            }
        }
    }

    #[test]
    fn the_selected_row_is_the_drawn_row_after_every_change() {
        let table = synthetic_connections(400, 3);
        let mut app = app_with(table.clone());
        check(&mut app, "first draw");

        // Every group mode, at the top, in the middle and at the end.
        for _ in 0..3 {
            let mode = app.ui.connection_group.label();
            for scroll in [0, 7, 150, usize::MAX] {
                app.ui.scroll.connection_scroll = scroll;
                check(&mut app, &format!("group {mode}, cursor at {scroll}"));
            }
            press(&mut app, KeyCode::Char('G'));
            app.ui.scroll.connection_scroll = 3;
            check(&mut app, &format!("group after {mode}"));
        }
        assert_eq!(app.ui.connection_group, ConnectionGroup::Process);

        // The state chips.
        app.ui.scroll.connection_scroll = 20;
        for _ in 0..4 {
            press(&mut app, KeyCode::Char('f'));
            app.ui.scroll.connection_scroll = 5;
            let chip = app.ui.connection_state_filter.label();
            check(&mut app, &format!("state filter {chip}"));
        }

        // The text filter, as it is typed and once it is applied.
        press(&mut app, KeyCode::Char('/'));
        for c in "proc-01".chars() {
            press(&mut app, KeyCode::Char(c));
            check(&mut app, &format!("typing {c} of the filter"));
        }
        press(&mut app, KeyCode::Enter);
        check(&mut app, "filter applied");
        app.ui.scroll.connection_scroll = 12;
        check(&mut app, "filter applied, cursor moved");
        app.ui.connection_filter_active = Some("no such process".into());
        check(&mut app, "a filter nothing matches");
        press(&mut app, KeyCode::Esc);
        app.ui.connection_filter_active = None;
        app.ui.connection_filter_text.clear();
        check(&mut app, "filter cleared");

        // The sort picker's order, which shows under `group: none`.
        app.ui.connection_group = ConnectionGroup::None;
        for column in 0..crate::ui::connections::COLUMNS.len() {
            for ascending in [true, false] {
                app.ui
                    .sort_states
                    .insert(Tab::Connections, TabSortState { column, ascending });
                app.ui.scroll.connection_scroll = 11;
                check(&mut app, &format!("sort {column} {ascending}"));
            }
        }

        // Folding, from a header and from a child, one group and all of them.
        app.ui.connection_group = ConnectionGroup::Process;
        app.ui.scroll.connection_scroll = 2;
        check(&mut app, "before a fold");
        press(&mut app, KeyCode::Char(' '));
        check(&mut app, "folded from a child");
        press(&mut app, KeyCode::Char(' '));
        check(&mut app, "unfolded from the header");
        press(&mut app, KeyCode::Char('z'));
        app.ui.scroll.connection_scroll = 4;
        check(&mut app, "folded all");
        press(&mut app, KeyCode::Char('z'));
        check(&mut app, "unfolded all");

        // New snapshots: the rates move rows, a row goes, the table empties.
        app.ui.scroll.connection_scroll = 30;
        let mut next = table.clone();
        for (i, row) in next.iter_mut().enumerate() {
            row.rx_rate = Some((i % 11) as f64 * 1000.0);
        }
        next.rotate_left(13);
        app.connection_collector.publish_for_test(next.clone());
        check(&mut app, "a table with new rates");
        next.truncate(10);
        app.connection_collector.publish_for_test(next);
        check(&mut app, "a shorter table, with the cursor past its end");
        app.connection_collector.publish_for_test(Vec::new());
        check(&mut app, "an empty table");
        app.connection_collector.publish_for_test(table);
        check(&mut app, "the table back");
    }

    #[test]
    fn mouse_clicks_and_scrolling_land_on_the_drawn_rows() {
        let mut app = app_with(synthetic_connections(400, 3));
        for mode in [
            ConnectionGroup::Process,
            ConnectionGroup::Remote,
            ConnectionGroup::None,
        ] {
            app.ui.connection_group = mode;
            app.ui.scroll.connection_scroll = 0;
            check(&mut app, "before scrolling");
            let inner = table_inner_area(
                app.ui.last_area,
                crate::ui::connections::visible_row_count(&app),
            );

            for _ in 0..30 {
                mouse(&mut app, MouseEventKind::ScrollDown, inner.y + 1);
            }
            assert_eq!(app.ui.scroll.connection_scroll, 90);
            check(&mut app, "scrolled down");
            mouse(&mut app, MouseEventKind::ScrollUp, inner.y + 1);
            assert_eq!(app.ui.scroll.connection_scroll, 87);
            check(&mut app, "scrolled up");

            // A click selects the row drawn where it lands: the one in the
            // window the renderer computes, not an offset from the cursor.
            let view = current_view(&app);
            let rows = view.rows(&app.ui.connection_collapsed).len();
            let visible = inner.height as usize - 1;
            let top = compute_window_top(87, rows, visible);
            drop(view);
            mouse(
                &mut app,
                MouseEventKind::Down(MouseButton::Left),
                inner.y + 1 + 3,
            );
            assert_eq!(app.ui.scroll.connection_scroll, top + 3);
            check(&mut app, "clicked a row");
        }

        // A click on a header folds it, and the rows below close up.
        app.ui.connection_group = ConnectionGroup::Process;
        app.ui.scroll.connection_scroll = 0;
        check(&mut app, "at the first header");
        let before = current_view(&app).rows(&app.ui.connection_collapsed).len();
        let inner = table_inner_area(
            app.ui.last_area,
            crate::ui::connections::visible_row_count(&app),
        );
        mouse(
            &mut app,
            MouseEventKind::Down(MouseButton::Left),
            inner.y + 1,
        );
        assert!(current_view(&app).rows(&app.ui.connection_collapsed).len() < before);
        check(&mut app, "clicked a header");
    }

    /// One build per table: a frame's four readers, and the keys and the mouse
    /// between frames, all get the same view until something it was built from
    /// changes. A fold changes which rows are listed, and is not one of those.
    #[test]
    fn the_view_is_rebuilt_only_when_what_it_was_built_from_changes() {
        let table = synthetic_connections(200, 3);
        let mut app = app_with(table.clone());
        let mut terminal = Terminal::new(TestBackend::new(200, 50)).unwrap();
        terminal.draw(|f| draw_frame(f, &mut app)).unwrap();
        let view = current_view(&app);

        terminal.draw(|f| draw_frame(f, &mut app)).unwrap();
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::PageDown);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Char('z'));
        mouse(&mut app, MouseEventKind::ScrollDown, 10);
        selected_connection(&app);
        selected_group_key(&app);
        assert!(
            Arc::ptr_eq(&view, &current_view(&app)),
            "rebuilt with nothing changed"
        );

        fn rebuilds(app: &mut App, step: &str, change: impl FnOnce(&mut App)) {
            let before = current_view(app);
            change(app);
            assert!(!Arc::ptr_eq(&before, &current_view(app)), "{step}");
        }
        rebuilds(&mut app, "group", |app| {
            app.ui.connection_group = ConnectionGroup::Remote;
        });
        rebuilds(&mut app, "state filter", |app| {
            app.ui.connection_state_filter = ConnectionStateFilter::Established;
        });
        rebuilds(&mut app, "applied filter", |app| {
            app.ui.connection_filter_active = Some("proc".into());
        });
        rebuilds(&mut app, "no filter", |app| {
            app.ui.connection_filter_active = None;
        });
        rebuilds(&mut app, "typed filter", |app| {
            app.ui.connection_filter_input = true;
            app.ui.connection_filter_text = "p".into();
        });
        rebuilds(&mut app, "filter typed further", |app| {
            app.ui.connection_filter_text = "pr".into();
        });
        rebuilds(&mut app, "sort", |app| {
            app.ui.sort_states.insert(
                Tab::Connections,
                TabSortState {
                    column: 2,
                    ascending: false,
                },
            );
        });
        rebuilds(&mut app, "publish", |app| {
            app.connection_collector.publish_for_test(table);
        });
    }

    /// The view holds a table alive, which only its own tab has any use for.
    #[test]
    fn another_tab_does_not_keep_the_view() {
        let mut app = app_with(synthetic_connections(50, 3));
        current_view(&app);
        app.observe_connections();
        assert!(safe_lock(&app.caches.conn_view, "test").is_some());

        app.ui.current_tab = Tab::Dashboard;
        app.observe_connections();
        assert!(safe_lock(&app.caches.conn_view, "test").is_none());

        app.ui.current_tab = Tab::Connections;
        current_view(&app);
        app.ui.view_mode = ViewMode::Dense;
        app.observe_connections();
        assert!(safe_lock(&app.caches.conn_view, "test").is_none());
    }
}
