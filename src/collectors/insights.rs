use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::app::{safe_read, safe_write};
use crate::collectors::connections::Connection;
use crate::collectors::health::HealthStatus;
use crate::collectors::packets::{CapturedPacket, ExpertSeverity};

const ANALYSIS_INTERVAL: Duration = Duration::from_secs(15);
const OLLAMA_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct Insight {
    pub timestamp: String,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct NetworkSnapshot {
    pub total_packets: usize,
    pub protocol_counts: HashMap<String, usize>,
    pub top_talkers: Vec<(String, usize)>,
    pub dns_queries: Vec<String>,
    pub dns_resolutions: Vec<(String, String)>,
    pub expert_errors: Vec<String>,
    pub expert_warnings: Vec<String>,
    pub connections_established: usize,
    pub connections_other: usize,
    pub gateway_rtt_ms: Option<f64>,
    pub gateway_loss_pct: Option<f64>,
    pub dns_rtt_ms: Option<f64>,
    pub dns_loss_pct: Option<f64>,
    pub bandwidth_rx: String,
    pub bandwidth_tx: String,
}

impl NetworkSnapshot {
    pub fn build(
        packets: &[CapturedPacket],
        connections: &[Connection],
        health: &HealthStatus,
        rx_rate: &str,
        tx_rate: &str,
    ) -> Self {
        let total_packets = packets.len();

        let mut protocol_counts: HashMap<String, usize> = HashMap::new();
        let mut dst_counts: HashMap<String, usize> = HashMap::new();
        let mut dns_queries: Vec<String> = Vec::new();
        let mut dns_resolutions: HashMap<String, String> = HashMap::new();
        let mut expert_errors: Vec<String> = Vec::new();
        let mut expert_warnings: Vec<String> = Vec::new();

        // Only analyze the last 500 packets for performance
        let recent = if packets.len() > 500 {
            &packets[packets.len() - 500..]
        } else {
            packets
        };

        for pkt in recent {
            *protocol_counts.entry(pkt.protocol.clone()).or_insert(0) += 1;

            if !pkt.dst_ip.is_empty() {
                *dst_counts.entry(pkt.dst_ip.clone()).or_insert(0) += 1;
            }

            // Collect resolved hostnames for IP context
            if dns_resolutions.len() < 50 {
                if let Some(ref host) = pkt.dst_host {
                    dns_resolutions
                        .entry(pkt.dst_ip.clone())
                        .or_insert_with(|| host.clone());
                }
                if let Some(ref host) = pkt.src_host {
                    dns_resolutions
                        .entry(pkt.src_ip.clone())
                        .or_insert_with(|| host.clone());
                }
            }

            if pkt.protocol == "DNS"
                && pkt.info.contains("Standard query")
                && !pkt.info.contains("response")
            {
                if let Some(domain) = pkt.info.split_whitespace().last() {
                    if !dns_queries.contains(&domain.to_string()) && dns_queries.len() < 20 {
                        dns_queries.push(domain.to_string());
                    }
                }
            }

            match pkt.expert {
                ExpertSeverity::Error => {
                    if expert_errors.len() < 10 {
                        expert_errors.push(format!(
                            "{} {} → {} {}",
                            pkt.protocol, pkt.src_ip, pkt.dst_ip, pkt.info
                        ));
                    }
                }
                ExpertSeverity::Warn => {
                    if expert_warnings.len() < 10 {
                        expert_warnings.push(format!(
                            "{} {} → {} {}",
                            pkt.protocol, pkt.src_ip, pkt.dst_ip, pkt.info
                        ));
                    }
                }
                _ => {}
            }
        }

        let mut top_talkers: Vec<(String, usize)> = dst_counts.into_iter().collect();
        top_talkers.sort_by_key(|b| std::cmp::Reverse(b.1));
        top_talkers.truncate(10);

        let connections_established = connections
            .iter()
            .filter(|c| c.state == "ESTABLISHED")
            .count();
        let connections_other = connections.len() - connections_established;

        let dns_resolutions: Vec<(String, String)> = dns_resolutions.into_iter().collect();

        NetworkSnapshot {
            total_packets,
            protocol_counts,
            top_talkers,
            dns_queries,
            dns_resolutions,
            expert_errors,
            expert_warnings,
            connections_established,
            connections_other,
            gateway_rtt_ms: health.gateway_rtt_ms,
            gateway_loss_pct: health.gateway_loss.pct(),
            dns_rtt_ms: health.dns_rtt_ms,
            dns_loss_pct: health.dns_loss.pct(),
            bandwidth_rx: rx_rate.to_string(),
            bandwidth_tx: tx_rate.to_string(),
        }
    }

    fn to_prompt(&self) -> String {
        let mut parts = Vec::new();

        parts.push(format!("Total packets captured: {}", self.total_packets));

        if !self.protocol_counts.is_empty() {
            let mut protos: Vec<_> = self.protocol_counts.iter().collect();
            protos.sort_by(|a, b| b.1.cmp(a.1));
            let proto_str: Vec<String> = protos
                .iter()
                .map(|(k, v)| format!("{}: {}", k, v))
                .collect();
            parts.push(format!("Protocol distribution: {}", proto_str.join(", ")));
        }

        parts.push(format!(
            "Bandwidth: RX {} / TX {}",
            self.bandwidth_rx, self.bandwidth_tx
        ));

        if !self.top_talkers.is_empty() {
            let talkers: Vec<String> = self
                .top_talkers
                .iter()
                .take(5)
                .map(|(ip, count)| format!("{} ({} pkts)", ip, count))
                .collect();
            parts.push(format!("Top destinations: {}", talkers.join(", ")));
        }

        parts.push(format!(
            "Active connections: {} established, {} other",
            self.connections_established, self.connections_other
        ));

        if let Some(gw_rtt) = self.gateway_rtt_ms {
            parts.push(format!(
                "Gateway: {:.1}ms RTT, {} loss",
                gw_rtt,
                self.gateway_loss_pct
                    .map(|p| format!("{p:.0}%"))
                    .unwrap_or_else(|| "unmeasured".into())
            ));
        }
        if let Some(dns_rtt) = self.dns_rtt_ms {
            parts.push(format!(
                "DNS: {:.1}ms RTT, {} loss",
                dns_rtt,
                self.dns_loss_pct
                    .map(|p| format!("{p:.0}%"))
                    .unwrap_or_else(|| "unmeasured".into())
            ));
        }

        if !self.dns_queries.is_empty() {
            parts.push(format!(
                "Recent DNS lookups: {}",
                self.dns_queries.join(", ")
            ));
        }

        if !self.dns_resolutions.is_empty() {
            let mappings: Vec<String> = self
                .dns_resolutions
                .iter()
                .take(30)
                .map(|(ip, host)| format!("{} → {}", ip, host))
                .collect();
            parts.push(format!(
                "DNS resolved addresses:\n  {}",
                mappings.join("\n  ")
            ));
        }

        if !self.expert_errors.is_empty() {
            parts.push(format!(
                "Errors detected:\n  {}",
                self.expert_errors.join("\n  ")
            ));
        }

        if !self.expert_warnings.is_empty() {
            parts.push(format!(
                "Warnings:\n  {}",
                self.expert_warnings.join("\n  ")
            ));
        }

        parts.join("\n")
    }
}

pub struct InsightsCollector {
    /// Insights list, published via the `Arc<RwLock<Arc<…>>>` snapshot
    /// pattern. The analysis thread builds a new `Vec` then swaps it in;
    /// readers (UI) clone the inner `Arc` in O(1).
    insights: Arc<RwLock<Arc<Vec<Insight>>>>,
    /// Background analysis state, published with the same pattern.
    status: Arc<RwLock<Arc<InsightsStatus>>>,
    snapshot_tx: std::sync::mpsc::Sender<NetworkSnapshot>,
    pending_rx: Option<std::sync::mpsc::Receiver<NetworkSnapshot>>,
    pub model: String,
    pub endpoint: String,
}

/// Status of the AI analysis background thread.
///
/// Transitions:
///   Idle → Analyzing      (snapshot submitted and interval elapsed)
///   Analyzing → Available (successful response from model)
///   Analyzing → Error     (model returned an error or request timed out)
///   Analyzing → OllamaUnavailable  (connection refused — Ollama not running)
///   Any → Idle            (collector restarted via settings change)
#[derive(Clone, Debug)]
pub enum InsightsStatus {
    /// No snapshot has been submitted yet, or collector was just started.
    Idle,
    /// Request sent to model; waiting for response.
    Analyzing,
    /// At least one insight is available; next analysis will overwrite.
    Available,
    /// Model returned an error or the HTTP request failed.
    Error(String),
    /// Connection refused — Ollama is not running at the configured endpoint.
    OllamaUnavailable,
}

const SYSTEM_PROMPT: &str = r#"You are a network security and performance analyst embedded in a real-time network monitoring TUI called NetWatch. You receive periodic snapshots of network activity.

Your job is to provide concise, actionable analysis. Focus on:
- Security concerns (unusual destinations, unencrypted sensitive traffic, port scans, suspicious patterns)
- Performance issues (high latency, packet loss, retransmissions, bandwidth hogs)
- Anomalies (unexpected protocols, unusual traffic patterns, DNS issues)
- Connection health (failed connections, RST floods, SYN storms)

Rules:
- Be concise — 3-6 bullet points max
- Lead each bullet with an emoji: 🔴 critical, 🟡 warning, 🟢 healthy, 🔵 info
- Skip obvious/normal observations — only report what's noteworthy
- If everything looks normal, say so briefly
- Never recommend installing other tools — the user is already using NetWatch
- Use plain language, avoid jargon where possible"#;

impl InsightsCollector {
    pub fn new(model: &str, endpoint: &str) -> Self {
        let (tx, rx) = std::sync::mpsc::channel::<NetworkSnapshot>();
        let insights: Arc<RwLock<Arc<Vec<Insight>>>> = Arc::new(RwLock::new(Arc::new(Vec::new())));
        let status: Arc<RwLock<Arc<InsightsStatus>>> =
            Arc::new(RwLock::new(Arc::new(InsightsStatus::Idle)));

        Self {
            insights,
            status,
            snapshot_tx: tx,
            pending_rx: Some(rx),
            model: model.to_string(),
            endpoint: endpoint.to_string(),
        }
    }

    /// Start analysis explicitly. Calling twice never creates a second worker.
    pub fn start(&mut self) -> bool {
        let Some(rx) = self.pending_rx.take() else {
            return false;
        };
        let insights_clone = Arc::clone(&self.insights);
        let status_clone = Arc::clone(&self.status);
        let model_clone = self.model.clone();
        let endpoint_clone = self.endpoint.clone();

        crate::sandbox::worker::spawn("insights", move || {
            analysis_loop(
                rx,
                insights_clone,
                status_clone,
                &model_clone,
                &endpoint_clone,
            );
        });

        true
    }

    pub fn submit_snapshot(&self, snapshot: NetworkSnapshot) {
        if let Err(e) = self.snapshot_tx.send(snapshot) {
            tracing::error!(target: "netwatch::insights", error = %e, "analysis thread is gone; AI insights will not progress");
        }
    }

    /// Cheap snapshot of the latest insights — single atomic refcount bump.
    /// Most recent narrative paragraph, for the Diagnose tab's optional
    /// commentary block. `None` until the model has produced one — the tab
    /// renders its findings either way, because the narrative is commentary
    /// on facts the deterministic engine already established, never a source
    /// of them.
    pub fn latest_narrative(&self) -> Option<String> {
        self.get_insights().last().map(|i| i.text.clone())
    }

    pub fn get_insights(&self) -> Arc<Vec<Insight>> {
        Arc::clone(&safe_read(&self.insights, "insights::get_insights"))
    }

    /// Cheap snapshot of the analysis status.
    pub fn get_status(&self) -> Arc<InsightsStatus> {
        Arc::clone(&safe_read(&self.status, "insights::get_status"))
    }
}

fn analysis_loop(
    rx: std::sync::mpsc::Receiver<NetworkSnapshot>,
    insights: Arc<RwLock<Arc<Vec<Insight>>>>,
    status: Arc<RwLock<Arc<InsightsStatus>>>,
    model: &str,
    endpoint: &str,
) {
    let now = Instant::now();
    let mut last_analysis = now.checked_sub(ANALYSIS_INTERVAL).unwrap_or(now);

    while !crate::sandbox::worker::stopping() {
        // Drain to get the latest snapshot, waiting up to 1s
        let snapshot = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(snap) => {
                // Drain any additional queued snapshots to get the freshest one
                let mut latest = snap;
                while let Ok(newer) = rx.try_recv() {
                    latest = newer;
                }
                Some(latest)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        };

        let snapshot = match snapshot {
            Some(s) => s,
            None => continue,
        };

        // Rate limit
        if last_analysis.elapsed() < ANALYSIS_INTERVAL {
            continue;
        }

        if snapshot.total_packets == 0 {
            continue;
        }

        *safe_write(&status, "insights::analysis::start") = Arc::new(InsightsStatus::Analyzing);

        if crate::sandbox::worker::stopping() {
            break;
        }
        let prompt = snapshot.to_prompt();
        match call_ollama(model, endpoint, &prompt) {
            Ok(response) => {
                let timestamp = jiff::ZonedDateTime::now().strftime("%H:%M:%S").to_string();
                // Build the new insight list off the latest snapshot, then
                // publish — keeps readers off our write path.
                let mut next: Vec<Insight> =
                    (**safe_read(&insights, "insights::analysis::read")).clone();
                next.push(Insight {
                    timestamp,
                    text: clean_insight_text(&response),
                });
                // Keep last 20 insights
                if next.len() > 20 {
                    next.remove(0);
                }
                *safe_write(&insights, "insights::analysis::publish") = Arc::new(next);
                *safe_write(&status, "insights::analysis::available") =
                    Arc::new(InsightsStatus::Available);
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("Connection refused") || msg.contains("connection refused") {
                    *safe_write(&status, "insights::analysis::unavailable") =
                        Arc::new(InsightsStatus::OllamaUnavailable);
                } else {
                    *safe_write(&status, "insights::analysis::error") =
                        Arc::new(InsightsStatus::Error(msg));
                }
            }
        }

        last_analysis = Instant::now();
    }
}

/// Strip markdown formatting that renders as literal noise in a TUI.
/// Removes **bold**, *italic*, `code`, and ## headers; collapses blank lines.
/// Also makes each line safe to draw: the prompt quotes hostnames and SNIs a
/// peer chose, and a model will repeat them, escape sequences included.
fn clean_insight_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_blank = false;

    for line in text.lines() {
        // Strip leading markdown header markers (## Foo -> Foo)
        let line = line.trim_start_matches('#').trim_start();

        // Remove ** bold markers
        let mut line = line.to_string();
        line = line.replace("**", "");
        // Remove backtick code markers
        line = line.replace('`', "");
        // Remove _italic_ but keep underscores mid-word by only stripping standalone _
        // Simple: strip surrounding _ pairs
        while line.starts_with('_') && line.ends_with('_') && line.len() > 2 {
            line = line[1..line.len() - 1].to_string();
        }

        let line = line.trim_end();

        if line.is_empty() {
            if !prev_blank && !out.is_empty() {
                out.push('\n');
            }
            prev_blank = true;
        } else {
            out.push_str(&crate::ui::sanitize::display(line));
            out.push('\n');
            prev_blank = false;
        }
    }

    out.trim().to_string()
}

/// The base URL a configured endpoint resolves to.
///
/// `"local"` is a config convenience, not an address — telling a user "no
/// model answering at local" names the setting rather than the thing that
/// failed, so the UI resolves it the same way the request does.
pub fn resolve_endpoint(endpoint: &str) -> &str {
    if endpoint == "local" || endpoint.is_empty() {
        "http://localhost:11434"
    } else {
        endpoint
    }
}

/// How the panel, Settings and doctor name [`cleartext_off_host`].
pub const CLEARTEXT_OFF_HOST: &str = "cleartext, off-host";

/// The endpoint is plain `http://` on something other than this host, so
/// every request carries DNS names, peer addresses and packet summaries
/// across the network unencrypted. `0.0.0.0` and `::` count as this host,
/// where connecting to them either lands or fails.
///
/// An `http://` endpoint that cannot be read as this host is flagged. The
/// request does not go through this parser: `http://gpu.1:11434` is refused
/// here, for its numeric last label, and `ureq` connects to it all the same.
pub fn cleartext_off_host(endpoint: &str) -> bool {
    use std::net::IpAddr;
    let base = resolve_endpoint(endpoint);
    let Ok(url) = url::Url::parse(base) else {
        return base
            .trim_start()
            .get(..7)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"));
    };
    if url.scheme() != "http" {
        return false;
    }
    let ip = match url.host() {
        Some(url::Host::Domain(name)) => return name.trim_end_matches('.') != "localhost",
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip).to_canonical(),
        // No host, and so no request.
        None => return false,
    };
    !(ip.is_loopback() || ip.is_unspecified())
}

fn call_ollama(
    model: &str,
    endpoint: &str,
    prompt: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let base = resolve_endpoint(endpoint);
    let url = format!("{}/api/chat", base);

    let body = serde_json::json!({
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt}
        ],
        "stream": false,
        "options": {
            "temperature": 0.3,
            "num_predict": 512
        }
    });

    // The shared agent, for its connect and write timeouts and its proxy and
    // redirect settings. Its 10 s limit per read is lifted and the whole call
    // bounded instead, because with `stream: false` the model sends nothing
    // until it has finished, and a slow model takes longer than 10 s.
    let response = crate::http::agent()
        .post(&url)
        .config()
        .timeout_global(Some(OLLAMA_TIMEOUT))
        .timeout_per_read(None)
        .build()
        .header("Content-Type", "application/json")
        .send(body.to_string())?;
    let body_str = crate::http::read_text(response.into_body())?;
    let json: serde_json::Value = serde_json::from_str(&body_str)?;
    let content = json["message"]["content"]
        .as_str()
        .unwrap_or("No response from model")
        .to_string();

    Ok(content)
}

#[cfg(test)]
mod tests {
    #[test]
    fn prepared_analysis_retains_input_until_start_and_starts_only_once() {
        let mut collector = super::InsightsCollector::new("test-model", "http://127.0.0.1:1");
        let snapshot = super::NetworkSnapshot::build(&[], &[], &make_health(), "0", "0");
        collector.submit_snapshot(snapshot);
        assert_eq!(
            collector
                .pending_rx
                .as_ref()
                .unwrap()
                .try_recv()
                .unwrap()
                .total_packets,
            0
        );
        assert!(collector.start());
        assert!(!collector.start());
        assert!(matches!(
            *collector.get_status(),
            super::InsightsStatus::Idle
        ));
    }

    use super::*;

    #[test]
    fn non_loopback_http_is_flagged_cleartext() {
        for off_host in [
            "http://10.0.0.5:11434",
            "http://192.168.1.20",
            "http://ollama.lan:11434",
            "HTTP://OLLAMA.LAN",
            "http://203.0.113.9:11434/",
            "http://[2001:db8::1]:11434",
            // Not the loopback name, however close.
            "http://localhost.evil.example",
            "http://notlocalhost",
            // `url` refuses these and `ureq` still connects, or might: an
            // http:// that cannot be read as this host gets the warning.
            "http://gpu.1:11434",
            "HTTP://GPU.1",
            " http://gpu.1:11434",
            "http://[not-an-address]:11434",
        ] {
            assert!(cleartext_off_host(off_host), "{off_host}");
        }
        for fine in [
            "local",
            "",
            "http://localhost:11434",
            "http://LOCALHOST:11434",
            "http://localhost.:11434",
            "http://127.0.0.1:11434",
            "http://127.1:11434",
            "http://127.8.8.8",
            "http://[::1]:11434",
            "http://[::ffff:127.0.0.1]:11434",
            "http://0.0.0.0:11434",
            "http://[::]:11434",
            "https://ollama.example.com",
            "https://10.0.0.5:11434",
            "https://gpu.1:11434",
            // Requests to these fail before anything is sent.
            "ollama.lan:11434",
            "10.0.0.5:11434",
            "not a url",
        ] {
            assert!(!cleartext_off_host(fine), "{fine}");
        }
    }
    use crate::collectors::connections::Connection;
    use crate::collectors::health::HealthStatus;
    use crate::collectors::packets::{CapturedPacket, ExpertSeverity};
    use std::collections::VecDeque;

    fn make_health() -> HealthStatus {
        HealthStatus {
            completed: Default::default(),
            gateway_rtt_ms: Some(5.0),
            gateway_loss: crate::collectors::health::Loss::Measured(0.0),
            dns_rtt_ms: Some(10.0),
            dns_loss: crate::collectors::health::Loss::Measured(0.0),
            internet_rtt_ms: Some(12.0),
            internet_loss: crate::collectors::health::Loss::Measured(0.0),
            internet_fallback_loss: None,
            gateway_rtt_history: VecDeque::new(),
            dns_rtt_history: VecDeque::new(),
            internet_rtt_history: VecDeque::new(),
            dns_rtt_window: None,
            dns_window_fill: Default::default(),
            dns_probe_history: VecDeque::new(),
            dns_cross: None,
            dns_cross_history: VecDeque::new(),
            dns_reference_rtt_history: VecDeque::new(),
            nat: None,
        }
    }

    fn make_packet(
        proto: &str,
        src: &str,
        dst: &str,
        info: &str,
        expert: ExpertSeverity,
    ) -> CapturedPacket {
        CapturedPacket {
            capture: None,
            annotation: None,
            id: 1,
            timestamp: "00:00:00.000".into(),
            src_ip: src.into(),
            dst_ip: dst.into(),
            src_host: None,
            dst_host: None,
            protocol: proto.into(),
            length: 100,
            src_port: None,
            dst_port: None,
            info: info.into(),
            details: vec![],
            payload_text: String::new(),
            raw_bytes: vec![],
            stream_index: None,
            tcp_flags: None,
            tcp_seq: None,
            expert,
            timestamp_ns: 0,
            app_protocol: None,
            decrypted_plaintext: None,
        }
    }

    fn make_conn(state: &str) -> Connection {
        Connection {
            protocol: "TCP".into(),
            local_addr: "127.0.0.1:1234".into(),
            remote_addr: "8.8.8.8:443".into(),
            state: state.into(),
            pid: None,
            process_name: None,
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

    #[test]
    fn empty_snapshot() {
        let snap = NetworkSnapshot::build(&[], &[], &make_health(), "0 B/s", "0 B/s");
        assert_eq!(snap.total_packets, 0);
        assert!(snap.protocol_counts.is_empty());
        assert!(snap.top_talkers.is_empty());
        assert!(snap.dns_queries.is_empty());
        assert!(snap.expert_errors.is_empty());
        assert!(snap.expert_warnings.is_empty());
        assert_eq!(snap.connections_established, 0);
        assert_eq!(snap.connections_other, 0);
    }

    #[test]
    fn protocol_counting() {
        let packets: Vec<CapturedPacket> = (0..3)
            .map(|_| make_packet("TCP", "10.0.0.1", "10.0.0.2", "", ExpertSeverity::Chat))
            .chain(
                (0..2).map(|_| make_packet("DNS", "10.0.0.1", "8.8.8.8", "", ExpertSeverity::Chat)),
            )
            .collect();

        let snap = NetworkSnapshot::build(&packets, &[], &make_health(), "0 B/s", "0 B/s");
        assert_eq!(snap.protocol_counts.get("TCP"), Some(&3));
        assert_eq!(snap.protocol_counts.get("DNS"), Some(&2));
        assert_eq!(snap.total_packets, 5);
    }

    #[test]
    fn top_talkers_sorted_and_truncated() {
        // Create 12 distinct destinations with varying counts
        let mut packets = Vec::new();
        for i in 0..12 {
            let dst = format!("10.0.0.{}", i);
            let count = (i + 1) as usize; // 1, 2, 3, ... 12
            for _ in 0..count {
                packets.push(make_packet(
                    "TCP",
                    "192.168.1.1",
                    &dst,
                    "",
                    ExpertSeverity::Chat,
                ));
            }
        }

        let snap = NetworkSnapshot::build(&packets, &[], &make_health(), "0 B/s", "0 B/s");
        assert_eq!(snap.top_talkers.len(), 10);
        // First entry should be the highest count destination
        assert_eq!(snap.top_talkers[0].1, 12);
        // Verify sorted descending
        for w in snap.top_talkers.windows(2) {
            assert!(w[0].1 >= w[1].1);
        }
    }

    #[test]
    fn dns_queries_extracted() {
        let packets = vec![
            make_packet(
                "DNS",
                "10.0.0.1",
                "8.8.8.8",
                "Standard query A example.com",
                ExpertSeverity::Chat,
            ),
            make_packet(
                "DNS",
                "10.0.0.1",
                "8.8.8.8",
                "Standard query A test.org",
                ExpertSeverity::Chat,
            ),
            // Response should NOT be included
            make_packet(
                "DNS",
                "8.8.8.8",
                "10.0.0.1",
                "Standard query response A example.com 1.2.3.4",
                ExpertSeverity::Note,
            ),
        ];

        let snap = NetworkSnapshot::build(&packets, &[], &make_health(), "0 B/s", "0 B/s");
        assert_eq!(snap.dns_queries.len(), 2);
        assert!(snap.dns_queries.contains(&"example.com".to_string()));
        assert!(snap.dns_queries.contains(&"test.org".to_string()));
    }

    #[test]
    fn expert_errors_and_warnings() {
        let packets = vec![
            make_packet("TCP", "10.0.0.1", "10.0.0.2", "RST", ExpertSeverity::Error),
            make_packet(
                "TCP",
                "10.0.0.1",
                "10.0.0.3",
                "Zero window",
                ExpertSeverity::Warn,
            ),
            make_packet(
                "TCP",
                "10.0.0.1",
                "10.0.0.4",
                "normal",
                ExpertSeverity::Chat,
            ),
        ];

        let snap = NetworkSnapshot::build(&packets, &[], &make_health(), "0 B/s", "0 B/s");
        assert_eq!(snap.expert_errors.len(), 1);
        assert!(snap.expert_errors[0].contains("RST"));
        assert_eq!(snap.expert_warnings.len(), 1);
        assert!(snap.expert_warnings[0].contains("Zero window"));
    }

    #[test]
    fn connection_counting() {
        let conns = vec![
            make_conn("ESTABLISHED"),
            make_conn("ESTABLISHED"),
            make_conn("TIME_WAIT"),
            make_conn("CLOSE_WAIT"),
        ];

        let snap = NetworkSnapshot::build(&[], &conns, &make_health(), "0 B/s", "0 B/s");
        assert_eq!(snap.connections_established, 2);
        assert_eq!(snap.connections_other, 2);
    }

    #[test]
    fn to_prompt_contains_key_metrics() {
        let packets = vec![make_packet(
            "TCP",
            "10.0.0.1",
            "10.0.0.2",
            "data",
            ExpertSeverity::Chat,
        )];
        let conns = vec![make_conn("ESTABLISHED")];
        let snap = NetworkSnapshot::build(&packets, &conns, &make_health(), "1.5 MB/s", "200 KB/s");
        let prompt = snap.to_prompt();

        assert!(prompt.contains("Total packets captured: 1"));
        assert!(prompt.contains("TCP: 1"));
        assert!(prompt.contains("RX 1.5 MB/s"));
        assert!(prompt.contains("TX 200 KB/s"));
        assert!(prompt.contains("1 established"));
        assert!(prompt.contains("Gateway: 5.0ms RTT"));
        assert!(prompt.contains("DNS: 10.0ms RTT"));
    }

    #[test]
    fn large_dataset_only_last_500() {
        let packets: Vec<CapturedPacket> = (0..600)
            .map(|i| {
                if i < 500 {
                    make_packet("OLD", "10.0.0.1", "10.0.0.2", "", ExpertSeverity::Chat)
                } else {
                    make_packet("NEW", "10.0.0.1", "10.0.0.3", "", ExpertSeverity::Chat)
                }
            })
            .collect();

        let snap = NetworkSnapshot::build(&packets, &[], &make_health(), "0 B/s", "0 B/s");
        // total_packets reflects the full slice length
        assert_eq!(snap.total_packets, 600);
        // protocol_counts only reflect the last 500 (indices 100..600)
        assert_eq!(snap.protocol_counts.get("OLD").copied().unwrap_or(0), 400);
        assert_eq!(snap.protocol_counts.get("NEW").copied().unwrap_or(0), 100);
    }

    #[test]
    fn insight_text_control_characters_are_replaced() {
        let reply = "## Summary\n\nTraffic to **evil\x1b]52;c;AAAA\x07.example**\u{202E}.\n";
        assert_eq!(
            clean_insight_text(reply),
            "Summary\n\nTraffic to evil·]52;c;AAAA·.example·."
        );
    }

    /// A stand-in Ollama that answers one request with `reply` and hands back
    /// the request it received.
    fn ollama_once(reply: &'static str) -> (String, std::thread::JoinHandle<String>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            // The head, then as much body as Content-Length says.
            let body_len = loop {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "request ended early");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    break end + 4 + len;
                }
            };
            while buf.len() < body_len {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "body ended early");
                buf.extend_from_slice(&chunk[..n]);
            }
            stream.write_all(reply.as_bytes()).unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        });
        (endpoint, server)
    }

    #[test]
    fn the_model_reply_is_read_from_a_json_post() {
        let (endpoint, server) = ollama_once(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\
             Connection: close\r\n\r\n{\"message\":{\"content\":\"all quiet here\"}}",
        );
        assert_eq!(
            call_ollama("test-model", &endpoint, "how is it").unwrap(),
            "all quiet here"
        );
        let request = server.join().unwrap();
        assert!(
            request.starts_with("POST /api/chat HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request
                .to_ascii_lowercase()
                .contains("content-type: application/json\r\n"),
            "{request}"
        );
        let body = &request[request.find("\r\n\r\n").unwrap() + 4..];
        assert!(!body.contains('\n'), "a compact body: {body}");
        let sent: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(sent["model"], "test-model");
        assert_eq!(sent["stream"], false);
        assert_eq!(sent["messages"][1]["content"], "how is it");
    }

    #[test]
    fn an_ollama_error_status_is_an_error() {
        let (endpoint, server) =
            ollama_once("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert!(call_ollama("missing-model", &endpoint, "hello").is_err());
        server.join().unwrap();
    }
}
