use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::app::App;
use crate::collectors::geo::is_private_ip;
use crate::collectors::traceroute::{TracerouteHop, TracerouteResult, TracerouteStatus};
use crate::theme::Theme;
use crate::ui::text::{truncate_end, width};
use crate::ui::widgets::{self, Panel};
use ratatui::{prelude::*, widgets::Paragraph};

// ── bands ───────────────────────────────────────────────────

/// Rows the lists under the path always keep: a border each side, the header
/// and a few hosts.
const LISTS_MIN_H: u16 = 8;
/// The boxes along the top of the path panel, and the blank row under them.
const CHAIN_H: u16 = 6;
const CHAIN_MIN_W: u16 = 82;
/// Narrowest tab with the LAN and selected-host column beside the remotes.
const SIDE_MIN_W: u16 = 100;
/// Rows of the selected panel's facts, with its borders.
const FACTS_H: u16 = 7;

/// Where everything goes. The renderer and the click handler share it.
struct Bands {
    header: Rect,
    path: Rect,
    chain: bool,
    remotes: Rect,
    lan: Rect,
    selected: Rect,
    footer: Rect,
}

fn bands(area: Rect, path_rows: u16, lan_peers: usize) -> Bands {
    let frame = widgets::frame_layout(area);
    let body = frame.content;
    let flat = path_rows + 2;
    let chain = body.width >= CHAIN_MIN_W && body.height >= flat + CHAIN_H + LISTS_MIN_H + 2;
    let want = flat + if chain { CHAIN_H } else { 0 };
    let path_h = want.min(body.height.saturating_sub(LISTS_MIN_H)).max(
        // Too short for both: the path, which the lists on other tabs do not
        // show.
        body.height.min(4),
    );
    let (path, lists) = widgets::take_top(body, path_h);
    let mut b = Bands {
        header: frame.header,
        path,
        chain,
        remotes: lists,
        lan: Rect::default(),
        selected: Rect::default(),
        footer: frame.footer,
    };
    if lists.width >= SIDE_MIN_W {
        let side_w = (lists.width / 3).clamp(40, 60);
        b.remotes.width = lists.width - side_w;
        let side = Rect {
            x: lists.x + b.remotes.width,
            width: side_w,
            ..lists
        };
        // Every host selected here is one the lists can show, so the lists
        // get their rows before the facts about one of them do.
        let lan_h = if lan_peers == 0 {
            0
        } else {
            (lan_peers as u16)
                .saturating_add(3)
                .min((side.height / 2).max(5))
                .min(side.height)
        };
        (b.lan, b.selected) = widgets::take_top(side, lan_h);
        if b.selected.height < FACTS_H {
            b.lan = side;
            b.selected = Rect::default();
            if lan_peers == 0 {
                b.lan = Rect::default();
                b.remotes.width = lists.width;
            }
        }
    }
    b
}

pub fn render(f: &mut Frame, app: &App, area: Rect) {
    let peers = build_peers(app);
    let trace = crate::app::safe_lock(&app.traceroute_runner.result, "topology::render").clone();
    let path = Path::of(app, trace);
    let b = bands(area, path.rows(), peers.lan.len());

    widgets::render_header(f, app, b.header);
    render_path(f, app, &path, b.path, b.chain);
    render_lists(f, app, &peers, &b);
    render_footer(f, app, b.footer);
}

/// Select the peer under a click at `col`, `row`.
pub(crate) fn click(app: &mut App, area: Rect, col: u16, row: u16) {
    let peers = build_peers(app);
    let trace = crate::app::safe_lock(&app.traceroute_runner.result, "topology::click").clone();
    let b = bands(area, Path::of(app, trace).rows(), peers.lan.len());
    let selected = peers.selected(app);
    for (rect, first, len) in peers.lists(&b) {
        if !rect.contains(Position::new(col, row)) {
            continue;
        }
        // The border and the column header.
        let Some(line) = row.checked_sub(rect.y + 2).map(usize::from) else {
            return;
        };
        let visible = usize::from(rect.height.saturating_sub(3));
        let at = selected.checked_sub(first).filter(|&i| i < len);
        let index = crate::ui::processes::window_top(at.unwrap_or(0), len, visible) + line;
        if line < visible && index < len {
            app.ui.scroll.topology_scroll = first + index;
        }
    }
}

// ── peers ───────────────────────────────────────────────────

struct Peer {
    ip: String,
    /// The reverse-DNS name, where one is known.
    name: Option<String>,
    process: Option<String>,
    conns: usize,
    established: usize,
    /// A state to show when nothing is established.
    state: String,
    rtt_ms: Option<f64>,
}

impl Peer {
    fn label(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.ip)
    }

    fn state(&self) -> String {
        widgets::state_label(if self.established > 0 {
            "ESTABLISHED"
        } else {
            &self.state
        })
    }
}

/// The hosts this machine has connections to, in the order the cursor steps
/// through them: remotes, then LAN peers.
struct Peers {
    remote: Vec<Peer>,
    lan: Vec<Peer>,
}

impl Peers {
    fn len(&self) -> usize {
        self.remote.len() + self.lan.len()
    }

    fn get(&self, i: usize) -> Option<&Peer> {
        self.remote.iter().chain(&self.lan).nth(i)
    }

    /// The cursor, kept on a row that exists as the list shrinks.
    fn selected(&self, app: &App) -> usize {
        app.ui
            .scroll
            .topology_scroll
            .min(self.len().saturating_sub(1))
    }

    /// Each list on screen: its panel, the cursor index of its first row, and
    /// its length. With no side column the one list holds every peer.
    fn lists(&self, b: &Bands) -> Vec<(Rect, usize, usize)> {
        if b.lan.is_empty() {
            vec![(b.remotes, 0, self.len())]
        } else {
            vec![
                (b.remotes, 0, self.remote.len()),
                (b.lan, self.remote.len(), self.lan.len()),
            ]
        }
    }
}

/// The addresses the cursor steps through, in its order.
pub(crate) fn selectable_peers(app: &App) -> Vec<String> {
    let peers = build_peers(app);
    peers
        .remote
        .into_iter()
        .chain(peers.lan)
        .map(|p| p.ip)
        .collect()
}

/// The peer `Enter` and `T` act on. From the same build as the lists, so it
/// cannot name a host other than the highlighted one, as a separate copy of
/// the partition and sort once did.
pub(crate) fn selected_peer(app: &App) -> Option<String> {
    let peers = build_peers(app);
    peers.get(peers.selected(app)).map(|p| p.ip.clone())
}

fn build_peers(app: &App) -> Peers {
    let mut found: HashMap<&str, Peer> = HashMap::new();
    let conns = app.connection_collector.connections();
    for conn in conns.iter() {
        let Some(ip) = crate::app::addr_parts(&conn.remote_addr).0 else {
            continue;
        };
        let peer = found.entry(ip).or_insert_with(|| Peer {
            ip: ip.to_string(),
            name: None,
            process: None,
            conns: 0,
            established: 0,
            state: conn.state.clone(),
            rtt_ms: None,
        });
        peer.conns += 1;
        if conn.state == "ESTABLISHED" {
            peer.established += 1;
        }
        if peer.process.is_none() {
            peer.process = conn.process_name.clone();
        }
        if let Some(us) = conn.handshake_rtt_us {
            let ms = us / 1000.0;
            peer.rtt_ms = Some(peer.rtt_ms.map_or(ms, |prev| prev.min(ms)));
        }
    }
    // A wildcard is where a listener waits, not a host it talks to, and
    // loopback is this machine: `0.0.0.0`, `localhost` and the resolver stub at
    // 127.0.0.53 were listed as LAN peers.
    found.retain(|ip, _| {
        *ip != "*"
            && !ip
                .parse::<std::net::IpAddr>()
                // `::ffff:127.0.0.1` is loopback too.
                .is_ok_and(|addr| {
                    let addr = addr.to_canonical();
                    addr.is_unspecified() || addr.is_loopback()
                })
    });
    let (mut lan, mut remote): (Vec<Peer>, Vec<Peer>) = found
        .into_values()
        .map(|mut p| {
            p.name = app
                .packet_collector
                .dns_cache
                .lookup(&p.ip)
                .filter(|name| *name != p.ip);
            p
        })
        .partition(|p| is_private_ip(p.ip.strip_prefix("::ffff:").unwrap_or(&p.ip)));
    for list in [&mut lan, &mut remote] {
        list.sort_by(|a, b| {
            (b.established > 0)
                .cmp(&(a.established > 0))
                .then_with(|| b.conns.cmp(&a.conns))
                .then_with(|| a.label().cmp(b.label()))
                .then_with(|| a.ip.cmp(&b.ip))
        });
    }
    Peers { remote, lan }
}

// ── the path ────────────────────────────────────────────────

/// What a trace measured at one hop. The chain, the table and the sentence
/// all read these, so a hop has one round trip on screen.
#[derive(Clone, Debug, PartialEq)]
struct HopStat {
    number: u8,
    ip: Option<String>,
    host: Option<String>,
    rtt: Option<f64>,
    jitter: Option<f64>,
    loss_pct: f64,
    /// It dropped probes that a hop behind it answered. A router that
    /// rate-limits replies to itself is not losing traffic: packets plainly
    /// got through it.
    quiet: bool,
}

fn hop_stats(hops: &[TracerouteHop]) -> Vec<HopStat> {
    let clean = |h: &TracerouteHop| !h.rtt_ms.is_empty() && h.rtt_ms.iter().all(|r| r.is_some());
    hops.iter()
        .enumerate()
        .map(|(i, hop)| {
            let replies: Vec<f64> = hop.rtt_ms.iter().flatten().copied().collect();
            let n = replies.len() as f64;
            let mean = (n > 0.0).then(|| replies.iter().sum::<f64>() / n);
            let loss_pct = if hop.rtt_ms.is_empty() {
                100.0
            } else {
                (1.0 - n / hop.rtt_ms.len() as f64) * 100.0
            };
            HopStat {
                number: hop.hop_number,
                ip: hop.ip.clone(),
                host: hop.host.clone(),
                rtt: mean,
                jitter: mean
                    .filter(|_| n >= 2.0)
                    .map(|m| (replies.iter().map(|v| (v - m).powi(2)).sum::<f64>() / n).sqrt()),
                loss_pct,
                quiet: loss_pct > 0.0 && hops[i + 1..].iter().any(clean),
            }
        })
        .collect()
}

/// Which stretch of the round trip each hop accounts for: where the one
/// before it ended, and where it ends. A hop that answers faster than one
/// nearer to us adds nothing.
fn stretches(hops: &[HopStat]) -> Vec<Option<(f64, f64)>> {
    let mut so_far = 0.0f64;
    hops.iter()
        .map(|h| {
            let end = h.rtt?.max(so_far);
            let start = std::mem::replace(&mut so_far, end);
            Some((start, end))
        })
        .collect()
}

/// The hop that adds the most, when it adds at least half.
fn widest(stretches: &[Option<(f64, f64)>]) -> Option<(usize, f64)> {
    let total = stretches.iter().flatten().last()?.1;
    let (i, wide) = stretches
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.map(|(a, b)| (i, b - a)))
        .max_by(|a, b| a.1.total_cmp(&b.1))?;
    (total > 0.0 && wide / total >= 0.5).then_some((i, wide / total))
}

struct Path {
    target: String,
    status: TracerouteStatus,
    traced: Option<Instant>,
    hops: Vec<HopStat>,
    /// The target's place in `hops`, when it answered.
    arrived: Option<usize>,
    gateway: Option<String>,
}

impl Path {
    fn of(app: &App, trace: TracerouteResult) -> Self {
        let hops = hop_stats(&trace.hops);
        let arrived = hops.len().checked_sub(1).filter(|&i| {
            hops[i].rtt.is_some()
                && (trace.reached == Some(true)
                    || hops[i].ip.as_deref() == Some(trace.target.as_str()))
        });
        Self {
            target: trace.target,
            status: trace.status,
            traced: trace.completed,
            hops,
            arrived,
            gateway: app.config_collector.config.gateway.clone(),
        }
    }

    /// Rows inside the panel under the chain: the table, a blank, a sentence
    /// and the state of the connection.
    fn rows(&self) -> u16 {
        let table = (self.hops.len() as u16).max(1) + 1;
        table + 1 + u16::from(self.sentence().is_some()) + 1
    }

    /// The first hop past the router and any others on this network.
    fn off_site(&self) -> Option<usize> {
        self.hops
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, h)| h.ip.as_deref().is_some_and(|ip| !is_private_ip(ip)))
            .map(|(i, _)| i)
            .filter(|&i| Some(i) != self.arrived)
    }

    fn role(&self, i: usize) -> Option<&'static str> {
        let h = &self.hops[i];
        if self.arrived == Some(i) {
            Some("target")
        } else if i == 0 || (h.ip.is_some() && h.ip == self.gateway) {
            Some("router")
        } else if self.off_site() == Some(i) {
            Some("isp gateway")
        } else {
            None
        }
    }

    /// The conclusion in words, or nothing when the trace supports none.
    fn sentence(&self) -> Option<String> {
        if self.status != TracerouteStatus::Done || self.hops.is_empty() {
            return None;
        }
        if self.arrived.is_none() {
            let last = self.hops.iter().rev().find(|h| h.rtt.is_some());
            return Some(match last {
                Some(h) => format!(
                    "{} did not answer. The last reply was from hop {}.",
                    self.target, h.number
                ),
                None => format!("No hop towards {} answered.", self.target),
            });
        }
        let stretches = stretches(&self.hops);
        let (i, share) = widest(&stretches).filter(|_| self.hops.len() > 1)?;
        let name = |i: usize| match self.role(i) {
            Some("target") => self.target.clone(),
            Some(role) => format!("the {role}"),
            None => format!("hop {}", self.hops[i].number),
        };
        let from = (0..i)
            .rev()
            .find(|&j| stretches[j].is_some())
            .map_or_else(|| "this machine".to_string(), name);
        Some(format!(
            "{:.0}% of the round trip is between {from} and {}.",
            share * 100.0,
            name(i)
        ))
    }
}

fn ms(v: f64) -> String {
    if v < 100.0 {
        format!("{v:.1} ms")
    } else {
        format!("{v:.0} ms")
    }
}

fn render_path(f: &mut Frame, app: &App, path: &Path, area: Rect, chain: bool) {
    let t = &app.theme;
    let meta = match &path.status {
        TracerouteStatus::Idle => vec![
            Span::styled("T", Style::default().fg(t.key_hint).bold()),
            Span::styled(
                " trace the selected host",
                Style::default().fg(t.text_muted),
            ),
        ],
        TracerouteStatus::Running => vec![Span::raw("tracing…")],
        TracerouteStatus::Error(_) => vec![Span::styled(
            "trace failed",
            Style::default().fg(t.status_error),
        )],
        TracerouteStatus::Done => {
            let hops = widgets::plural(path.hops.len(), "hop");
            vec![Span::raw(match path.traced {
                Some(at) => format!("{hops} · traced {} ago", age(at.elapsed())),
                None => hops,
            })]
        }
    };
    let mut title = vec![Span::raw("path")];
    if !path.target.is_empty() {
        title.push(Span::styled(
            format!(" this machine → {}", path.target),
            Style::default().fg(t.text_muted),
        ));
    }
    let inner = Panel::styled(title).meta_styled(meta).render(f, t, area);
    let mut inner = Rect {
        x: inner.x + 1,
        width: inner.width.saturating_sub(2),
        ..inner
    };
    if inner.is_empty() {
        return;
    }
    if chain {
        let (boxes, rest) = widgets::take_top(inner, CHAIN_H);
        render_chain(f, app, path, boxes);
        inner = rest;
    }

    // The connection's state is the last row, and the sentence sits over it.
    let line = |f: &mut Frame, up: u16, line: Line<'static>| {
        if inner.height > up {
            let y = inner.bottom() - 1 - up;
            f.render_widget(
                Paragraph::new(line),
                Rect {
                    y,
                    height: 1,
                    ..inner
                },
            );
        }
    };
    line(f, 0, connection_line(app));
    let mut below = 1;
    if let Some(sentence) = path.sentence().filter(|_| inner.height >= 4) {
        let style = Style::default().fg(t.text_secondary);
        line(f, 1, Line::from(Span::styled(sentence, style)));
        below = 2;
    }
    let table = Rect {
        height: inner.height.saturating_sub(below),
        ..inner
    };
    render_hops(f, app, path, table);
}

/// Whether the connection is up, for how long, and since when.
fn connection_line(app: &App) -> Line<'static> {
    let t = &app.theme;
    let (state, headline, detail) = connection_text(
        app.uptime.connection(),
        app.health_prober.third_party_probes(),
        jiff::ZonedDateTime::now(),
    );
    let dot = match state {
        ConnState::Up => t.status_good,
        ConnState::Down => t.status_error,
        ConnState::Unknown => t.text_muted,
    };
    Line::from(vec![
        Span::styled("● ", Style::default().fg(dot)),
        Span::styled(
            format!("connection {headline}"),
            Style::default().fg(t.text_primary),
        ),
        Span::styled(format!("  {detail}"), Style::default().fg(t.text_muted)),
    ])
}

struct Node {
    title: &'static str,
    lines: [String; 3],
    /// Its hop, for the distance to the next box.
    hop: Option<usize>,
    down: bool,
}

/// This machine, the router, the first hop off site and the target, with the
/// time each stretch adds.
fn render_chain(f: &mut Frame, app: &App, path: &Path, area: Rect) {
    const BOX_MIN: u16 = 19;
    const BOX_MAX: u16 = 26;
    const GAP_MIN: u16 = 10;
    let t = &app.theme;
    let iface = app
        .interface_info
        .iter()
        .find(|i| i.is_up && i.ipv4.is_some() && i.name != "lo0" && i.name != "lo");
    let dash = || "—".to_string();
    let mut nodes = vec![Node {
        title: "this machine",
        lines: [
            app.config_collector.config.hostname.clone(),
            iface.and_then(|i| i.ipv4.clone()).unwrap_or_else(dash),
            iface.map_or_else(dash, |i| i.name.clone()),
        ],
        hop: None,
        down: false,
    }];
    let hop_node = |i: usize, title: &'static str| {
        let h = &path.hops[i];
        Node {
            title,
            lines: [
                h.ip.clone().unwrap_or_else(|| "no reply".into()),
                match h.rtt {
                    Some(rtt) => format!("hop {} · {}", h.number, ms(rtt)),
                    None => format!("hop {}", h.number),
                },
                h.host
                    .clone()
                    .filter(|n| h.ip.as_ref() != Some(n))
                    .unwrap_or_default(),
            ],
            hop: Some(i),
            down: false,
        }
    };
    let gateway_down = matches!(
        app.uptime.connection(),
        crate::uptime::Connection::Down {
            hop: crate::uptime::Hop::Gateway,
            ..
        }
    );
    if !path.hops.is_empty() && path.arrived != Some(0) {
        let mut router = hop_node(0, "router");
        if path.hops[0].ip.is_none() {
            // It answers its own address, and not the trace.
            router.lines[0] = path.gateway.clone().unwrap_or_else(|| "no reply".into());
        }
        nodes.push(router);
    } else if path.hops.is_empty() {
        // Nothing traced: the router is still probed.
        nodes.push(Node {
            title: "router",
            lines: [
                path.gateway.clone().unwrap_or_else(dash),
                app.health_prober
                    .status()
                    .gateway_rtt_ms
                    .map_or_else(dash, ms),
                String::new(),
            ],
            hop: None,
            down: false,
        });
    }
    if gateway_down {
        if let Some(router) = nodes.get_mut(1).filter(|n| n.title == "router") {
            router.lines[1] = "down".into();
            router.down = true;
        }
    }
    let room_for_isp = area.width >= 4 * BOX_MIN + 3 * GAP_MIN;
    if let Some(i) = path.off_site().filter(|_| room_for_isp) {
        nodes.push(hop_node(i, "isp gateway"));
    }
    if let Some(i) = path.arrived {
        nodes.push(hop_node(i, "target"));
    } else if !path.hops.is_empty() {
        nodes.push(Node {
            title: "target",
            lines: [path.target.clone(), "no reply".into(), String::new()],
            hop: None,
            down: false,
        });
    }

    let n = nodes.len() as u16;
    let box_w = ((area.width.saturating_sub(GAP_MIN * (n - 1))) / n).min(BOX_MAX);
    if box_w < BOX_MIN {
        return;
    }
    // Capped, so that two boxes do not sit at opposite ends of the screen.
    let gap = ((area.width - box_w * n) / (n - 1)).min(24);
    let stretches = stretches(&path.hops);
    let mut x = area.x;
    let mut before: Option<&Node> = None;
    for node in &nodes {
        if let Some(prev) = before {
            let wire = Rect::new(x, area.y, gap, 5);
            render_wire(f, t, path, &stretches, prev, node, wire);
            x += gap;
        }
        let rect = Rect::new(x, area.y, box_w, 5);
        let mut panel = Panel::styled(vec![Span::styled(
            node.title,
            Style::default().fg(t.text_muted),
        )]);
        if node.down {
            panel = panel.border(t.status_error);
        }
        let inner = panel.render(f, t, rect);
        let room = usize::from(inner.width.saturating_sub(2));
        let lines: Vec<Line> = node
            .lines
            .iter()
            .enumerate()
            .map(|(i, text)| {
                let style = match i {
                    0 => Style::default().fg(t.text_primary).bold(),
                    1 if node.down => Style::default().fg(t.status_error),
                    _ => Style::default().fg(t.text_muted),
                };
                Line::from(Span::styled(
                    format!(" {}", truncate_end(text, room)),
                    style,
                ))
            })
            .collect();
        f.render_widget(Paragraph::new(lines), inner);
        x += box_w;
        before = Some(node);
    }
}

/// The line between two boxes: what the stretch adds over it, and how many
/// hops it passes under it.
fn render_wire(
    f: &mut Frame,
    t: &Theme,
    path: &Path,
    stretches: &[Option<(f64, f64)>],
    from: &Node,
    to: &Node,
    area: Rect,
) {
    let row = |f: &mut Frame, dy: u16, text: String, color: Color| {
        f.render_widget(
            Paragraph::new(Span::styled(text, Style::default().fg(color)))
                .alignment(Alignment::Center),
            Rect {
                y: area.y + dy,
                height: 1,
                ..area
            },
        );
    };
    let end = |n: &Node| n.hop.and_then(|i| stretches[i]).map(|s| s.1);
    // From a router that kept quiet there is no telling which side of it the
    // time went.
    let start = if from.title == "this machine" {
        Some(0.0)
    } else {
        end(from)
    };
    if let (Some(a), Some(b)) = (start, end(to)) {
        row(f, 1, format!("+{}", ms(b - a)), t.text_primary);
    }
    let open = to.title == "target" && path.arrived.is_none();
    let glyph = if open { "╌" } else { "─" };
    row(f, 2, glyph.repeat(usize::from(area.width)), t.border);
    let first = from.hop.map_or(0, |i| i + 1);
    let last = to.hop.unwrap_or(if open { path.hops.len() } else { first });
    if last > first {
        row(f, 3, widgets::plural(last - first, "hop"), t.text_muted);
    }
}

fn render_hops(f: &mut Frame, app: &App, path: &Path, area: Rect) {
    let t = &app.theme;
    if area.is_empty() {
        return;
    }
    let muted = Style::default().fg(t.text_muted);
    let at = |dy: u16| Rect {
        y: area.y + dy,
        height: 1,
        ..area
    };
    let say = |f: &mut Frame, text: String, color: Color| {
        f.render_widget(
            Paragraph::new(Span::styled(text, Style::default().fg(color))),
            at(0),
        );
    };
    if let TracerouteStatus::Error(msg) = &path.status {
        return say(f, format!("✗ {msg}"), t.status_error);
    }
    if path.hops.is_empty() {
        let text = match path.status {
            TracerouteStatus::Running => format!("tracing {}…", path.target),
            _ => "not traced yet".to_string(),
        };
        return say(f, text, t.text_muted);
    }

    // hop, loss, rtt and jitter always; the bar and the history as they fit.
    let w = usize::from(area.width);
    let fixed = 5 + 7 + 11 + 8;
    let host_w = (w * 30 / 100).clamp(15, 42).min(w.saturating_sub(fixed));
    let rest = w.saturating_sub(fixed + host_w + 3);
    let hist_w = if rest >= 50 { 24 } else { 0 };
    let bar_w = match rest.saturating_sub(if hist_w > 0 { hist_w + 3 } else { 0 }) {
        n if n >= 18 => n.min(60),
        _ => 0,
    };
    let mut header = format!(
        "{:<5}{:<host_w$}{:>7}{:>11}{:>8}",
        "hop", "host", "loss", "rtt", "jitter"
    );
    if bar_w > 0 {
        header.push_str(&format!("   {:<bar_w$}", "where the time goes"));
    }
    if hist_w > 0 {
        header.push_str("   recent rtt");
    }
    f.render_widget(Paragraph::new(Span::styled(header, muted)), at(0));

    let stretches = stretches(&path.hops);
    let total = stretches.iter().flatten().last().map_or(0.0, |s| s.1);
    let widest = widest(&stretches).map(|w| w.0);
    let hs = app.health_prober.status();
    for (dy, row) in shown_hops(path.hops.len(), usize::from(area.height - 1))
        .into_iter()
        .enumerate()
    {
        let rect = at(dy as u16 + 1);
        let i = match row {
            HopRow::Hop(i) => i,
            HopRow::Skipped(n) => {
                let text = format!("     … {}", widgets::plural(n, "more hop"));
                f.render_widget(Paragraph::new(Span::styled(text, muted)), rect);
                continue;
            }
        };
        let h = &path.hops[i];
        let name = match (&h.ip, &h.host) {
            (Some(ip), Some(host)) if ip != host => format!("{ip}  {host}"),
            (Some(ip), _) => ip.clone(),
            (None, Some(host)) => host.clone(),
            (None, None) => "no reply".to_string(),
        };
        let role = path.role(i).filter(|_| h.ip.is_some()).unwrap_or_default();
        let name = truncate_end(&name, host_w.saturating_sub(1));
        let role = truncate_end(role, host_w.saturating_sub(width(&name) + 3));
        let pad = host_w.saturating_sub(width(&name) + 2 + width(&role));
        // Round trips are not judged by size: a distant host is not a sick one.
        // Loss that no later hop contradicts is.
        let (loss, loss_color) = if h.rtt.is_none() && path.arrived.is_some() || h.quiet {
            ("quiet".to_string(), t.text_muted)
        } else if h.rtt.is_none() {
            ("—".to_string(), t.text_muted)
        } else if h.loss_pct > 0.0 {
            (format!("{:.0}%", h.loss_pct), t.status_warn)
        } else {
            ("0%".to_string(), t.text_secondary)
        };
        let mut spans = vec![
            Span::styled(format!("{:<5}", h.number), muted),
            Span::styled(
                name,
                Style::default().fg(if h.ip.is_some() {
                    t.text_primary
                } else {
                    t.text_muted
                }),
            ),
            Span::styled(format!("  {role}{}", " ".repeat(pad)), muted),
            Span::styled(format!("{loss:>7}"), Style::default().fg(loss_color)),
            Span::styled(
                format!("{:>11}", h.rtt.map_or_else(|| "—".into(), ms)),
                Style::default().fg(t.text_primary).bold(),
            ),
            Span::styled(
                format!(
                    "{:>8}",
                    h.jitter.map_or_else(|| "—".into(), |j| format!("{j:.1}"))
                ),
                muted,
            ),
        ];
        if bar_w > 0 {
            let (from, to) = bar_cells(stretches[i], total, bar_w);
            let color = if widest == Some(i) {
                t.text_primary
            } else {
                t.text_muted
            };
            let dots = Style::default().fg(t.border);
            spans.extend([
                Span::raw("   "),
                Span::styled("·".repeat(from), dots),
                Span::styled("■".repeat(to - from), Style::default().fg(color)),
                Span::styled("·".repeat(bar_w - to), dots),
            ]);
        }
        f.render_widget(Paragraph::new(Line::from(spans)), rect);
        if hist_w > 0 {
            // The hops that are also probed all the time; a trace runs once.
            let series = if h.ip.is_some() && h.ip == path.gateway {
                &hs.gateway_rtt_history
            } else if h.ip.as_deref() == Some(crate::collectors::health::INTERNET_TARGET) {
                &hs.internet_rtt_history
            } else {
                continue;
            };
            let plot = Rect {
                x: rect.x + (fixed + host_w + 3 + bar_w + 3) as u16,
                width: hist_w as u16,
                ..rect
            };
            let samples: Vec<u64> = series.iter().flatten().map(|v| (v * 1e3) as u64).collect();
            sparkline(f, t, plot, &h.ip, &samples);
        }
    }
}

#[derive(Debug, PartialEq)]
enum HopRow {
    Hop(usize),
    Skipped(usize),
}

/// Which hops `rows` rows show. The far end is the point of a trace, so a
/// long one loses its middle.
fn shown_hops(hops: usize, rows: usize) -> Vec<HopRow> {
    if hops <= rows || rows < 3 {
        return (0..hops.min(rows)).map(HopRow::Hop).collect();
    }
    let head = rows - 2;
    (0..head)
        .map(HopRow::Hop)
        .chain([HopRow::Skipped(hops - head - 1), HopRow::Hop(hops - 1)])
        .collect()
}

/// The cells of a `w`-wide bar that `stretch` fills, on a scale to `total`. A
/// hop that answered fills at least one.
fn bar_cells(stretch: Option<(f64, f64)>, total: f64, w: usize) -> (usize, usize) {
    let Some((a, b)) = stretch.filter(|_| total > 0.0 && w > 0) else {
        return (0, 0);
    };
    let cell = |v: f64| ((v / total * w as f64).round() as usize).min(w);
    let from = cell(a).min(w - 1);
    (from, cell(b).max(from + 1))
}

/// The newest samples, two to a column, against the right edge of `area`.
/// Nothing is drawn where there are none yet.
fn sparkline(f: &mut Frame, t: &Theme, area: Rect, host: &Option<String>, samples: &[u64]) {
    let cols = (samples.len() / 2).min(usize::from(area.width));
    let samples = &samples[samples.len() - cols * 2..];
    let Some(max) = samples.iter().max().filter(|&&m| m > 0) else {
        return;
    };
    let area = Rect {
        x: area.right() - cols as u16,
        width: cols as u16,
        ..area
    };
    let ramp = crate::graph::Ramp::flat(t.neutral());
    crate::graph::area_graph_moving(
        f.buffer_mut(),
        area,
        samples,
        crate::graph::settled(*max),
        &ramp,
        false,
        crate::graph::Motion::keyed(host),
    );
}

// ── the lists ───────────────────────────────────────────────

/// `40s`, `6m`, `3h`, `2d`.
fn age(d: Duration) -> String {
    match d.as_secs() {
        s @ 0..=59 => format!("{s}s"),
        s @ 60..=3_599 => format!("{}m", s / 60),
        s @ 3_600..=86_399 => format!("{}h", s / 3_600),
        s => format!("{}d", s / 86_400),
    }
}

/// When each of `ips` was first seen connected, of the connections still open.
fn first_seen<'a>(app: &App, ips: &HashSet<&'a str>) -> HashMap<&'a str, Instant> {
    let mut seen: HashMap<&str, Instant> = HashMap::new();
    for c in app
        .connection_timeline
        .tracked
        .iter()
        .filter(|c| c.is_active)
    {
        let Some(ip) = crate::app::addr_parts(&c.key.remote_addr)
            .0
            .and_then(|ip| ips.get(ip))
        else {
            continue;
        };
        let at = seen.entry(ip).or_insert(c.first_seen);
        *at = (*at).min(c.first_seen);
    }
    seen
}

/// The peers a list draws, each with its cursor index.
type PeerRows<'a> = Vec<(usize, &'a Peer)>;

fn render_lists(f: &mut Frame, app: &App, peers: &Peers, b: &Bands) {
    let t = &app.theme;
    let selected = peers.selected(app);
    // The same window for the ages as for the rows.
    let windows: Vec<(Rect, usize, PeerRows)> = peers
        .lists(b)
        .into_iter()
        .map(|(rect, first, len)| {
            let visible = usize::from(rect.height.saturating_sub(3));
            let at = selected.checked_sub(first).filter(|&i| i < len);
            let top = crate::ui::processes::window_top(at.unwrap_or(0), len, visible);
            let rows = (first + top..first + len)
                .take(visible)
                .filter_map(|i| Some((i, peers.get(i)?)))
                .collect();
            (rect, len, rows)
        })
        .collect();
    let mut ips: HashSet<&str> = windows
        .iter()
        .flat_map(|w| &w.2)
        .map(|(_, p)| p.ip.as_str())
        .collect();
    ips.extend(peers.get(selected).map(|p| p.ip.as_str()));
    let seen = first_seen(app, &ips);

    for (n, (rect, len, rows)) in windows.iter().enumerate() {
        let lan = n == 1;
        let (title, what) = if lan {
            ("lan peers", "peer")
        } else {
            ("remotes", "host")
        };
        let mut meta = widgets::plural(*len, what);
        if *len > rows.len() && !rows.is_empty() {
            // The cursor index of the first row, less that of the list's.
            let base = if lan { peers.remote.len() } else { 0 };
            let top = rows[0].0 - base;
            meta = format!("{}-{} of {meta}", top + 1, top + rows.len());
        }
        let inner = Panel::new(title).meta(meta).render(f, t, *rect);
        render_peer_rows(f, app, inner, rows, selected, &seen, lan);
    }
    if let Some(peer) = peers.get(selected) {
        render_selected(f, app, b.selected, peer, seen.get(peer.ip.as_str()));
    } else if !b.selected.is_empty() {
        let inner = Panel::new("selected").render(f, t, b.selected);
        f.render_widget(
            Paragraph::new(" no host selected").style(Style::default().fg(t.text_muted)),
            inner,
        );
    }
}

fn render_peer_rows(
    f: &mut Frame,
    app: &App,
    inner: Rect,
    rows: &[(usize, &Peer)],
    selected: usize,
    seen: &HashMap<&str, Instant>,
    compact: bool,
) {
    let t = &app.theme;
    if inner.height == 0 {
        return;
    }
    let w = usize::from(inner.width);
    // The cursor, then the host, which takes what the others leave.
    let conns_w = 7;
    let named = rows.iter().any(|(_, p)| p.name.is_some());
    let process_w = if compact { 0 } else { 16 };
    let state_w = if !compact && w >= 72 { 13 } else { 0 };
    let age_w = if !compact && w >= 60 { 6 } else { 0 };
    // Handshakes are timed by capture; with none timed there is no column.
    let timed = rows.iter().any(|(_, p)| p.rtt_ms.is_some());
    let rtt_w = if timed && w >= if compact { 44 } else { 66 } {
        10
    } else {
        0
    };
    let others = 2 + conns_w + process_w + state_w + age_w + rtt_w;
    let left = w.saturating_sub(others + 1);
    let address_w = if named && left >= 38 { 17 } else { 0 };
    let host_w = left - address_w;

    let line = |cells: [(&str, Style); 7]| {
        let left = |s: &str, w: usize| {
            let s = truncate_end(s, w.saturating_sub(1));
            let pad = w - width(&s).min(w);
            format!("{s}{}", " ".repeat(pad))
        };
        let right = |s: &str, w: usize| {
            let pad = w.saturating_sub(width(s));
            format!("{}{s}", " ".repeat(pad))
        };
        let [host, address, process, conns, state, rtt, age] = cells;
        let mut spans = Vec::new();
        for (cell, w, is_left) in [
            (host, host_w, true),
            (address, address_w, true),
            (process, process_w, true),
            (conns, conns_w, false),
            (state, state_w, false),
            (rtt, rtt_w, false),
            (age, age_w, false),
        ] {
            if w > 0 {
                let text = if is_left {
                    left(cell.0, w)
                } else {
                    right(cell.0, w)
                };
                spans.push(Span::styled(text, cell.1));
            }
        }
        spans
    };
    let muted = Style::default().fg(t.text_muted);
    let mut header = vec![Span::raw("  ")];
    header.extend(line(
        ["host", "address", "process", "conns", "state", "rtt", "age"].map(|h| (h, muted)),
    ));
    f.render_widget(
        Paragraph::new(Line::from(header)),
        Rect { height: 1, ..inner },
    );
    if rows.is_empty() && inner.height > 1 {
        f.render_widget(
            Paragraph::new("  no connections to other hosts").style(muted),
            Rect {
                y: inner.y + 1,
                height: 1,
                ..inner
            },
        );
    }

    for (dy, (i, p)) in rows.iter().enumerate() {
        let rect = Rect {
            y: inner.y + 1 + dy as u16,
            height: 1,
            ..inner
        };
        let is_selected = *i == selected;
        let primary = Style::default().fg(t.text_primary);
        let conns = p.conns.to_string();
        let rtt = p.rtt_ms.map_or_else(|| "—".into(), ms);
        let state = p.state();
        let seen = seen
            .get(p.ip.as_str())
            .map_or_else(|| "—".into(), |at| age(at.elapsed()));
        let mut spans = vec![Span::styled(
            if is_selected { "▸ " } else { "  " },
            Style::default().fg(t.brand),
        )];
        // With no column for it, the name stands in for the address.
        let address = p.name.as_ref().map_or("", |_| p.ip.as_str());
        spans.extend(line([
            (p.label(), primary.bold()),
            (address, muted),
            match &p.process {
                Some(name) => (name.as_str(), primary),
                None => ("—", muted),
            },
            (&conns, primary),
            (&state, muted),
            (&rtt, primary),
            (&seen, muted),
        ]));
        let row = Paragraph::new(Line::from(spans));
        f.render_widget(
            if is_selected {
                row.style(Style::default().bg(t.selection_bg))
            } else {
                row
            },
            rect,
        );
    }
}

/// How far back the selected host's graph goes.
const GRAPH_SPAN: Duration = Duration::from_secs(300);

fn render_selected(f: &mut Frame, app: &App, area: Rect, peer: &Peer, seen: Option<&Instant>) {
    if area.is_empty() {
        return;
    }
    let t = &app.theme;
    let title_room = usize::from(area.width).saturating_sub(16);
    let inner = Panel::new(truncate_end(peer.label(), title_room))
        .meta("selected")
        .render(f, t, area);
    let inner = Rect {
        x: inner.x + 1,
        width: inner.width.saturating_sub(2),
        ..inner
    };

    let conns = app.connection_collector.connections();
    let mut ports = BTreeSet::new();
    let mut pids = BTreeSet::new();
    let mut processes = BTreeSet::new();
    for c in conns.iter() {
        let (ip, port) = crate::app::addr_parts(&c.remote_addr);
        if ip != Some(peer.ip.as_str()) {
            continue;
        }
        ports.extend(port.and_then(|p| p.parse::<u16>().ok()));
        pids.extend(c.pid);
        processes.extend(c.process_name.as_deref());
    }
    let list = |mut items: Vec<String>| {
        let more = items.len().saturating_sub(3);
        items.truncate(3);
        let mut text = items.join(", ");
        if more > 0 {
            text.push_str(&format!(" +{more}"));
        }
        text
    };
    let mut address = peer.ip.clone();
    if !ports.is_empty() {
        let noun = if ports.len() == 1 { "port" } else { "ports" };
        let ports = list(ports.iter().map(u16::to_string).collect());
        address.push_str(&format!("  {noun} {ports}"));
    }
    let process = if processes.is_empty() {
        "—".to_string()
    } else {
        let names = list(processes.iter().map(|s| s.to_string()).collect());
        match pids.len() {
            0 => names,
            1 => format!("{names}, pid {}", pids.first().unwrap()),
            n => format!("{names}, {n} pids"),
        }
    };
    let rtt = match peer.rtt_ms {
        Some(v) => ms(v),
        None if app.packet_collector.is_capturing() => "no handshake seen yet".into(),
        None => "not measured, needs capture".into(),
    };
    let facts = [
        ("address", address),
        ("process", process),
        (
            "conns",
            if peer.established == peer.conns {
                format!("{} established", peer.conns)
            } else {
                format!("{}, {} established", peer.conns, peer.established)
            },
        ),
        (
            "first seen",
            seen.map_or_else(|| "—".into(), |at| format!("{} ago", age(at.elapsed()))),
        ),
        ("rtt", rtt),
    ];
    let value_w = usize::from(inner.width).saturating_sub(12);
    let lines: Vec<Line> = facts
        .into_iter()
        .map(|(label, value)| {
            Line::from(vec![
                Span::styled(format!("{label:<12}"), Style::default().fg(t.text_muted)),
                Span::styled(
                    truncate_end(&value, value_w),
                    Style::default().fg(t.text_primary),
                ),
            ])
        })
        .collect();
    let facts_h = lines.len() as u16;
    f.render_widget(Paragraph::new(lines), inner);

    // A blank, the caption, two rows of plot or more, and the axis.
    let (_, rest) = widgets::take_top(inner, facts_h + 1);
    if rest.height >= 4 {
        render_open_conns(f, app, rest, &peer.ip);
    }
}

/// Connections to `ip` open at each moment of the last five minutes.
fn render_open_conns(f: &mut Frame, app: &App, area: Rect, ip: &str) {
    let t = &app.theme;
    let muted = Style::default().fg(t.text_muted);
    let now = app.graph_now();
    let spans: Vec<(Instant, Option<Instant>)> = app
        .connection_timeline
        .tracked
        .iter()
        .filter(|c| crate::app::addr_parts(&c.key.remote_addr).0 == Some(ip))
        .map(|c| (c.first_seen, (!c.is_active).then_some(c.last_seen)))
        .collect();
    let samples = open_at(&spans, now, GRAPH_SPAN, usize::from(area.width) * 2);
    let watched = now.saturating_duration_since(app.session_started_at);
    let known = (watched.as_secs_f64() / GRAPH_SPAN.as_secs_f64()).min(1.0);
    let cols = (known * f64::from(area.width)).round() as usize;
    let peak = samples.iter().copied().max().unwrap_or(0);

    let caption = Line::from(vec![
        Span::styled("open connections, last 5 min", muted),
        Span::styled(format!("  peak {peak}"), muted),
    ]);
    f.render_widget(Paragraph::new(caption), Rect { height: 1, ..area });
    let plot = Rect {
        x: area.right() - cols as u16,
        y: area.y + 1,
        width: cols as u16,
        // Taller says no more than this does.
        height: (area.height - 2).min(8),
    };
    let ramp = crate::graph::Ramp::flat(t.neutral());
    crate::graph::area_graph(
        f.buffer_mut(),
        plot,
        &samples[samples.len() - cols * 2..],
        peak,
        &ramp,
        false,
    );
    let axis = Rect {
        y: plot.bottom(),
        height: 1,
        ..area
    };
    f.render_widget(Paragraph::new("-5m").style(muted), axis);
    f.render_widget(
        Paragraph::new("now")
            .style(muted)
            .alignment(Alignment::Right),
        axis,
    );
}

/// How many of `spans` (opened, and closed if it has) were open at each of `n`
/// moments ending at `now`.
fn open_at(
    spans: &[(Instant, Option<Instant>)],
    now: Instant,
    over: Duration,
    n: usize,
) -> Vec<u64> {
    let mut change = vec![0i64; n + 1];
    // The first moment at or after an instant.
    let index = |at: Instant| {
        let back = now.saturating_duration_since(at).as_secs_f64() / over.as_secs_f64();
        ((1.0 - back) * n as f64).ceil().clamp(0.0, n as f64) as usize
    };
    for (opened, closed) in spans {
        let from = index(*opened).min(n.saturating_sub(1));
        let to = closed.map_or(n, index);
        if to > from {
            change[from] += 1;
            change[to] -= 1;
        }
    }
    change[..n]
        .iter()
        .scan(0i64, |open, d| {
            *open += d;
            Some(*open as u64)
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum ConnState {
    Up,
    Down,
    Unknown,
}

/// The connection's state in two parts, against an explicit `now` so the
/// durations can be tested exactly.
fn connection_text(
    conn: crate::uptime::Connection,
    third_party_probes: bool,
    now: jiff::ZonedDateTime,
) -> (ConnState, String, String) {
    use crate::uptime::{duration, Connection};
    let ago =
        |since: u64| duration((now.timestamp().as_second().max(0) as u64).saturating_sub(since));
    let clock = |at: u64| {
        let at = jiff::Timestamp::from_second(at as i64)
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
            .to_zoned_datetime(now.time_zone().clone());
        // A date is enough for an earlier day.
        if at.date() == now.date() {
            at.strftime("%H:%M").to_string()
        } else {
            at.strftime("%b %-d").to_string()
        }
    };
    match conn {
        Connection::Up { since, last_outage } => (
            ConnState::Up,
            format!("up {}", ago(since)),
            match last_outage {
                Some(o) => format!(
                    "since {} ({}, {})",
                    clock(o.end),
                    o.hop.name(),
                    duration(o.end.saturating_sub(o.start))
                ),
                None => "since netwatch started".to_string(),
            },
        ),
        Connection::Down { since, hop } => (
            ConnState::Down,
            format!("down {}", ago(since)),
            format!("{} not answering", hop.name()),
        ),
        // With the switch off no probe is coming, so this is the final answer
        // rather than a wait.
        Connection::Unknown if !third_party_probes => (
            ConnState::Unknown,
            "not measured".to_string(),
            crate::collectors::health::PROBES_OFF.to_string(),
        ),
        Connection::Unknown => (
            ConnState::Unknown,
            "checking".to_string(),
            "waiting for the internet probe".to_string(),
        ),
    }
}

fn render_footer(f: &mut Frame, app: &App, area: Rect) {
    let hints = vec![
        widgets::hint("↑↓", "select"),
        widgets::hint("T", "trace"),
        widgets::hint("↵", "connections"),
    ];
    widgets::render_footer(f, app, area, hints);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NetwatchConfig;
    use crate::uptime::{Connection, Hop, LastOutage, Monitor};
    use ratatui::{backend::TestBackend, Terminal};

    /// 2026-10-24 15:00:00 local, as the reference `now`.
    fn now() -> jiff::ZonedDateTime {
        jiff::civil::date(2026, 10, 24)
            .at(15, 0, 0, 0)
            .to_zoned_datetime(jiff::tz::TimeZone::system())
            .unwrap()
    }

    fn ago(secs: u64) -> u64 {
        now().timestamp().as_second() as u64 - secs
    }

    #[test]
    fn up_says_for_how_long_and_since_when() {
        let up = Connection::Up {
            since: ago(3 * 3600 + 12 * 60),
            last_outage: None,
        };
        assert_eq!(
            connection_text(up, true, now()),
            (
                ConnState::Up,
                "up 3h 12m".into(),
                "since netwatch started".into()
            )
        );
        let after = Connection::Up {
            since: ago(600),
            last_outage: Some(LastOutage {
                start: ago(780),
                end: ago(600),
                hop: Hop::Internet,
            }),
        };
        assert_eq!(
            connection_text(after, true, now()),
            (
                ConnState::Up,
                "up 10m 00s".into(),
                "since 14:50 (internet, 3m 00s)".into()
            )
        );
        // An outage on an earlier day shows the date.
        let yesterday = Connection::Up {
            since: ago(86_400 + 3_600),
            last_outage: Some(LastOutage {
                start: ago(86_400 + 3_700),
                end: ago(86_400 + 3_600),
                hop: Hop::Gateway,
            }),
        };
        assert_eq!(
            connection_text(yesterday, true, now()).2,
            "since Oct 23 (gateway, 1m 40s)"
        );
    }

    #[test]
    fn down_says_for_how_long_and_which_hop() {
        let down = Connection::Down {
            since: ago(45),
            hop: Hop::Gateway,
        };
        assert_eq!(
            connection_text(down, true, now()),
            (
                ConnState::Down,
                "down 45s".into(),
                "gateway not answering".into()
            )
        );
        assert_eq!(
            connection_text(Connection::Unknown, true, now()).0,
            ConnState::Unknown
        );
    }

    /// `third_party_probes = false` never sends the probe, so "waiting" for it
    /// would be on screen for the whole session. The switch does not change a
    /// verdict the other hops can give.
    #[test]
    fn a_switched_off_internet_probe_reads_as_not_measured() {
        assert_eq!(
            connection_text(Connection::Unknown, false, now()),
            (
                ConnState::Unknown,
                "not measured".into(),
                "third_party_probes is off".into()
            )
        );
        let down = Connection::Down {
            since: ago(45),
            hop: Hop::Gateway,
        };
        assert_eq!(
            connection_text(down, false, now()).2,
            "gateway not answering"
        );
    }

    /// A hop at `n` with one probe result per entry.
    fn hop(n: u8, ip: &str, rtt: &[Option<f64>]) -> TracerouteHop {
        TracerouteHop {
            hop_number: n,
            host: None,
            ip: (!ip.is_empty()).then(|| ip.to_string()),
            rtt_ms: rtt.to_vec(),
        }
    }

    fn traced(target: &str, hops: Vec<TracerouteHop>) -> TracerouteResult {
        TracerouteResult {
            completed: Some(Instant::now()),
            completed_at: String::new(),
            target: target.into(),
            status: TracerouteStatus::Done,
            reached: None,
            hops,
        }
    }

    fn home_trace() -> TracerouteResult {
        traced(
            "1.1.1.1",
            vec![
                hop(1, "192.168.0.1", &[Some(1.0), Some(1.2)]),
                hop(2, "100.96.96.1", &[Some(10.6), Some(10.8)]),
                hop(3, "1.1.1.1", &[Some(12.1), Some(12.3)]),
            ],
        )
    }

    fn app_with(conn: Connection, trace: Option<TracerouteResult>) -> App {
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        app.uptime = Monitor::showing(conn);
        app.config_collector.config.gateway = Some("192.168.0.1".into());
        if let Some(trace) = trace {
            *app.traceroute_runner.result.lock().unwrap() = trace;
        }
        app
    }

    /// The rendered screen. Durations depend on the wall clock and on how
    /// long building the app took (seconds on Windows), so the render tests
    /// check layout and words, and the text tests above check durations.
    fn screen(app: &App, w: u16, h: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| render(f, app, f.area())).unwrap();
        let buf = terminal.backend().buffer();
        (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn up() -> Connection {
        Connection::Up {
            since: jiff::Timestamp::now().as_second() as u64 - 3 * 3600,
            last_outage: None,
        }
    }

    /// One hop, one round trip: the box and the table agree, each stretch is
    /// the difference, and the sentence names the widest.
    #[test]
    fn the_path_shows_where_the_time_goes() {
        let s = screen(&app_with(up(), Some(home_trace())), 150, 46);
        for title in ["this machine", "router", "isp gateway", "target"] {
            assert!(s.contains(&format!("╭ {title} ─")), "{title}: {s}");
        }
        for text in [
            "+1.1 ms",
            "+9.6 ms",
            "+1.5 ms",
            "hop 2 · 10.7 ms",
            "79% of the round trip is between the router and the isp gateway.",
            "● connection up 3h",
            "since netwatch started",
        ] {
            assert!(s.contains(text), "{text}: {s}");
        }
        let row = s
            .lines()
            .find(|l| l.contains("│ 2    100.96.96.1"))
            .unwrap();
        assert!(
            row.contains("10.7 ms") && row.contains("isp gateway"),
            "{row}"
        );
    }

    #[test]
    fn a_down_gateway_shows_on_the_router_and_under_the_path() {
        let down = Connection::Down {
            since: jiff::Timestamp::now().as_second() as u64 - 45,
            hop: Hop::Gateway,
        };
        let s = screen(&app_with(down, None), 140, 46);
        assert!(s.contains("● connection down "), "{s}");
        assert!(s.contains("gateway not answering"), "{s}");
        assert!(s.contains("│ down "), "router box: {s}");
    }

    /// A short or narrow terminal loses the boxes, then hops from the middle,
    /// and keeps the table's far end, the connection's state and the hosts.
    #[test]
    fn a_small_terminal_keeps_the_table_and_the_state() {
        let mut hops: Vec<_> = (1..=14)
            .map(|n| hop(n, &format!("203.0.113.{n}"), &[Some(f64::from(n))]))
            .collect();
        hops.push(hop(15, "1.1.1.1", &[Some(15.0)]));
        let s = screen(&app_with(up(), Some(traced("1.1.1.1", hops))), 80, 24);
        assert!(!s.contains("╭ router"), "{s}");
        for text in ["more hops", "│ 15   1.1.1.1", "● connection up", "remotes"] {
            assert!(s.contains(text), "{text}: {s}");
        }
    }

    /// A router that ignores probes to itself is not losing traffic, and a
    /// target that never answered is not a hop with 100% loss.
    #[test]
    fn silence_is_not_loss() {
        let stats = hop_stats(&[
            hop(1, "192.168.0.1", &[Some(1.0), None]),
            hop(2, "", &[None, None]),
            hop(3, "1.1.1.1", &[Some(9.0), Some(9.0)]),
        ]);
        assert!(stats[0].quiet && stats[1].quiet && !stats[2].quiet);
        let s = screen(
            &app_with(
                up(),
                Some(traced(
                    "198.51.100.7",
                    vec![
                        hop(1, "192.168.0.1", &[Some(1.0)]),
                        hop(2, "", &[None, None]),
                    ],
                )),
            ),
            150,
            46,
        );
        assert!(!s.contains("100%"), "{s}");
        assert!(
            s.contains("198.51.100.7 did not answer. The last reply was from hop 1."),
            "{s}"
        );
    }

    #[test]
    fn a_hop_that_answers_sooner_than_a_nearer_one_adds_nothing() {
        let stats = hop_stats(&[
            hop(1, "192.168.0.1", &[Some(4.0)]),
            hop(2, "100.96.96.1", &[Some(3.0)]),
            hop(3, "", &[None]),
            hop(4, "1.1.1.1", &[Some(10.0)]),
        ]);
        let s = stretches(&stats);
        assert_eq!(
            s,
            [Some((0.0, 4.0)), Some((4.0, 4.0)), None, Some((4.0, 10.0))]
        );
        assert_eq!(widest(&s), Some((3, 0.6)));
        assert_eq!(bar_cells(s[0], 10.0, 20), (0, 8));
        assert_eq!(bar_cells(s[1], 10.0, 20), (8, 9));
        assert_eq!(bar_cells(s[2], 10.0, 20), (0, 0));
        assert_eq!(bar_cells(s[3], 10.0, 20), (8, 20));
        assert_eq!(bar_cells(Some((10.0, 10.0)), 10.0, 20), (19, 20));
    }

    #[test]
    fn a_long_trace_loses_its_middle() {
        use HopRow::{Hop, Skipped};
        assert_eq!(shown_hops(3, 5), [Hop(0), Hop(1), Hop(2)]);
        assert_eq!(shown_hops(9, 4), [Hop(0), Hop(1), Skipped(6), Hop(8)]);
        assert_eq!(shown_hops(9, 0), []);
    }

    #[test]
    fn open_connections_are_counted_at_each_moment() {
        let start = Instant::now();
        let now = start + Duration::from_secs(400);
        let at = |s| start + Duration::from_secs(s);
        let spans = [
            (at(0), None),            // before the window, still open
            (at(200), Some(at(300))), // came and went
            (at(10), Some(at(50))),   // gone before the window
            (now, None),              // just opened
        ];
        let open = open_at(&spans, now, Duration::from_secs(400), 4);
        // At 0, 100, 200 and 300 seconds; the newest counts as the last.
        assert_eq!(open, [1, 1, 2, 2]);
        assert_eq!(
            open_at(&spans[2..3], now, Duration::from_secs(100), 4),
            [0; 4]
        );
    }

    /// A click lands on the row under it, in either list.
    #[test]
    fn a_click_selects_the_host_under_it() {
        let mut app = app_with(up(), Some(home_trace()));
        let row = |remote: &str| crate::collectors::connections::Connection {
            remote_addr: remote.into(),
            ..crate::testutil::connections::synthetic_connections(1, 1).remove(0)
        };
        app.connection_collector.publish_for_test(vec![
            row("203.0.113.5:443"),
            row("203.0.113.6:443"),
            row("192.168.1.9:22"),
            // This machine, not a host it talks to.
            row("[::ffff:127.0.0.1]:3000"),
        ]);
        assert_eq!(selectable_peers(&app).len(), 3);
        let area = Rect::new(0, 0, 150, 46);
        for (ip, index) in [("203.0.113.6", 1), ("192.168.1.9", 2), ("203.0.113.5", 0)] {
            let s = screen(&app, area.width, area.height);
            let (y, line) = s
                .lines()
                .enumerate()
                .filter(|(_, l)| l.contains(ip))
                .last()
                .unwrap();
            let x = line[..line.find(ip).unwrap()].chars().count();
            click(&mut app, area, x as u16, y as u16);
            assert_eq!(app.ui.scroll.topology_scroll, index, "{ip}\n{s}");
            assert_eq!(selected_peer(&app).as_deref(), Some(ip));
        }
    }
}
