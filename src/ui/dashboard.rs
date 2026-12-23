use crate::app::App;
use crate::collectors::traffic::InterfaceTraffic;
use crate::sort::{SortColumn, TabSortState};
use crate::ui::text::truncate_end as truncate;
use crate::ui::widgets;
use ratatui::{
    prelude::*,
    widgets::{Cell, Paragraph, Row, Table},
};

pub const COLUMNS: &[SortColumn] = &[];

pub const DEFAULT_SORT: TabSortState = TabSortState {
    column: 0,
    ascending: true,
};

/// Narrowest health cell that puts a reading and its verdict on one row.
const HEALTH_CELL_MIN_W: u16 = 27;

/// Rows the health strip needs. Too narrow for a reading and its verdict side
/// by side, a cell stacks them.
fn health_rows(width: u16) -> u16 {
    if width.saturating_sub(2) / 5 >= HEALTH_CELL_MIN_W {
        4
    } else {
        5
    }
}

/// Throughput and health side by side.
const MID_ROWS: u16 = 14;
/// The incident timeline, when the screen is tall enough to earn it.
const TIMELINE_ROWS: u16 = 6;

/// Rows the interfaces panel needs to show its border, header and one
/// interface. Below this it has nothing to say that its title does not.
const IFACE_MIN_ROWS: u16 = 4;
/// How far back the health strip's graphs look.
///
/// Fixed, and the same for every tile, because the five sit in one row and are
/// read across. They used to plot "the last N samples" of whatever fed them —
/// and the latency probes sample once per five ticks while throughput samples
/// every tick, so the gateway tile was showing five minutes next to a
/// throughput tile showing one, at identical width. Same column, different
/// moment, no way to tell.
const KPI_WINDOW_SECS: u64 = 300;

/// How far apart rx and tx peaks have to be before the throughput mirror
/// gives each half its own scale. At 20× the quieter direction is under one
/// row of a ten-row half, which renders as an empty panel rather than a small
/// one.
const SPLIT_SCALE_RATIO: u64 = 20;
/// Below this the timeline is dropped rather than squeezing the connections
/// list, which is the panel a reader is actually working in.
const TIMELINE_MIN_HEIGHT: u16 = 38;

pub fn render(f: &mut Frame, app: &App, area: Rect) {
    // The active-interface panel that used to hold half of the mid band is
    // gone: mac, mtu, queues, offload and qdisc are the Interfaces tab's
    // subject, and on the dashboard they cost a column that the throughput
    // graph and the health findings both had too little of.
    let show_timeline = area.height >= TIMELINE_MIN_HEIGHT;
    // Interfaces sits beside connections when the row can carry both. Below
    // that the connections table cannot hold its columns next to a 44-column
    // panel — its own guard blanks the table rather than squeezing it — so
    // interfaces falls back to sharing the throughput row, which is a graph
    // and shrinks without losing meaning.
    let iface_beside_conns = area.width >= IFACE_BESIDE_CONNS_MIN_W;
    // Where the timeline goes. Stacked under interfaces it shares the column
    // that already holds the other per-interface context, and the connections
    // table keeps the full height of the row instead of giving six of its
    // rows to a strip that spans the screen. A narrow layout has no such
    // column — interfaces is up in the throughput row — so it keeps the
    // full-width strip.
    let timeline_under_interfaces = show_timeline && iface_beside_conns;
    let timeline_full_width = show_timeline && !iface_beside_conns;
    // Off the top before the layout runs, which shrinks a header on a short
    // screen.
    let (header, area) = widgets::take_top(area, 3);
    let mut constraints = vec![
        Constraint::Length(health_rows(area.width)), // health strip
        Constraint::Length(MID_ROWS),                // throughput, and interfaces when narrow
        Constraint::Min(6),                          // connections, interfaces and timeline
    ];
    if timeline_full_width {
        constraints.push(Constraint::Length(TIMELINE_ROWS));
    }
    constraints.push(Constraint::Length(3)); // footer

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    widgets::render_header(f, app, header);
    render_health(f, app, chunks[0]);
    render_mid_section(f, app, chunks[1], iface_beside_conns);
    render_bottom_section(
        f,
        app,
        chunks[2],
        iface_beside_conns,
        timeline_under_interfaces,
    );
    if timeline_full_width {
        render_timeline(f, app, chunks[3]);
    }
    render_footer(f, app, chunks[chunks.len() - 1]);
}

// ── Health strip ────────────────────────────────────────────

/// One cell of the health strip: a number together with what netwatch knows
/// about it.
///
/// `41 ms` means nothing until you know the resolver normally answers in 1.2,
/// so the verdict is a word beside the value and the baseline is under it.
struct Reading {
    /// `nominal`, `33× base`, `learning`.
    word: String,
    /// `base 1.2 ±0.5`, or what the metric has in place of a baseline.
    detail: String,
    severity: Color,
}

impl Reading {
    /// A metric with no baseline: the qualifier is whatever the tile can say
    /// for itself.
    fn plain(word: impl Into<String>, detail: impl Into<String>, severity: Color) -> Self {
        Self {
            word: word.into(),
            detail: detail.into(),
            severity,
        }
    }

    /// Look up `metric` on `subject` in the baseline store and describe
    /// `value` against it.
    ///
    /// Returns the learning state rather than a verdict when the store has not
    /// seen enough samples — "still learning" is an honest thing for a hero
    /// tile to say, and inventing `nominal` from four samples is not.
    fn baselined(app: &App, subject: &str, metric: &str, value: Option<f64>) -> Self {
        let t = &app.theme;
        let store = &app.diagnose.baselines;
        let readiness = store.readiness(subject, metric);
        let base = store.get(subject, metric).filter(|_| readiness.is_ready());
        let Some(base) = base else {
            let label = readiness.label();
            return match label.strip_prefix("learning ") {
                Some(progress) => {
                    Reading::plain("learning", progress.replace('/', " of "), t.text_muted)
                }
                None => Reading::plain("", label, t.text_muted),
            };
        };
        let Some(v) = value else {
            return Reading::plain(
                "no reading",
                format!("base {}", fmt_ms(base.mean)),
                t.text_muted,
            );
        };

        // The floored σ Diagnose judges with, so a move under the σ floor
        // does not turn this tile red. The tile colours on σ alone: a move
        // under a rule's delta floor (a wired gateway from 2 to 9 ms) still
        // does, and `issue_behind` then has it say no issue was raised.
        let floor = app.diagnose.engine.settings().thresholds.sigma_floor();
        let sigma = base.sigma_floored(floor);
        let above = base.sigma_above(v, floor).unwrap_or(0.0);
        // Only deviation upward is interesting for a latency metric: a
        // resolver answering faster than baseline is not a finding.
        let severity = if above >= 3.0 {
            t.status_error
        } else if above >= 2.0 {
            t.status_warn
        } else {
            t.status_good
        };
        // How many times the usual, which needs no statistics to read. A move
        // that is large only against a tight baseline has no such number.
        let ratio = v / base.mean;
        let word = if above < 2.0 {
            "nominal".to_string()
        } else if ratio >= 10.0 {
            format!("{ratio:.0}× base")
        } else if ratio >= 2.0 {
            format!("{ratio:.1}× base")
        } else {
            format!("{above:.1}σ high")
        };
        Reading {
            word,
            detail: format!("base {} ±{}", fmt_ms(base.mean), fmt_ms(sigma)),
            severity,
        }
    }
}

/// A window length as people say it: `2m14s`, `4m`, `45s`.
fn fmt_window(secs: u64) -> String {
    match (secs / 60, secs % 60) {
        (0, s) => format!("{s}s"),
        (m, 0) => format!("{m}m"),
        (m, s) => format!("{m}m{s:02}s"),
    }
}

/// Milliseconds at the precision the number deserves: sub-10ms values carry a
/// decimal because 0.1 and 0.4 are different answers, above that they do not.
fn fmt_ms(v: f64) -> String {
    if v < 10.0 {
        format!("{v:.1}")
    } else {
        format!("{v:.0}")
    }
}

/// Wall-clock span covered by `samples` taken one per health probe.
fn probe_window_secs(app: &App, samples: usize) -> u64 {
    let tick_secs = (app.user_config.refresh_rate_ms / 1000).max(1);
    samples as u64 * tick_secs * crate::app::HEALTH_PROBE_TICKS as u64
}

/// A cell of the strip, before it is drawn.
struct HealthCell {
    label: &'static str,
    value: Option<String>,
    unit: &'static str,
    reading: Reading,
    history: Vec<u64>,
    /// Diagnose rules that would explain an alarm here, if one fired.
    rules: &'static [&'static str],
}

/// The five readings, in one panel.
///
/// `internet` separates "my router is fine, the line is down" from "my router
/// is down". Throughput is not here: it is the panel immediately below.
fn health_cells(app: &App) -> Vec<HealthCell> {
    let t = &app.theme;
    let hs = app.health_prober.status();
    let cfg = &app.config_collector.config;
    let gateway = cfg.gateway.clone().unwrap_or_default();
    let dns = cfg.primary_dns().unwrap_or_default();
    let rtt = |label, value: Option<f64>, subject: &str, metric, history: &_, rules| HealthCell {
        label,
        value: value.map(fmt_ms),
        unit: "ms",
        reading: Reading::baselined(app, subject, metric, value),
        history: rtt_history_to_u64(history),
        rules,
    };

    // Loss has no learned distribution: the only healthy value is zero, so
    // there is nothing to be σ away from. It says what window it measured
    // over instead, which is the thing a reader would otherwise assume wrong.
    //
    // And a probe that has not completed, or could not be sent, has no loss
    // figure at all. The cell says so, with the reason, instead of the 100%
    // that used to greet every fresh start and every host with ICMP blocked.
    let measured = [hs.gateway_loss.pct(), hs.dns_loss.pct()]
        .into_iter()
        .flatten()
        .reduce(f64::max);
    let loss = match measured {
        Some(pct) => {
            let (word, color) = if pct <= 0.0 {
                ("none", t.status_good)
            } else if pct < 1.0 {
                ("slight", t.status_good)
            } else if pct < 50.0 {
                ("losing", t.status_warn)
            } else {
                ("heavy", t.status_error)
            };
            // Clamped to the graph beside it: the label names the window the
            // reader is looking at, not everything retained behind it.
            let secs = probe_window_secs(app, hs.gateway_rtt_history.len()).min(KPI_WINDOW_SECS);
            Reading::plain(word, format!("{} window", fmt_window(secs)), color)
        }
        None => match hs.gateway_loss.note().or(hs.dns_loss.note()) {
            Some(why) => Reading::plain("unmeasured", why, t.text_muted),
            None => Reading::plain("", "probing", t.text_muted),
        },
    };

    // Retransmits per minute across every socket with tcp_info, and where they
    // are concentrated. "12/min spread over forty sockets" and "12/min all on
    // one" are different problems, and the second is the common one.
    let (per_min, worst) = session_retrans(app);
    let retrans = match worst {
        Some(w) => Reading::plain(
            w.process,
            format!(
                "{} {}",
                if w.share >= 0.8 { "all on" } else { "most on" },
                w.peer
            ),
            if per_min < 10.0 {
                t.status_warn
            } else {
                t.status_error
            },
        ),
        None => Reading::plain("none", "open sockets", t.status_good),
    };

    vec![
        rtt(
            "gateway",
            hs.gateway_rtt_ms,
            &gateway,
            "gateway.rtt",
            &hs.gateway_rtt_history,
            &["gateway."],
        ),
        rtt(
            "dns",
            hs.dns_rtt_ms,
            &dns,
            "dns.rtt_p50",
            &hs.dns_rtt_history,
            &["dns."],
        ),
        rtt(
            "internet",
            hs.internet_rtt_ms,
            "internet",
            "path.rtt",
            &hs.internet_rtt_history,
            &["path."],
        ),
        HealthCell {
            label: "loss",
            value: measured.map(|pct| format!("{pct:.0}")),
            unit: "%",
            reading: loss,
            history: rtt_history_to_loss(&hs.gateway_rtt_history),
            rules: &["path.high_loss", "gateway.unreachable"],
        },
        HealthCell {
            label: "retrans",
            value: Some(format!("{per_min:.0}")),
            unit: "/min",
            reading: retrans,
            history: Vec::new(),
            rules: &["tcp.retrans_burst"],
        },
    ]
}

/// ```text
/// ╭ health ──────────────────────────────── last 5m against each baseline ╮
/// │ gateway  1.1 ms      nominal │ dns      40 ms      33× base │ …       │
/// │ ⣀⣠⣠⣀⣠⣀⣄⣄⣀      base 1.6 ±0.7 │ ⣀⣀⣀⣀⣴⣷⣿⣿⣿      base 1.2 ±0.4 │ …       │
/// ╰───────────────────────────────────────────────────────────────────────╯
/// ```
fn render_health(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let cells = health_cells(app);
    let inner = widgets::Panel::new("health")
        .meta(format!(
            "last {} against each baseline",
            fmt_window(KPI_WINDOW_SECS)
        ))
        .fit(area.width)
        .render(f, t, area);
    if inner.height < 2 || inner.width < 40 {
        return;
    }
    // Health series advance once per probe.
    let probe_secs = probe_window_secs(app, 1);
    let edge = |i: usize| inner.x + (usize::from(inner.width) * i / cells.len()) as u16;
    for (i, cell) in cells.iter().enumerate() {
        let from = edge(i);
        if i > 0 {
            for y in inner.y..inner.bottom() {
                f.buffer_mut()[(from, y)]
                    .set_symbol("│")
                    .set_style(Style::default().fg(t.border));
            }
        }
        // A column of padding either side, and one for the rule.
        let x = from + if i > 0 { 2 } else { 1 };
        let area = Rect::new(x, inner.y, edge(i + 1).saturating_sub(x + 1), inner.height);
        render_health_cell(f, app, cell, probe_secs, area);
    }
}

fn render_health_cell(f: &mut Frame, app: &App, cell: &HealthCell, probe_secs: u64, area: Rect) {
    let t = &app.theme;
    let r = &cell.reading;
    let alarmed = r.severity == t.status_warn || r.severity == t.status_error;
    let word = Style::default().fg(r.severity);
    let word = if alarmed { word.bold() } else { word };
    let muted = Style::default().fg(t.text_muted);
    let value = vec![
        Span::styled(
            cell.value.clone().unwrap_or_else(|| "—".into()),
            Style::default().fg(t.text_primary).bold(),
        ),
        Span::styled(format!(" {}", cell.unit), muted),
    ];
    let row = |n: u16| Rect::new(area.x, area.y + n, area.width, 1);
    let width = usize::from(area.width);
    // Alarmed on a threshold with no confirmed issue is normal, and beside a
    // status line reading "no issues" it needs saying.
    let detail = if alarmed && !issue_behind(app, cell.rules) {
        "no issue raised"
    } else {
        r.detail.as_str()
    };

    // Stacked: the reading, then its verdict, then the baseline.
    if area.height >= 3 {
        f.render_widget(Paragraph::new(cell.label).style(muted), row(0));
        f.render_widget(Paragraph::new(Line::from(value)), row(1));
        let last = if r.word.is_empty() { detail } else { &r.word };
        let style = if r.word.is_empty() { muted } else { word };
        f.render_widget(
            Paragraph::new(truncate(last, width).to_string()).style(style),
            row(2),
        );
        return;
    }

    let mut left = vec![Span::styled(
        format!("{:<9}", cell.label),
        if alarmed { word } else { muted },
    )];
    left.extend(value);
    let used: usize = left
        .iter()
        .map(|s| crate::ui::text::width(&s.content))
        .sum();
    f.render_widget(Paragraph::new(Line::from(left)), row(0));
    let right = |f: &mut Frame, n: u16, text: &str, style: Style, room: usize| {
        let text = truncate(text, room);
        let w = crate::ui::text::width(&text) as u16;
        f.render_widget(
            Paragraph::new(text.to_string()).style(style),
            Rect::new(area.right() - w, area.y + n, w, 1),
        );
        w
    };
    right(f, 0, &r.word, word, width.saturating_sub(used + 1));
    let detail_w = right(f, 1, detail, muted, width);

    // The graph takes what the baseline left, down to a floor below which it
    // is noise rather than a trend.
    let spark_w = area.width.saturating_sub(detail_w + 2);
    if cell.history.is_empty() || spark_w < 8 {
        return;
    }
    // Onto the shared window, so a column is the same moment in every cell.
    let data = crate::graph::resample_recorded(
        &cell.history,
        probe_secs,
        KPI_WINDOW_SECS,
        usize::from(spark_w),
    );
    let drawn = data.len() as u16;
    let motion = crate::graph::Motion::keyed(("health", area.x, area.y)).scrolling(
        std::time::Duration::from_secs(probe_secs),
        std::time::Duration::from_secs(KPI_WINDOW_SECS),
        usize::from(spark_w) * crate::graph::samples_per_column(app.graph_style),
    );
    crate::graph::render_bucketed_with_max(
        f,
        Rect::new(area.x + spark_w - drawn, area.y + 1, drawn, 1),
        &data,
        crate::graph::settled(crate::graph::robust_max(&data, 0.95)),
        app.graph_style,
        if alarmed { r.severity } else { t.neutral() },
        app.graph_opts().moving(motion),
    );
}

/// Where the session's retransmits are concentrated.
struct RetransWorst {
    process: String,
    peer: String,
    share: f64,
}

/// Session retransmits per minute, and the peer carrying most of them.
///
/// `Connection::retransmits` is a per-socket total from `tcp_info`, so the rate
/// is that total over how long netwatch has been watching. Sockets that closed
/// before this sample are not counted — the number describes what is open now,
/// which is what the tile's second line says.
fn session_retrans(app: &App) -> (f64, Option<RetransWorst>) {
    let conns = app.connection_collector.connections();
    let total: u64 = conns.iter().map(|c| c.retransmits as u64).sum();
    if total == 0 {
        return (0.0, None);
    }
    let minutes = (app.session_started_at.elapsed().as_secs_f64() / 60.0).max(1.0 / 60.0);

    let worst = conns
        .iter()
        .filter(|c| c.retransmits > 0)
        .max_by_key(|c| c.retransmits)
        .map(|c| RetransWorst {
            process: owner(c.process_name.as_deref(), c.pid),
            peer: remote_host_only(&c.remote_addr),
            share: c.retransmits as f64 / total as f64,
        });
    (total as f64 / minutes, worst)
}

/// Whether Diagnose has an open Issue behind a cell's alarm colour.
///
/// A cell alarms on a threshold; Diagnose opens an issue only once a
/// condition has been confirmed across samples and its rule has the evidence
/// it needs. The two disagreeing is normal and often correct — but a red
/// border beside a status line reading "no issues" is a contradiction on
/// screen, so the tile says which of the two it is. An Observation, such as a
/// route change that added 20 ms or less, does not count: the status line
/// does not count it either.
fn issue_behind(app: &App, rules: &[&str]) -> bool {
    app.diagnose
        .engine
        .primary_issues()
        .iter()
        .any(|i| rules.iter().any(|r| i.rule.starts_with(r)))
}

// ── Mid section: Active Interface + Throughput ──────────────

/// Narrowest useful interfaces panel: a 12-column name, a full 15-character
/// IPv4, two rate columns, the status dot and the borders.
const IFACE_MIN_W: u16 = 52;

/// Widest. Past this the address column is padding — an IPv4 has been fully
/// visible since [`IFACE_MIN_W`], and the rates are fixed-width.
const IFACE_MAX_W: u16 = 68;

/// Narrowest connections panel that still draws its table: 67 columns of
/// fixed fields, 20 elastic for the remote and app names, and its borders.
const CONN_MIN_W: u16 = 89;

/// Narrowest screen that fits both on one row.
const IFACE_BESIDE_CONNS_MIN_W: u16 = CONN_MIN_W + IFACE_MIN_W;

/// How much of a row the interfaces panel takes.
///
/// A third, bounded. Fixed at its minimum it left a wide terminal spending
/// every extra column on the connections table, which already has two elastic
/// columns and does not need a third share; capped, it stops the address
/// column growing into a void once the address is fully visible.
fn iface_width(total: u16) -> u16 {
    (total / 3).clamp(IFACE_MIN_W, IFACE_MAX_W)
}

fn render_mid_section(f: &mut Frame, app: &App, area: Rect, iface_beside_conns: bool) {
    if iface_beside_conns {
        // The graph takes the whole row: more columns is literally more
        // samples on screen.
        render_throughput_chart(f, app, area);
        return;
    }
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Min(40),
            Constraint::Length(iface_width(area.width)),
        ])
        .split(area);

    render_throughput_chart(f, app, cols[0]);
    render_interfaces(f, app, cols[1]);
}

fn render_bottom_section(
    f: &mut Frame,
    app: &App,
    area: Rect,
    iface_beside_conns: bool,
    timeline_under_interfaces: bool,
) {
    if !iface_beside_conns {
        render_connections(f, app, area);
        return;
    }
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Min(40),
            Constraint::Length(iface_width(area.width)),
        ])
        .split(area);

    render_connections(f, app, cols[0]);
    // The stacked pair needs a panel's worth of rows each. Below that the
    // timeline's own guard would blank its contents and leave an empty
    // bordered box under interfaces, which is worse than no timeline.
    if !timeline_under_interfaces || cols[1].height < IFACE_MIN_ROWS + TIMELINE_ROWS {
        render_interfaces(f, app, cols[1]);
        return;
    }

    // Interfaces takes what its rows need; the timeline takes the rest. Sized
    // the other way round, a host with one interface left a panel of empty
    // bordered space above a timeline squeezed into its minimum.
    let iface_rows = interfaces_height(app, cols[1].height);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(iface_rows),
            Constraint::Min(TIMELINE_ROWS),
        ])
        .split(cols[1]);
    render_interfaces(f, app, rows[0]);
    render_timeline(f, app, rows[1]);
}

/// Rows the interfaces panel needs: a border pair, the header, one row per
/// interface that is up, and the idle summary line.
///
/// Capped so that the timeline below it always gets its minimum, and floored
/// at a panel that can still show its header — below that the panel's own
/// guard blanks it.
fn interfaces_height(app: &App, available: u16) -> u16 {
    let interfaces = app.traffic.interfaces();
    let up = active_ifaces(&interfaces, &app.interface_info).len() as u16;
    interfaces_height_for(up, available)
}

/// Split out from [`interfaces_height`] so the arithmetic is testable without
/// an `App`.
fn interfaces_height_for(up: u16, available: u16) -> u16 {
    // Border pair, header, one row per interface that is up, idle summary.
    let wanted = 2 + 1 + up + 1;
    wanted.clamp(
        IFACE_MIN_ROWS,
        available.saturating_sub(TIMELINE_ROWS).max(IFACE_MIN_ROWS),
    )
}

/// Whether the two halves of the throughput mirror need their own scales.
///
/// Both directions have to be carrying something: one idle direction renders
/// as an empty half either way, and splitting there would magnify noise into
/// a full-height bar.
pub(crate) fn split_scale(rx_peak: u64, tx_peak: u64) -> bool {
    if rx_peak == 0 || tx_peak == 0 {
        return false;
    }
    rx_peak / tx_peak >= SPLIT_SCALE_RATIO || tx_peak / rx_peak >= SPLIT_SCALE_RATIO
}

fn render_throughput_chart(f: &mut Frame, app: &App, area: Rect) {
    let interfaces = app.traffic.interfaces();
    let actives = active_ifaces(&interfaces, &app.interface_info);
    let chart = Throughput {
        name: actives
            .first()
            .map_or(widgets::NO_VALUE, |i| i.name.as_str()),
        rx: aggregate_rx(&actives),
        tx: aggregate_tx(&actives),
        rx_rate: actives.iter().map(|i| i.rx_rate).sum(),
        tx_rate: actives.iter().map(|i| i.tx_rate).sum(),
        badge: Some(crate::app::Tab::Interfaces),
    };
    render_throughput(f, app, area, chart);
}

/// What [`render_throughput`] draws.
pub(super) struct Throughput<'a> {
    /// Beside the title.
    pub name: &'a str,
    pub rx: Vec<u64>,
    pub tx: Vec<u64>,
    pub rx_rate: f64,
    pub tx_rate: f64,
    pub badge: Option<crate::app::Tab>,
}

/// Throughput, mirrored around a shared zero line.
///
/// Two things were wrong with the stacked version. It drew rx and tx as
/// separate graphs each autoscaled to its own peak, so a 7 MB/s download and a
/// 2 MB/s upload rendered the same height — the one comparison the panel
/// exists to support was the one it could not be used for. And it had no
/// y-axis at all, so no height meant a rate.
///
/// Now both series share one maximum, rx grows up from the middle and tx grows
/// down, and the axis is labelled at the top, the zero line and the bottom.
///
/// The one exception is a very lopsided link. At 16 MB/s down and 61 KB/s up
/// the entire tx half falls below a single row, so half the panel renders
/// empty and "almost idle" cannot be told from "nothing at all". Past
/// [`SPLIT_SCALE_RATIO`] the halves take their own maxima, and the axis
/// labels — which then differ — are what says so.
pub(super) fn render_throughput(f: &mut Frame, app: &App, area: Rect, chart: Throughput<'_>) {
    let t = &app.theme;
    let Throughput {
        name,
        rx: agg_rx,
        tx: agg_tx,
        rx_rate: total_rx,
        tx_rate: total_tx,
        badge,
    } = chart;
    let peak = agg_rx
        .iter()
        .chain(agg_tx.iter())
        .copied()
        .max()
        .unwrap_or(0);
    let rx_peak = agg_rx.iter().copied().max().unwrap_or(0);
    let tx_peak = agg_tx.iter().copied().max().unwrap_or(0);
    // Split only when the quieter direction would otherwise be invisible, and
    // only when it has something to show: two empty halves are still better
    // read against one scale.
    let split = split_scale(rx_peak, tx_peak);
    let mean = {
        let n = agg_rx.len() + agg_tx.len();
        if n == 0 {
            0
        } else {
            (agg_rx.iter().sum::<u64>() + agg_tx.iter().sum::<u64>()) / n as u64
        }
    };

    let log = app.ui.dashboard_log_scale;
    let meta = vec![
        Span::styled("▲ rx ", Style::default().fg(t.rx_rate)),
        Span::styled(
            widgets::format_bytes_rate(total_rx),
            Style::default().fg(t.rx_rate).bold(),
        ),
        Span::styled("  ▼ tx ", Style::default().fg(t.tx_rate)),
        Span::styled(
            widgets::format_bytes_rate(total_tx),
            Style::default().fg(t.tx_rate).bold(),
        ),
        Span::styled(
            format!(
                "   peak {} · avg {}   ",
                widgets::format_bytes_rate(peak as f64),
                widgets::format_bytes_rate(mean as f64)
            ),
            Style::default().fg(t.text_muted),
        ),
        Span::styled("t", Style::default().fg(t.key_hint).bold()),
        Span::styled(
            format!(" scale: {}", if log { "log" } else { "linear" }),
            Style::default().fg(t.text_muted),
        ),
    ];

    // The interface's own tab is where this graph's detail lives — driver,
    // queues, qdisc, per-direction counters — so `3` is what the badge means.
    let mut title = vec![Span::styled(
        "throughput",
        Style::default().fg(t.title()).bold(),
    )];
    if !name.is_empty() {
        title.push(Span::styled(
            format!(" {name}"),
            Style::default().fg(t.text_muted),
        ));
    }
    let mut panel = widgets::Panel::styled(title).meta_styled(meta);
    if let Some(tab) = badge {
        panel = panel.tab_badge(tab);
    }
    let inner = panel.fit(area.width).render(f, t, area);

    // One row for the x-axis, and a y-axis gutter wide enough for the largest
    // label the scale will produce.
    if inner.height < 4 || inner.width < 12 {
        return;
    }
    let axis_label = widgets::format_bytes_total(peak.max(1));
    let gutter = (axis_label.chars().count() as u16 + 1).max(4);
    let plot = Rect {
        x: inner.x + gutter,
        y: inner.y,
        width: inner.width.saturating_sub(gutter),
        height: inner.height - 1,
    };

    // Both halves share one maximum — that is the point of the mirror — and
    // one zero line, which the graph module owns so the two halves cannot
    // each draw their own.
    let axis_scale = |v: u64| {
        if log {
            log_scale(v)
        } else {
            v.max(1)
        }
    };
    let (rx_scale, tx_scale) = if split {
        (axis_scale(rx_peak), axis_scale(tx_peak))
    } else {
        (axis_scale(peak), axis_scale(peak))
    };
    let rx_plot = maybe_log(&agg_rx, log);
    let tx_plot = maybe_log(&agg_tx, log);
    let rx_h = crate::graph::render_mirrored_scaled(
        f.buffer_mut(),
        plot,
        &rx_plot,
        &tx_plot,
        rx_scale,
        tx_scale,
        app.graph_style,
        t.rx_rate,
        t.tx_rate,
        app.graph_opts(),
    );
    let tx_h = plot.height - rx_h;
    widgets::render_record_start(f, app, plot, plot.y + rx_h.max(1) - 1, agg_rx.len());

    // y-axis: peak at the top, zero on the shared line, peak again at the
    // bottom — the bottom half is tx growing downward, not a negative rate.
    let mut label = |y: u16, text: String| {
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                text,
                Style::default().fg(t.text_muted),
            ))),
            Rect {
                x: inner.x,
                y,
                width: gutter,
                height: 1,
            },
        );
    };
    // On a split scale the two labels differ, which is the only signal that
    // the halves are no longer to the same scale. Keep both.
    let rx_label = if split {
        widgets::format_bytes_total(rx_peak.max(1))
    } else {
        axis_label.clone()
    };
    let tx_label = if split {
        widgets::format_bytes_total(tx_peak.max(1))
    } else {
        axis_label
    };
    label(inner.y, rx_label);
    if rx_h > 0 {
        label(inner.y + rx_h - 1, "0".to_string());
    }
    if tx_h > 1 {
        label(inner.y + rx_h + tx_h - 1, tx_label);
    }

    // x-axis, derived from how many samples the plot is actually showing.
    //
    // Capacity depends on the style: braille carries two samples per column,
    // blocks one. Getting that wrong halves or doubles the window the axis
    // claims — it read `-15s` over thirty seconds of data.
    let secs = crate::graph::axis_window_secs(
        plot.width,
        app.graph_style,
        app.user_config.refresh_rate_ms,
    );
    let axis_y = inner.y + inner.height - 1;
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(
            crate::graph::time_axis(plot.width, secs),
            Style::default().fg(t.text_muted),
        ))),
        Rect {
            x: plot.x,
            y: axis_y,
            width: plot.width,
            height: 1,
        },
    );
    render_onset(f, app, plot, axis_y);
}

/// Where the worst open issue began, on a chart whose right edge is now: did
/// the traffic change when the trouble started?
fn render_onset(f: &mut Frame, app: &App, plot: Rect, axis_y: u16) {
    let t = &app.theme;
    let Some(issue) = app
        .diagnose
        .engine
        .primary_issues()
        .into_iter()
        .find(|i| !matches!(i.state, crate::diagnose::issue::IssueState::Muted { .. }))
    else {
        return;
    };
    let now = std::time::Instant::now();
    let Some(opened) = crate::ui::timeline_tracks::issue_opened(app, issue, now) else {
        return;
    };
    let tick = u128::from(app.user_config.refresh_rate_ms.max(1));
    let samples = now.saturating_duration_since(opened).as_millis() / tick;
    let back = samples / crate::graph::samples_per_column(app.graph_style) as u128;
    let Some(x) = u16::try_from(back)
        .ok()
        .and_then(|back| (plot.width - 1).checked_sub(back))
    else {
        return;
    };
    let style = Style::default().fg(crate::ui::diagnose::severity_color(issue.severity, t));
    let buf = f.buffer_mut();
    for y in plot.y..plot.bottom() {
        buf[(plot.x + x, y)].set_symbol("│").set_style(style);
    }
    let title = format!(
        "{} {}",
        crate::diagnose::issue::short_time(&issue.since),
        issue.title
    );
    // Right of the mark, or left of it when the mark is new and by the edge.
    let after = usize::from(plot.width - x);
    let right = format!("▲ {title} ");
    let left = format!(" {title} ▲");
    let (text, at) = if crate::ui::text::width(&right) <= after {
        (right, plot.x + x)
    } else {
        let w = crate::ui::text::width(&left) as u16;
        match (x + 1).checked_sub(w) {
            Some(from) => (left, plot.x + from),
            None => ("▲".to_string(), plot.x + x),
        }
    };
    let w = crate::ui::text::width(&text) as u16;
    f.render_widget(
        Paragraph::new(text).style(style),
        Rect::new(at, axis_y, w, 1),
    );
}

/// Connections, ordered by concern.
///
/// v0.29 sorted by rx rate, which answers "what is busiest" — a question the
/// Stats tab already answers better. On a screen whose job is to say whether
/// anything is wrong, the socket doing 4 MB/s cleanly matters less than the
/// one doing 2 MB/s with a collapsed window, so the verdict leads the sort and
/// the rate breaks ties within it.
///
/// The `app` column is the other half: `10.88.0.3:80` and
/// `http get /blob.bin` are the same row, and only one of them tells you what
/// the machine is doing.
fn render_connections(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let groups = connection_groups(app);
    let conns: usize = groups.iter().map(|g| g.count).sum();
    let no_rates = widgets::capture_failure(app).is_some()
        && groups
            .iter()
            .flat_map(|g| g.conns.iter())
            .all(|c| c.rx_rate.is_none() && c.tx_rate.is_none() && c.rtt_ms.is_none());
    let trouble: usize = groups
        .iter()
        .flat_map(|g| g.conns.iter())
        .filter(|c| c.concern > 0)
        .map(|c| c.count)
        .sum();
    let mut meta = vec![Span::styled(
        format!("{conns} open"),
        Style::default().fg(t.text_muted),
    )];
    meta.push(if trouble > 0 {
        Span::styled(
            format!(
                " · {trouble} {} attention",
                if trouble == 1 { "needs" } else { "need" }
            ),
            Style::default().fg(t.status_warn),
        )
    } else {
        Span::styled(" · busiest first", Style::default().fg(t.text_muted))
    });

    let inner = widgets::Panel::new("connections")
        .tab_badge(crate::app::Tab::Connections)
        .meta_styled(meta)
        .fit(area.width)
        .render(f, t, area);

    if inner.height < 2 || inner.width < 40 {
        return;
    }

    // Fixed columns from the right, so the two elastic ones — remote and app —
    // share whatever is left rather than each guessing.
    const PROC: u16 = 16;
    const RATE: u16 = 10;
    const RTT: u16 = 8;
    const RETR: u16 = 6;
    // `receiver-limited` is the longest verdict at 16, plus a column of gap.
    const VERDICT: u16 = 17;

    // Which columns this frame can afford. Index order is the header's.
    //
    // Two things take columns away. With capture off nothing can measure a
    // per-connection rate or round trip, and three columns of `–` on every
    // row are the tool failing quietly: they go, and the panel's metadata
    // says why. And a narrow terminal used to blank the whole table rather
    // than squeeze it, which at 80 columns left a titled, empty box as the
    // dashboard's largest panel. Columns now drop in the order a reader can
    // best do without them, and the table is drawn with what is left.
    const NAMES: [&str; 10] = [
        "process", "remote", "app", "conns", "state", "rx/s", "tx/s", "rtt", "retr", "verdict",
    ];
    const CONNS: u16 = 7;
    const STATE: u16 = 12;
    const FIXED: [u16; 10] = [PROC, 0, 0, CONNS, STATE, RATE, RATE, RTT, RETR, VERDICT];
    let any = |f: fn(&ConnRow) -> bool| groups.iter().flat_map(|g| g.conns.iter()).any(f);
    let mut keep = [true; 10];
    if no_rates {
        keep[5] = false;
        keep[6] = false;
        keep[7] = false;
    } else {
        // The state is what is left to say about a socket nobody can measure.
        keep[4] = false;
    }
    // A column that would say "nothing here" on every row is left out until a
    // row has something to put in it.
    keep[2] = any(|c| !c.app.is_empty());
    keep[3] = groups.iter().any(|g| g.count > 1);
    keep[8] = any(|c| c.retrans > 0);
    keep[9] = any(|c| c.verdict.is_some());
    let fixed_of =
        |keep: &[bool; 10]| -> u16 { (0..10).filter(|&i| keep[i]).map(|i| FIXED[i]).sum() };
    // Least to most missed.
    for drop in [3usize, 4, 8, 9, 7, 6, 5] {
        if inner.width > fixed_of(&keep) + 20 {
            break;
        }
        keep[drop] = false;
    }
    let elastic = inner.width.saturating_sub(fixed_of(&keep) + 2);
    if elastic < 12 {
        return;
    }
    // Under ~36 columns two elastic names are two truncated names.
    if elastic < 36 {
        keep[2] = false;
    }
    let remote_w = if keep[2] { elastic * 2 / 5 } else { elastic };
    let app_w = elastic - remote_w;

    let widths: Vec<Constraint> = [
        PROC, remote_w, app_w, CONNS, STATE, RATE, RATE, RTT, RETR, VERDICT,
    ]
    .into_iter()
    .zip(keep)
    .filter(|&(_, k)| k)
    .map(|(w, _)| Constraint::Length(w))
    .collect();

    let header = Row::new(
        NAMES
            .into_iter()
            .zip(keep)
            .filter(|&(_, k)| k)
            .map(|(h, _)| {
                // Over their numbers, which are set from the right.
                let right = matches!(h, "conns" | "rx/s" | "tx/s" | "rtt" | "retr");
                let gap = if h == "conns" { "  " } else { "" };
                Cell::from(Line::from(format!("{h}{gap}")).alignment(if right {
                    Alignment::Right
                } else {
                    Alignment::Left
                }))
                .style(Style::default().fg(t.text_muted))
            }),
    );

    let height = inner.height.saturating_sub(1) as usize;
    // The key handlers number the rows as they were drawn.
    app.ui.dashboard_fold.rows.set(height);
    let all = dash_rows(&groups, &app.ui.dashboard_fold);
    // Keep the cursor on screen, through the same windowing the tabs use.
    // With no cursor the panel stays anchored at the top, which is what a
    // reader who never pressed an arrow key expects to see.
    let selected = app
        .ui
        .scroll
        .dashboard_conn_scroll
        .map(|i| i.min(all.len().saturating_sub(1)));
    let first = selected
        .map(|i| crate::ui::tree::window_top(i, all.len(), height))
        .unwrap_or(0);

    let body: Vec<Row> =
        all.iter()
            .enumerate()
            .skip(first)
            .take(height)
            .map(|(i, dr)| {
                let is_selected = selected == Some(i);
                let highlight = if is_selected {
                    Style::default().bg(t.selection_bg)
                } else {
                    Style::default()
                };
                if matches!(dr, DashRow::Note { .. }) {
                    // Written across the columns once the table is down.
                    return Row::new([Cell::default()]).style(highlight);
                }
                let cells = ConnCells::new(dr, PROC as usize - 1);
                let r = &cells;
                let rate = |v: Option<f64>, color: Color| match v {
                    Some(x) if x >= 1.0 => Cell::from(
                        Line::from(Span::styled(
                            widgets::format_bytes_rate(x),
                            Style::default().fg(color),
                        ))
                        .alignment(Alignment::Right),
                    ),
                    _ => Cell::from(
                        Line::from(Span::styled(
                            widgets::NO_VALUE,
                            Style::default().fg(t.text_muted),
                        ))
                        .alignment(Alignment::Right),
                    ),
                };
                let cells = vec![
                    Cell::from(r.process.clone()).style(if r.bold {
                        Style::default().fg(t.text_primary).bold()
                    } else {
                        Style::default().fg(t.text_primary)
                    }),
                    Cell::from(truncate(&r.remote, (remote_w as usize).saturating_sub(1))).style(
                        Style::default().fg(if r.muted_remote {
                            // A count is not an address. Dimming it keeps the
                            // column scannable as "where is this going".
                            t.text_muted
                        } else {
                            t.text_secondary
                        }),
                    ),
                    Cell::from(truncate(&r.app, (app_w as usize).saturating_sub(1)))
                        .style(Style::default().fg(t.text_muted)),
                    Cell::from(Line::from(format!("{}  ", r.count)).alignment(Alignment::Right))
                        .style(Style::default().fg(if r.count > 1 {
                            t.text_secondary
                        } else {
                            t.text_muted
                        })),
                    Cell::from(r.state.clone()).style(Style::default().fg(t.text_muted)),
                    rate(r.rx_rate, t.rx_rate),
                    rate(r.tx_rate, t.tx_rate),
                    Cell::from(
                        Line::from(Span::styled(
                            match r.rtt_ms {
                                Some(v) => format!("{}ms", fmt_ms(v)),
                                None => widgets::NO_VALUE.to_string(),
                            },
                            Style::default().fg(t.text_primary),
                        ))
                        .alignment(Alignment::Right),
                    ),
                    Cell::from(
                        Line::from(Span::styled(
                            if r.retrans == 0 {
                                "0".to_string()
                            } else {
                                r.retrans.to_string()
                            },
                            Style::default().fg(if r.retrans > 0 {
                                t.status_warn
                            } else {
                                t.text_muted
                            }),
                        ))
                        .alignment(Alignment::Right),
                    ),
                    match r.verdict {
                        Some(v) => Cell::from(Line::from(widgets::socket_verdict_chip(t, v))),
                        None => Cell::from(Line::from(Span::styled(
                            widgets::NO_VALUE,
                            Style::default().fg(t.text_muted),
                        ))),
                    },
                ];
                Row::new(
                    cells
                        .into_iter()
                        .zip(keep)
                        .filter(|&(_, k)| k)
                        .map(|(c, _)| c),
                )
                .style(highlight)
            })
            .collect();

    let table = Rect {
        x: inner.x + 1,
        width: inner.width.saturating_sub(2),
        ..inner
    };
    f.render_widget(Table::new(body, widths).header(header), table);
    for (n, row) in all.iter().skip(first).take(height).enumerate() {
        let DashRow::Note { text, .. } = row else {
            continue;
        };
        let at = Rect::new(table.x + 2, table.y + 1 + n as u16, table.width - 2, 1);
        let text = format!("└ {text}");
        f.render_widget(
            Paragraph::new(truncate(&text, usize::from(at.width)).to_string())
                .style(Style::default().fg(t.text_secondary)),
            at,
        );
    }
}

/// The sockets that are nobody's news: folded at the bottom, by what they are.
const CLOSING: &str = "closing";
const NO_OWNER: &str = "no owner";
const LOOPBACK: &str = "loopback";

/// A process as this panel names it.
fn owner(name: Option<&str>, pid: Option<u32>) -> String {
    if name.is_none() && pid.is_none() {
        NO_OWNER.to_string()
    } else {
        crate::collectors::connections::process_label(name, pid)
    }
}

/// One row of the dashboard's connections panel: what a process has open to
/// one remote.
struct ConnRow {
    process: String,
    /// One of the folded kinds rather than a process.
    quiet: bool,
    /// Sockets this row stands for.
    count: usize,
    /// The kernel's state, shortened. Blank when the sockets differ.
    state: String,
    remote: String,
    app: String,
    rx_rate: Option<f64>,
    tx_rate: Option<f64>,
    rtt_ms: Option<f64>,
    retrans: u32,
    verdict: Option<crate::diagnose::detectors::SocketVerdict>,
    concern: u8,
}

/// Build the rows, worst first.
///
/// Listeners and closed sockets are excluded rather than folded here: this is
/// the dashboard's summary of live traffic, and the Connections tab is where
/// the full set with its folded listener row lives.
fn connection_rows(app: &App) -> Vec<ConnRow> {
    let conns = app.connection_collector.connections();
    let verdicts = app.diagnose.sampler.socket_verdicts(&conns);
    let mut rows: Vec<ConnRow> = conns
        .iter()
        .filter(|c| c.state != "LISTEN" && c.state != "CLOSED" && !c.remote_addr.is_empty())
        // A UDP socket open to anyone is not a connection to `0.0.0.0`.
        .filter(|c| !c.remote_addr.ends_with(":*"))
        .map(|c| {
            let verdict = verdicts.for_row(c);
            let concern = verdict
                .filter(|v| widgets::needs_attention(*v))
                .map_or(0, widgets::socket_verdict_concern);
            // Trouble is never filed under a fold, whoever owns the socket.
            let kind = if concern > 0 {
                None
            } else if matches!(
                c.state.as_str(),
                "TIME_WAIT"
                    | "FIN_WAIT1"
                    | "FIN_WAIT2"
                    | "FIN_WAIT_1"
                    | "FIN_WAIT_2"
                    | "CLOSING"
                    | "LAST_ACK"
            ) {
                Some(CLOSING)
            } else if crate::app::addr_parts(&c.remote_addr)
                .0
                .is_some_and(crate::collectors::flow_log::is_loopback)
            {
                Some(LOOPBACK)
            } else if c.process_name.is_none() && c.pid.is_none() {
                Some(NO_OWNER)
            } else {
                None
            };
            ConnRow {
                process: kind
                    .map_or_else(|| owner(c.process_name.as_deref(), c.pid), str::to_string),
                quiet: kind.is_some(),
                count: 1,
                state: short_state(&c.state),
                remote: c.remote_addr.clone(),
                app: dpi_hostname(&c.app_protocol).unwrap_or_default(),
                rx_rate: c.rx_rate,
                tx_rate: c.tx_rate,
                rtt_ms: c.handshake_rtt_us.map(|us| us / 1000.0),
                retrans: c.retransmits,
                verdict,
                concern,
            }
        })
        .collect();

    rows.sort_by(by_concern);
    rows
}

fn short_state(state: &str) -> String {
    match state {
        "ESTABLISHED" => "estab".to_string(),
        other => other.to_lowercase().replace('_', "-"),
    }
}

/// One row per remote. Fifty sockets to one server were fifty rows with one
/// address, so a group with them in could not be opened on this screen. A
/// socket that needs attention keeps a row of its own.
fn by_remote(conns: Vec<ConnRow>) -> Vec<ConnRow> {
    let mut at: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    let mut out: Vec<ConnRow> = Vec::new();
    let add = |a: Option<f64>, b: Option<f64>| match (a, b) {
        (Some(a), Some(b)) => Some(a + b),
        (a, b) => a.or(b),
    };
    for c in conns {
        if c.concern > 0 {
            out.push(c);
            continue;
        }
        let key = (c.remote.clone(), c.app.clone());
        if let Some(row) = at.get(&key).map(|&i| &mut out[i]) {
            row.count += c.count;
            row.rx_rate = add(row.rx_rate, c.rx_rate);
            row.tx_rate = add(row.tx_rate, c.tx_rate);
            row.rtt_ms = match (row.rtt_ms, c.rtt_ms) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            row.retrans += c.retrans;
            if row.state != c.state {
                row.state.clear();
            }
            if verdict_rank(c.verdict) > verdict_rank(row.verdict) {
                row.verdict = c.verdict;
            }
            continue;
        }
        at.insert(key, out.len());
        out.push(c);
    }
    out.sort_by(by_concern);
    out
}

/// Any verdict over none, then by how loudly it asks to be looked at.
fn verdict_rank(v: Option<crate::diagnose::detectors::SocketVerdict>) -> u8 {
    v.map_or(0, |v| 1 + widgets::socket_verdict_concern(v))
}

/// The cells one panel line draws, whether it came from a group or a socket.
///
/// Rendering reads this rather than branching on group-or-not at every
/// column: the two shapes differ in three cells, not nine.
struct ConnCells {
    count: usize,
    state: String,
    /// Already fitted to the column, chevron or indent included — truncating
    /// afterwards would eat the glyph that says the row is foldable.
    process: String,
    remote: String,
    app: String,
    /// True when `remote` is a rollup count rather than an address.
    muted_remote: bool,
    /// Headers carry the row's weight; children sit at normal intensity
    /// beneath, the same relationship the Connections tree draws.
    bold: bool,
    rx_rate: Option<f64>,
    tx_rate: Option<f64>,
    rtt_ms: Option<f64>,
    retrans: u32,
    verdict: Option<crate::diagnose::detectors::SocketVerdict>,
}

impl ConnCells {
    fn new(row: &DashRow<'_>, proc_w: usize) -> Self {
        match row {
            DashRow::Group { group, collapsed } => Self {
                process: format!(
                    "{} {}",
                    if *collapsed { "▶" } else { "▼" },
                    truncate(&group.process, proc_w.saturating_sub(2))
                ),
                remote: match group.process.as_str() {
                    CLOSING if group.quiet => "finished, the kernel is waiting them out".into(),
                    LOOPBACK if group.quiet => "within this machine".into(),
                    _ => format!(
                        "{} conns to {}",
                        group.count,
                        widgets::plural(group.hosts, "host")
                    ),
                },
                app: String::new(),
                count: group.count,
                state: String::new(),
                muted_remote: true,
                bold: true,
                rx_rate: group.rx_rate,
                tx_rate: group.tx_rate,
                rtt_ms: group.rtt_ms,
                retrans: group.retrans,
                verdict: group.verdict,
            },
            DashRow::Solo { group, conn } => Self {
                // Two columns of lead-in so solo rows line up with the group
                // names beside them rather than with their chevrons.
                process: format!("  {}", truncate(&group.process, proc_w.saturating_sub(2))),
                ..Self::from_conn(conn)
            },
            // The header already named the process. Restating it on every
            // child is exactly what the grouping removed.
            DashRow::Child { conn, .. } => Self {
                process: String::new(),
                ..Self::from_conn(conn)
            },
            // Drawn across the columns, not in them.
            DashRow::Note { .. } => unreachable!("a note has no cells"),
        }
    }

    fn from_conn(conn: &ConnRow) -> Self {
        Self {
            process: String::new(),
            count: conn.count,
            state: conn.state.clone(),
            remote: conn.remote.clone(),
            app: conn.app.clone(),
            muted_remote: false,
            bold: false,
            rx_rate: conn.rx_rate,
            tx_rate: conn.tx_rate,
            rtt_ms: conn.rtt_ms,
            retrans: conn.retrans,
            verdict: conn.verdict,
        }
    }
}

/// One line of the connections panel: a process group, or a lone socket.
///
/// The Connections tab learned this first — a flat table spends the widest
/// column repeating the string above it, and `claude` down eleven consecutive
/// rows is how the process column ends up too narrow to spell
/// `Google Chrome Helper`. The dashboard has less room than that tab, not
/// more, so groups here stay rolled up: the panel's job is "is anything
/// wrong", and the tab is where you go to open one up.
struct ConnProcess {
    process: String,
    /// A row per remote, worst first. Length 1 renders as a plain connection
    /// row: a rollup of one hides an address to say nothing in its place.
    conns: Vec<ConnRow>,
    /// Sockets in all of them.
    count: usize,
    /// Folded at the bottom, and never opened to fill the panel.
    quiet: bool,
    rx_rate: Option<f64>,
    tx_rate: Option<f64>,
    /// Best (lowest) handshake RTT in the group.
    rtt_ms: Option<f64>,
    retrans: u32,
    /// The group's worst verdict, so a rollup never hides a problem that
    /// would be visible on a row of its own.
    verdict: Option<crate::diagnose::detectors::SocketVerdict>,
    concern: u8,
    /// Distinct remote hosts, which is what makes a rollup worth reading:
    /// forty sockets to one host and forty to forty hosts are not the same
    /// row.
    hosts: usize,
}

/// One line of the connections panel.
///
/// A process with a single socket is a `Solo`, not a header with one child:
/// a fold control that reveals exactly one row costs a keystroke to learn
/// nothing, and the rollup would replace a remote address with `1 conn`.
enum DashRow<'a> {
    Group {
        group: &'a ConnProcess,
        collapsed: bool,
    },
    Solo {
        group: &'a ConnProcess,
        conn: &'a ConnRow,
    },
    Child {
        group: &'a ConnProcess,
        conn: &'a ConnRow,
    },
    /// What the verdict on the row above means.
    Note {
        group: &'a ConnProcess,
        text: String,
    },
}

/// Which groups are open. What the reader said holds; otherwise the panel
/// opens as many as it has rows for, busiest first. Folded, a quiet machine
/// was six rows and a third of the screen with nothing in it.
#[derive(Default)]
pub struct DashFold {
    all: Option<bool>,
    said: std::collections::HashMap<String, bool>,
    /// Rows the panel had when it was last drawn.
    rows: std::cell::Cell<usize>,
}

impl DashFold {
    /// Whether the reader closed (or opened) this group.
    fn collapsed(&self, process: &str) -> Option<bool> {
        self.said.get(process).copied().or(self.all)
    }

    fn set(&mut self, process: &str, collapsed: bool) {
        self.said.insert(process.to_string(), collapsed);
    }

    fn set_all(&mut self, collapsed: bool) {
        self.said.clear();
        self.all = Some(collapsed);
    }
}

impl DashRow<'_> {
    /// The process this row belongs to — the same answer for a header and
    /// for any row beneath it, which is what lets `space` fold the group you
    /// are standing inside.
    fn process(&self) -> &str {
        match self {
            DashRow::Group { group, .. }
            | DashRow::Solo { group, .. }
            | DashRow::Child { group, .. }
            | DashRow::Note { group, .. } => &group.process,
        }
    }

    /// Whether folding this row's group does anything.
    fn foldable(&self) -> bool {
        match self {
            DashRow::Solo { .. } => false,
            DashRow::Note { group, .. } => group.conns.len() > 1,
            _ => true,
        }
    }
}

/// Flatten groups into the visible row list, honouring fold state.
///
/// Single definition of "what is row N" for the renderer and the key
/// handlers, the same discipline `ui::tree::flatten` enforces on the tabs.
fn dash_rows<'a>(groups: &'a [ConnProcess], fold: &DashFold) -> Vec<DashRow<'a>> {
    let children = |g: &ConnProcess| if g.conns.len() > 1 { g.conns.len() } else { 0 };
    let notes = |g: &ConnProcess| g.conns.iter().filter(|c| c.concern > 0).count();
    // What is drawn whatever is decided below.
    let drawn: usize = groups
        .iter()
        .map(|g| match fold.collapsed(&g.process) {
            Some(false) => 1 + children(g) + notes(g),
            _ => 1 + notes(g).min(1),
        })
        .sum();
    let mut spare = fold.rows.get().saturating_sub(drawn);

    let mut rows = Vec::new();
    for group in groups {
        let note = |c: &ConnRow| {
            let verdict = c.verdict.filter(|_| c.concern > 0)?;
            Some(DashRow::Note {
                group,
                text: crate::ui::diagnose_words::socket(verdict, c.rtt_ms)?,
            })
        };
        if let [conn] = group.conns.as_slice() {
            rows.push(DashRow::Solo { group, conn });
            rows.extend(note(conn));
            continue;
        }
        let collapsed = fold.collapsed(&group.process).unwrap_or_else(|| {
            let needs = children(group) + notes(group).saturating_sub(1);
            let fits = !group.quiet && needs <= spare;
            if fits {
                spare -= needs;
            }
            !fits
        });
        rows.push(DashRow::Group { group, collapsed });
        if collapsed {
            // The worst is first.
            rows.extend(group.conns.first().and_then(note));
        } else {
            for conn in &group.conns {
                rows.push(DashRow::Child { group, conn });
                rows.extend(note(conn));
            }
        }
    }
    rows
}

/// Fold or unfold the group under the cursor. A close parks the cursor on the
/// header, as the rows below it have gone.
pub fn toggle_fold(app: &mut App) {
    let Some(process) = selected_group_key(app) else {
        return;
    };
    let open = {
        let groups = connection_groups(app);
        dash_rows(&groups, &app.ui.dashboard_fold).iter().any(
            |r| matches!(r, DashRow::Group { group, collapsed: false } if group.process == process),
        )
    };
    app.ui.dashboard_fold.set(&process, open);
    if let Some(idx) = open.then(|| group_header_index(app, &process)).flatten() {
        app.ui.scroll.dashboard_conn_scroll = Some(idx);
    }
}

/// Close every group if any is open, or open them all.
pub fn toggle_every_fold(app: &mut App) {
    let open = {
        let groups = connection_groups(app);
        dash_rows(&groups, &app.ui.dashboard_fold).iter().any(|r| {
            matches!(
                r,
                DashRow::Group {
                    collapsed: false,
                    ..
                }
            )
        })
    };
    app.ui.dashboard_fold.set_all(open);
    app.ui.scroll.dashboard_conn_scroll = None;
}

/// Number of rows the panel currently draws, for clamping the cursor.
pub fn visible_row_count(app: &App) -> usize {
    dash_rows(&connection_groups(app), &app.ui.dashboard_fold).len()
}

/// The process under the cursor, if the cursor is on a foldable group.
///
/// Returns `None` for a solo row so `space` on a one-socket process is a
/// no-op rather than writing an invisible fold state that only shows up
/// later, when that process opens a second connection.
fn selected_group_key(app: &App) -> Option<String> {
    let groups = connection_groups(app);
    let rows = dash_rows(&groups, &app.ui.dashboard_fold);
    let idx = app.ui.scroll.dashboard_conn_scroll?;
    let row = rows.get(idx.min(rows.len().saturating_sub(1)))?;
    row.foldable().then(|| row.process().to_string())
}

/// Row index of `process`'s header, so a collapse can park the cursor on the
/// row it just folded rather than on whatever slid up into its place.
fn group_header_index(app: &App, process: &str) -> Option<usize> {
    let groups = connection_groups(app);
    dash_rows(&groups, &app.ui.dashboard_fold)
        .iter()
        .position(|r| matches!(r, DashRow::Group { group, .. } if group.process == process))
}

/// Group [`connection_rows`] by process, worst group first.
fn connection_groups(app: &App) -> Vec<ConnProcess> {
    let rows = connection_rows(app);
    let buckets = crate::ui::tree::group_by(rows, |r: &ConnRow| r.process.clone());
    let mut groups: Vec<ConnProcess> = buckets
        .into_iter()
        .map(|(process, conns)| {
            let sum = |f: fn(&ConnRow) -> Option<f64>| {
                let vals: Vec<f64> = conns.iter().filter_map(f).collect();
                (!vals.is_empty()).then(|| vals.iter().sum())
            };
            let hosts: std::collections::HashSet<String> =
                conns.iter().map(|c| remote_host_only(&c.remote)).collect();
            ConnProcess {
                count: conns.len(),
                quiet: conns.first().is_some_and(|c| c.quiet),
                process,
                rx_rate: sum(|c| c.rx_rate),
                tx_rate: sum(|c| c.tx_rate),
                rtt_ms: conns
                    .iter()
                    .filter_map(|c| c.rtt_ms)
                    .min_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal)),
                retrans: conns.iter().map(|c| c.retrans).sum(),
                verdict: conns
                    .iter()
                    .map(|c| c.verdict)
                    .max_by_key(|v| verdict_rank(*v))
                    .flatten(),
                concern: conns.iter().map(|c| c.concern).max().unwrap_or(0),
                hosts: hosts.len(),
                conns: by_remote(conns),
            }
        })
        .collect();
    groups.sort_by(group_by_concern);
    groups
}

/// Same ordering as [`by_concern`], applied to the rollup.
fn group_by_concern(a: &ConnProcess, b: &ConnProcess) -> std::cmp::Ordering {
    a.quiet
        .cmp(&b.quiet)
        .then_with(|| b.concern.cmp(&a.concern))
        .then_with(|| b.retrans.cmp(&a.retrans))
        .then_with(|| busy(b.rx_rate, b.tx_rate).cmp(&busy(a.rx_rate, a.tx_rate)))
        .then_with(|| b.count.cmp(&a.count))
        .then_with(|| a.process.cmp(&b.process))
}

/// A rate as a rank, in steps of four. Ordered by the rate itself, two groups
/// about as busy as each other swapped places every second, and with their
/// rows open that moves half the panel.
fn busy(rx: Option<f64>, tx: Option<f64>) -> u32 {
    let rate = rx.unwrap_or(0.0) + tx.unwrap_or(0.0);
    (rate.max(0.0) as u64 + 1).ilog(4)
}

/// Worst first, then busiest, then a total order so equal rows do not
/// reshuffle every frame.
fn by_concern(a: &ConnRow, b: &ConnRow) -> std::cmp::Ordering {
    b.concern
        .cmp(&a.concern)
        .then_with(|| b.retrans.cmp(&a.retrans))
        .then_with(|| busy(b.rx_rate, b.tx_rate).cmp(&busy(a.rx_rate, a.tx_rate)))
        .then_with(|| b.count.cmp(&a.count))
        .then_with(|| a.process.cmp(&b.process))
        .then_with(|| a.remote.cmp(&b.remote))
}

/// Compress a rate onto a log scale, keeping zero at zero.
///
/// `ln(1 + v)` rather than `ln(v)`: a quiet second is a real measurement and
/// belongs on the baseline, not at negative infinity. Scaled by 1000 so the
/// result still has useful resolution as an integer.
fn log_scale(v: u64) -> u64 {
    (((v as f64) + 1.0).ln() * 1000.0).round() as u64
}

fn maybe_log(samples: &[u64], log: bool) -> Vec<u64> {
    if log {
        samples.iter().copied().map(log_scale).collect()
    } else {
        samples.to_vec()
    }
}

/// The incident timeline: three metrics on one time axis, with the events
/// underneath them.
///
/// Its whole value is the shared axis. Three separate sparklines elsewhere on
/// the screen cannot show that the dns rise began four minutes after the path
/// change, and that ordering is the argument every cause ranking rests on.
fn render_timeline(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let hs = app.health_prober.status();
    let interfaces = app.traffic.interfaces();
    let actives = active_ifaces(&interfaces, &app.interface_info);

    // One row per track plus one for the events. Below that there is nothing
    // useful to draw, so the panel stays empty rather than drawing a track
    // with no label or a label with no track.
    const GUTTER: u16 = 12;
    const READING: u16 = 10;
    // The window is whatever the plot can show at one sample per tick — the
    // same rule the throughput chart above follows. It used to be a fixed ten
    // minutes squeezed onto ~134 columns, which is 4.5 seconds a column: the
    // strip sat still for four ticks and then lurched, and because the bucket
    // edges were anchored to "now" every sample crossed a column boundary on
    // its own tick, so the shape crawled and shimmered rather than scrolling.
    // One sample per slot, one slot per tick, everything moves together.
    let plot_w = area.width.saturating_sub(2 + GUTTER + READING);
    let window_secs =
        crate::graph::axis_window_secs(plot_w, app.graph_style, app.user_config.refresh_rate_ms);
    let slots = plot_w as usize * crate::graph::samples_per_column(app.graph_style);

    let inner = widgets::Panel::new("timeline")
        .tab_badge(crate::app::Tab::Timeline)
        .meta_styled(vec![Span::styled(
            format!("last {}", fmt_window(window_secs)),
            Style::default().fg(t.text_muted),
        )])
        .fit(area.width)
        .render(f, t, area);

    if inner.height < 4 || inner.width < GUTTER + READING + 14 {
        return;
    }
    // The window above was sized from `area` before the panel existed; the
    // border is one column each side, so this is the same number.
    debug_assert_eq!(plot_w, inner.width - GUTTER - READING);
    // Taller tracks where there is room, after a row for the marks.
    let track_h = ((inner.height - 1) / 3).min(3);

    let throughput: Vec<u64> = aggregate_rx(&actives)
        .into_iter()
        .zip(aggregate_tx(&actives))
        .map(|(rx, tx)| rx + tx)
        .collect();

    let tick_ms = app.user_config.refresh_rate_ms.max(1);
    let probe_ms = tick_ms * crate::app::HEALTH_PROBE_TICKS as u64;
    let window_ms = slots as u64 * tick_ms;
    let now = app.graph_now();
    let tracks = [
        (
            "throughput",
            crate::graph::resample_recorded(&throughput, tick_ms, window_ms, slots),
            t.rx_rate,
            throughput
                .last()
                .map(|v| widgets::format_bytes_rate(*v as f64)),
        ),
        (
            "dns rtt",
            timed_rtt_track(
                &hs.dns_rtt_history,
                &hs.completed.dns_history,
                now,
                probe_ms,
                window_ms,
                slots,
            ),
            track_color(app, "dns."),
            hs.dns_rtt_ms.map(|v| format!("{} ms", fmt_ms(v))),
        ),
        (
            "gateway rtt",
            timed_rtt_track(
                &hs.gateway_rtt_history,
                &hs.completed.gateway_history,
                now,
                probe_ms,
                window_ms,
                slots,
            ),
            track_color(app, "gateway."),
            hs.gateway_rtt_ms.map(|v| format!("{} ms", fmt_ms(v))),
        ),
    ];

    for (i, (label, data, color, reading)) in tracks.into_iter().enumerate() {
        let y = inner.y + i as u16 * track_h;
        // Name and reading sit on the track's floor, where its line is.
        let floor = y + track_h - 1;
        f.render_widget(
            Paragraph::new(reading.unwrap_or_else(|| widgets::NO_VALUE.to_string()))
                .style(Style::default().fg(t.text_primary))
                .alignment(Alignment::Right),
            Rect::new(inner.x + GUTTER + plot_w, floor, READING - 1, 1),
        );
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                truncate(label, GUTTER as usize - 1),
                Style::default().fg(t.text_muted),
            ))),
            Rect {
                x: inner.x + 1,
                y: floor,
                width: GUTTER - 1,
                height: 1,
            },
        );
        // One sample per slot on the panel's shared grid. The time base is
        // common; the *scale* deliberately is not — these are different units,
        // and a shared maximum would flatten every track but throughput.
        // A ceiling one outlier cannot own — see `graph::robust_max`. With a
        // raw max, a single rtt excursion scaled every other sample to the
        // floor and the track read as a dead flat line.
        let max = crate::graph::settled(crate::graph::robust_max(&data, 0.95));
        // Blank before the first reading; a missed probe after it is not.
        let first = data.iter().position(|v| *v > 0).unwrap_or(data.len());
        let data = if i == 0 { &data[..] } else { &data[first..] };
        // Through the same entry point as the throughput chart, so a braille
        // column carries two consecutive samples here as it does there,
        // rather than one value doubled.
        crate::graph::render_with_max(
            f,
            Rect {
                x: inner.x + GUTTER,
                y,
                width: plot_w,
                height: track_h,
            },
            data,
            max,
            app.graph_style,
            color,
            t.status_warn,
            app.graph_opts(),
        );
    }

    // Event row: where each open issue started, placed on the same axis.
    let now = jiff::ZonedDateTime::now();
    let mut marks: Vec<(u16, String, Color)> = Vec::new();
    for issue in app.diagnose.engine.issues() {
        let Some(at) = crate::diagnose::engine::parse_ts(&issue.since) else {
            continue;
        };
        let age = now.duration_since(&at).as_secs();
        if age < 0 || age > window_secs as i64 {
            continue;
        }
        let frac = 1.0 - (age as f32 / window_secs.max(1) as f32);
        let x = (frac * plot_w.saturating_sub(1) as f32).round() as u16;
        marks.push((
            x,
            format!(
                "▲ {} {}",
                crate::diagnose::issue::short_time(&issue.since),
                issue.title
            ),
            match issue.severity {
                crate::diagnose::Severity::Critical | crate::diagnose::Severity::High => {
                    t.status_error
                }
                crate::diagnose::Severity::Medium => t.status_warn,
                crate::diagnose::Severity::Info => t.status_info,
            },
        ));
    }
    marks.sort_by_key(|(x, _, _)| *x);

    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut col = 0usize;
    for (x, text, color) in marks {
        let x = x as usize;
        // Markers that would overlap are dropped rather than stacked: two
        // labels sharing columns is unreadable, and the events are all still
        // listed on the Timeline tab.
        if x < col {
            continue;
        }
        spans.push(Span::raw(" ".repeat(x - col)));
        col = x + text.chars().count();
        if col > plot_w as usize {
            break;
        }
        spans.push(Span::styled(text, Style::default().fg(color)));
    }
    let events_y = inner.y + 3 * track_h;
    if spans.is_empty() && inner.bottom() <= events_y + 1 {
        spans.push(Span::styled(
            "no events in this window",
            Style::default().fg(t.text_muted),
        ));
    }
    f.render_widget(
        Paragraph::new(Line::from(spans)),
        Rect {
            x: inner.x + GUTTER,
            y: events_y,
            width: plot_w,
            height: 1,
        },
    );

    // What is left lists them: newest first, down to netwatch's own start.
    let left = inner.bottom().saturating_sub(events_y + 1);
    let started = jiff::ZonedDateTime::now()
        .checked_sub(jiff::SignedDuration::from_secs(
            app.session_started_at.elapsed().as_secs() as i64,
        ))
        .map(|z| z.strftime("%H:%M:%S").to_string())
        .unwrap_or_default();
    let mut events: Vec<(String, String, Color)> = app
        .diagnose
        .engine
        .issues()
        .iter()
        .map(|i| {
            (
                crate::diagnose::issue::short_time(&i.since).to_string(),
                format!("{} · {}", i.title, i.subject.label()),
                crate::ui::diagnose::severity_color(i.severity, t),
            )
        })
        .collect();
    events.sort_by(|a, b| b.0.cmp(&a.0));
    events.push((started, "netwatch started".to_string(), t.text_secondary));
    for (n, (at, text, color)) in events.into_iter().take(usize::from(left)).enumerate() {
        let room = usize::from(inner.width.saturating_sub(12));
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(format!("{at}  "), Style::default().fg(t.text_muted)),
                Span::styled(
                    truncate(&text, room).to_string(),
                    Style::default().fg(color),
                ),
            ])),
            Rect::new(inner.x + 1, events_y + 1 + n as u16, inner.width - 2, 1),
        );
    }
}

/// Interfaces: which links are carrying traffic, and how much.
///
/// This half of the mid band used to hold the health findings, which are the
/// Diagnose tab's subject and are already summarised by the three latency
/// tiles in the hero row above. What the dashboard had no answer for was
/// "which link is this going over" — the throughput graph beside it aggregates
/// every active interface into one series and names only the busiest in its
/// title, so a host with a VPN up and Wi-Fi underneath showed one line and no
/// way to tell which link owned it.
///
/// Addresses, MTU, queues and offload stay on the Interfaces tab. This panel
/// answers the dashboard's question — where is the traffic — and `3` opens the
/// tab that answers the rest.
fn render_interfaces(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let interfaces = app.traffic.interfaces();
    let actives = active_ifaces(&interfaces, &app.interface_info);

    // "Live" is a few seconds of history, not this tick's rate: `rx_rate` is
    // genuinely zero on most ticks even on a busy link, and counting it
    // directly made the live/idle tally flicker between bursts.
    let live = actives
        .iter()
        .filter(|i| widgets::interface_recently_active(i))
        .count();

    let inner = widgets::Panel::new("interfaces")
        .tab_badge(crate::app::Tab::Interfaces)
        .meta_styled(vec![Span::styled(
            format!("{live} live · {} up", actives.len()),
            Style::default().fg(if live == 0 {
                t.text_muted
            } else {
                t.status_good
            }),
        )])
        .fit(area.width)
        .render(f, t, area);

    if inner.height < 2 || inner.width < 28 {
        return;
    }

    const NAME_W: u16 = 12;
    const RATE_W: u16 = 9;
    // Whatever the rates and the name do not need. The address is the column
    // that degrades gracefully — a truncated IP is still recognisable, a
    // truncated rate is a wrong number.
    let addr_w = inner.width.saturating_sub(2 + NAME_W + RATE_W * 2 + 2);
    // Under eight columns the address goes. It was held at four, which the
    // row did not have: at 80 columns it showed `192…` and pushed `tx/s` off
    // the panel's edge.
    let addr_w = if addr_w < 8 { 0 } else { addr_w };

    let row = |x: u16, y: u16, spans: Vec<Span<'static>>| {
        (
            Paragraph::new(Line::from(spans)),
            Rect {
                x,
                y,
                width: inner.width.saturating_sub(2),
                height: 1,
            },
        )
    };

    let (header, header_area) = row(
        inner.x + 1,
        inner.y,
        // Laid out against the same widths the rows use, including the two
        // columns the status dot occupies — a header that computes its own
        // spacing is a header that drifts off the columns it names.
        vec![Span::styled(
            format!(
                "  {:<nw$}{:<aw$} {:>rw$} {:>rw$}",
                "iface",
                if addr_w > 0 { "address" } else { "" },
                "rx/s",
                "tx/s",
                nw = NAME_W as usize - 2,
                aw = addr_w as usize,
                rw = RATE_W as usize,
            ),
            Style::default().fg(t.text_muted),
        )],
    );
    f.render_widget(header, header_area);

    let mut y = inner.y + 1;
    let last_row = inner.y + inner.height;
    for iface in actives.iter() {
        // Leave the final row for the idle summary, which is the one line
        // that says the list is not the whole story.
        if y + 1 >= last_row {
            break;
        }
        let info = app.interface_info.iter().find(|i| i.name == iface.name);
        let addr = info
            .and_then(|i| i.ipv4.clone())
            .or_else(|| info.and_then(|i| i.ipv6.clone()))
            .unwrap_or_else(|| {
                crate::ui::interfaces::role_for(&iface.name, info.and_then(|i| i.is_wireless))
                    .to_string()
            });
        let hot = widgets::interface_recently_active(iface);

        let (line, line_area) = row(
            inner.x + 1,
            y,
            vec![
                Span::styled(
                    "● ",
                    Style::default().fg(if hot { t.status_good } else { t.text_muted }),
                ),
                Span::styled(
                    format!(
                        "{:<w$}",
                        truncate(&iface.name, NAME_W as usize - 2),
                        w = NAME_W as usize - 2
                    ),
                    Style::default().fg(t.text_primary),
                ),
                Span::styled(
                    format!(
                        "{:<w$}",
                        if addr_w > 0 {
                            truncate(&addr, addr_w as usize)
                        } else {
                            String::new()
                        },
                        w = addr_w as usize
                    ),
                    Style::default().fg(t.text_muted),
                ),
                Span::styled(
                    format!(
                        " {:>w$}",
                        widgets::format_bytes_rate(iface.rx_rate),
                        w = RATE_W as usize
                    ),
                    Style::default().fg(if hot { t.rx_rate } else { t.text_muted }),
                ),
                Span::styled(
                    format!(
                        " {:>w$}",
                        widgets::format_bytes_rate(iface.tx_rate),
                        w = RATE_W as usize
                    ),
                    Style::default().fg(if hot { t.tx_rate } else { t.text_muted }),
                ),
            ],
        );
        f.render_widget(line, line_area);
        y += 1;
    }

    if actives.is_empty() {
        let (line, line_area) = row(
            inner.x + 1,
            y,
            vec![Span::styled(
                "no interfaces up",
                Style::default().fg(t.text_muted),
            )],
        );
        f.render_widget(line, line_area);
        return;
    }

    // Everything the rows above left out: interfaces the kernel knows about
    // that are down, or up and silent. Named rather than counted — "6 idle"
    // sends you to the tab to find out which, and the names are short.
    let idle: Vec<&str> = interfaces
        .iter()
        .filter(|i| !actives.iter().any(|a| a.name == i.name))
        .map(|i| i.name.as_str())
        .collect();
    if !idle.is_empty() && y < last_row {
        let (line, line_area) = row(
            inner.x + 1,
            y,
            vec![Span::styled(
                truncate(
                    &format!("{} idle: {}", idle.len(), idle.join(" ")),
                    inner.width.saturating_sub(2) as usize,
                ),
                Style::default().fg(t.text_muted),
            )],
        );
        f.render_widget(line, line_area);
    }
}

/// An rtt track is plain until a Diagnose rule for that metric is open. Both
/// were amber all the time, which read as two warnings on a healthy screen.
fn track_color(app: &App, rules: &str) -> Color {
    let t = &app.theme;
    app.diagnose
        .engine
        .issues()
        .iter()
        .filter(|i| i.state.is_open() && i.rule.starts_with(rules))
        .map(|i| i.severity)
        .max()
        .map_or(t.neutral(), |s| crate::ui::diagnose::severity_color(s, t))
}

fn render_footer(f: &mut Frame, app: &App, area: Rect) {
    let hints = vec![
        // `↵ drill` lived here for a release with nothing bound behind it.
        widgets::hint("space", "fold"),
        widgets::hint("z", "fold all"),
        widgets::hint("9", "diagnose"),
        widgets::hint(
            "t",
            // The panel says which scale is on. Naming the other one here
            // read as the current state.
            "scale",
        ),
        widgets::hint("p", "pause"),
        widgets::hint(",", "settings"),
    ];
    widgets::render_footer(f, app, area, hints);
}

// ── helpers ─────────────────────────────────────────────────

/// All UP, non-loopback interfaces — used for the throughput chart and to pick
/// the primary interface. Sorted by cumulative bytes desc so the busiest iface
/// surfaces first even during idle moments.
pub(crate) fn active_ifaces<'a>(
    interfaces: &'a [InterfaceTraffic],
    info: &[crate::platform::InterfaceInfo],
) -> Vec<&'a InterfaceTraffic> {
    let mut v: Vec<_> = interfaces
        .iter()
        .filter(|i| {
            let is_up = info
                .iter()
                .find(|inf| inf.name == i.name)
                .map(|inf| inf.is_up)
                .unwrap_or(false);
            is_up && i.name != "lo0" && i.name != "lo"
        })
        .collect();
    v.sort_by(|a, b| {
        let a_sum = a.rx_bytes_total + a.tx_bytes_total;
        let b_sum = b.rx_bytes_total + b.tx_bytes_total;
        b_sum.cmp(&a_sum)
    });
    v
}

pub(crate) fn aggregate_rx(actives: &[&InterfaceTraffic]) -> Vec<u64> {
    aggregate_iter(actives.iter().map(|i| &i.rx_history))
}

pub(crate) fn aggregate_tx(actives: &[&InterfaceTraffic]) -> Vec<u64> {
    aggregate_iter(actives.iter().map(|i| &i.tx_history))
}

/// Every up interface's rx and tx together, a sample a tick.
pub(crate) fn total_throughput(app: &App) -> Vec<u64> {
    let interfaces = app.traffic.interfaces();
    let actives = active_ifaces(&interfaces, &app.interface_info);
    aggregate_rx(&actives)
        .into_iter()
        .zip(aggregate_tx(&actives))
        .map(|(rx, tx)| rx + tx)
        .collect()
}

/// Sum per-interface histories onto one series, aligned at *now*.
///
/// Every history ends at the current tick and grows backwards, so the right
/// edges are the same moment and the left edges are not: an interface that
/// came up two minutes ago holds 120 samples where the one that has been up
/// all session holds 600. Summing from index 0 lined up the two oldest
/// samples instead, which slid the newcomer's entire series eight minutes
/// into the past — the graph showed traffic on a link before it existed and
/// nothing on it now.
fn aggregate_iter<'a, I>(iter: I) -> Vec<u64>
where
    I: Iterator<Item = &'a std::collections::VecDeque<u64>>,
{
    let hists: Vec<&std::collections::VecDeque<u64>> = iter.collect();
    let len = hists.iter().map(|h| h.len()).max().unwrap_or(0);
    let mut acc = vec![0u64; len];
    for hist in hists {
        let offset = len - hist.len();
        for (t, &v) in hist.iter().enumerate() {
            acc[offset + t] += v;
        }
    }
    acc
}

/// RTT history as microseconds, for plotting.
///
/// Whole milliseconds threw away everything these graphs exist to show: a LAN
/// resolver answering in 0.5ms and a gateway at 2.4ms both round to small
/// integers, so the series became 0s and 1s and any non-zero sample rendered
/// at full height. The plots only care about relative magnitude, so the unit
/// is free — microseconds keep three more digits of the variation.
fn rtt_history_to_u64(history: &std::collections::VecDeque<Option<f64>>) -> Vec<u64> {
    history
        .iter()
        .map(|r| r.map(|v| (v * 1000.0).round().max(0.0) as u64).unwrap_or(0))
        .collect()
}

/// Hold an observed RTT until the next result, for at most one probe period.
/// Completion times keep old spikes fixed on the axis between probe updates.
/// Missing/invalid replies and expired readings leave gaps, not zero RTTs.
fn timed_rtt_track(
    values: &std::collections::VecDeque<Option<f64>>,
    times: &std::collections::VecDeque<std::time::Instant>,
    now: std::time::Instant,
    hold_ms: u64,
    window_ms: u64,
    slots: usize,
) -> Vec<u64> {
    let mut out = vec![0; slots];
    if slots == 0 || window_ms == 0 || values.len() != times.len() {
        return out;
    }
    let window = std::time::Duration::from_millis(window_ms);
    let hold = std::time::Duration::from_millis(hold_ms);
    for (i, (&at, value)) in times.iter().zip(values).enumerate() {
        let Some(value) = value.filter(|v| v.is_finite() && *v >= 0.0) else {
            continue;
        };
        let Some(age) = now.checked_duration_since(at) else {
            continue;
        };
        let end = times
            .get(i + 1)
            .copied()
            .unwrap_or(now)
            .min(at + hold)
            .min(now);
        let end_age = now.saturating_duration_since(end);
        if end_age >= window {
            continue;
        }
        let to_slot = |age: std::time::Duration| {
            ((window.as_nanos() - age.min(window).as_nanos()) * slots as u128 / window.as_nanos())
                .min((slots - 1) as u128) as usize
        };
        let first = to_slot(age);
        // Half-open intervals: a timeout must not inherit the previous RTT.
        let last = if end == now {
            slots - 1
        } else {
            to_slot(end_age + std::time::Duration::from_nanos(1))
        };
        let value = (value * 1000.0).round().max(1.0) as u64;
        for cell in out.iter_mut().take(last + 1).skip(first) {
            *cell = (*cell).max(value);
        }
    }
    out
}

fn rtt_history_to_loss(history: &std::collections::VecDeque<Option<f64>>) -> Vec<u64> {
    history
        .iter()
        .map(|r| if r.is_none() { 100 } else { 0 })
        .collect()
}

/// DPI-derived display hostname for a connection, when available.
/// Used by the dashboard's TOP CONNECTIONS panel to surface real
/// hostnames (`youtube.com`) instead of raw IPs (`172.217.x.x`).
fn dpi_hostname(app_proto: &Option<crate::dpi::AppProtocol>) -> Option<String> {
    use crate::dpi::AppProtocol::*;
    match app_proto {
        Some(Tls { sni: Some(h), .. }) => Some(h.clone()),
        Some(Quic { sni: Some(h), .. }) => Some(h.clone()),
        Some(Http { host: Some(h), .. }) => Some(h.clone()),
        _ => None,
    }
}

fn remote_host_only(addr: &str) -> String {
    // Strip trailing :port; preserve [ipv6]:port → [ipv6]
    if let Some(stripped) = addr.strip_prefix('[') {
        if let Some(end) = stripped.find("]:") {
            return format!("[{}]", &stripped[..end]);
        }
    }
    if let Some(colon) = addr.rfind(':') {
        addr[..colon].to_string()
    } else {
        addr.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::connections::Connection;
    use crate::collectors::tcp_info::{normalize_endpoint, FlowMap, TcpInfo};
    use crate::diagnose::detectors::{SocketVerdict, Thresholds};

    /// A table and a kernel dump, and the diagnose pass that judges the dump's
    /// sockets, as a tick leaves them. Every socket in the dump has a closed
    /// receive window, so a verdict other than that came from somewhere else.
    fn app_with_sockets(rows: Vec<Connection>, flows: &[(&str, &str)]) -> crate::app::App {
        let flows: Vec<(String, String)> = flows
            .iter()
            .map(|(local, remote)| (normalize_endpoint(local), normalize_endpoint(remote)))
            .collect();
        app_with_kernel_flows(rows, &flows)
    }

    /// [`app_with_sockets`], with flows spelled as the kernel dump spells them.
    fn app_with_kernel_flows(rows: Vec<Connection>, flows: &[(String, String)]) -> crate::app::App {
        let info = TcpInfo {
            rwnd: Some(0),
            ..TcpInfo::default()
        };
        let flows: FlowMap = flows.iter().map(|key| (key.clone(), info)).collect();
        let mut app =
            crate::app::App::prepare_with_config(crate::config::NetwatchConfig::default());
        app.connection_collector.publish_for_test(rows);
        app.tcp_info.publish_for_test(flows);
        let mut sampler = std::mem::take(&mut app.diagnose.sampler);
        sampler.sockets(&app, &Thresholds::default());
        app.diagnose.sampler = sampler;
        app
    }

    fn socket_row(process: &str, local: &str, remote: &str) -> Connection {
        let mut c = crate::testutil::connections::synthetic_connections(1, 1).remove(0);
        c.protocol = "TCP".into();
        c.state = "ESTABLISHED".into();
        c.process_name = Some(process.into());
        c.local_addr = local.into();
        c.remote_addr = remote.into();
        c.evidence.observe();
        c
    }

    /// The verdict column looked rows up as the table spells them, and a verdict
    /// is kept as the kernel flow spells it, so only IPv4 rows ever found
    /// theirs. A broken IPv6 socket read `–` and sorted as healthy, on the one
    /// panel whose job is to say whether anything is wrong.
    #[test]
    fn rows_find_their_verdicts_in_every_address_spelling() {
        let sockets = [
            ("v4", "192.0.2.10:50000", "198.51.100.1:443"),
            ("v6", "[2001:db8::10]:50001", "[2001:db8::1]:443"),
            (
                "mapped",
                "[::ffff:192.0.2.10]:50002",
                "[::ffff:198.51.100.2]:443",
            ),
            // macOS lsof's lone closing bracket.
            ("lsof", "fe80::10]:50003", "fe80::1]:443"),
        ];
        let rows = sockets
            .iter()
            .map(|(process, local, remote)| socket_row(process, local, remote))
            .collect();
        let flows: Vec<(&str, &str)> = sockets.iter().map(|(_, l, r)| (*l, *r)).collect();
        let app = app_with_sockets(rows, &flows);

        let rows = connection_rows(&app);
        assert_eq!(rows.len(), sockets.len());
        for row in &rows {
            assert_eq!(
                row.verdict,
                Some(SocketVerdict::ZeroWindow),
                "{}",
                row.process
            );
            assert_eq!(
                row.concern,
                widgets::socket_verdict_concern(SocketVerdict::ZeroWindow),
                "{}",
                row.process
            );
        }
    }

    /// A row `ss` marks with the device its socket is bound to, and the same
    /// mark written inside the brackets. The flow names no device, and these
    /// keys are spelled out because the spelling under test would otherwise
    /// write them too.
    #[test]
    fn device_bound_rows_find_their_verdicts() {
        let rows = vec![
            socket_row("v6", "[fe80::10]%eth0:50001", "[fe80::1]:443"),
            socket_row("v4", "192.0.2.10%eth0:50000", "198.51.100.1:443"),
            socket_row("inner", "[fe80::20%eth0]:50002", "[fe80::2]:443"),
        ];
        let flows = [
            ("fe80::10:50001", "fe80::1:443"),
            ("192.0.2.10:50000", "198.51.100.1:443"),
            ("fe80::20:50002", "fe80::2:443"),
        ]
        .map(|(l, r)| (l.to_string(), r.to_string()));
        let app = app_with_kernel_flows(rows, &flows);
        let rows = connection_rows(&app);
        assert_eq!(rows.len(), 3);
        for row in &rows {
            assert_eq!(
                row.verdict,
                Some(SocketVerdict::ZeroWindow),
                "{}",
                row.process
            );
        }
    }

    /// The flow names no device, so it stands for both of these sockets, and
    /// may describe either. Neither row takes a verdict from it, and Dense's
    /// TCP state, read through the same spelling, says the same.
    #[test]
    fn rows_that_differ_only_by_device_take_no_verdict() {
        let rows = vec![
            socket_row("eth0", "[fe80::10]%eth0:50001", "[fe80::1]:443"),
            socket_row("eth1", "[fe80::10]%eth1:50001", "[fe80::1]:443"),
            socket_row("alone", "[fe80::20]%eth1:50002", "[fe80::2]:443"),
        ];
        let flows = [
            ("fe80::10:50001", "fe80::1:443"),
            ("fe80::20:50002", "fe80::2:443"),
        ]
        .map(|(l, r)| (l.to_string(), r.to_string()));
        let app = app_with_kernel_flows(rows, &flows);
        for row in connection_rows(&app) {
            let want = (row.process == "alone").then_some(SocketVerdict::ZeroWindow);
            assert_eq!(row.verdict, want, "{}", row.process);
        }

        let tcp = |local: &str, remote: &str| app.tcp_info_for(local, remote).is_some();
        assert!(!tcp("[fe80::10]%eth0:50001", "[fe80::1]:443"));
        assert!(!tcp("[fe80::10]%eth1:50001", "[fe80::1]:443"));
        assert!(tcp("[fe80::20]%eth1:50002", "[fe80::2]:443"));
    }

    /// A socket the kernel did not report has no verdict, however close its
    /// addresses are to one it did: not the same ends swapped, a neighbouring
    /// port, or the other spelling of another row's address.
    #[test]
    fn a_row_with_no_matching_socket_has_no_verdict() {
        let rows = vec![
            socket_row("judged-v4", "192.0.2.10:50000", "198.51.100.1:443"),
            socket_row("judged-v6", "[2001:db8::10]:50001", "[2001:db8::1]:443"),
            socket_row("swapped", "198.51.100.1:443", "192.0.2.10:50000"),
            socket_row("other-port", "192.0.2.10:50009", "198.51.100.1:443"),
            socket_row("other-peer", "[2001:db8::10]:50001", "[2001:db8::2]:443"),
            socket_row("v6-swapped", "[2001:db8::1]:443", "[2001:db8::10]:50001"),
            socket_row(
                "mapped",
                "[::ffff:192.0.2.10]:50002",
                "[::ffff:198.51.100.1]:443",
            ),
            socket_row("listener", "[::]:443", "[::]:*"),
        ];
        let app = app_with_sockets(
            rows,
            &[
                ("192.0.2.10:50000", "198.51.100.1:443"),
                ("[2001:db8::10]:50001", "[2001:db8::1]:443"),
                // A flow with no row lends its verdict to nothing.
                ("192.0.2.10:50077", "198.51.100.7:443"),
            ],
        );

        for row in connection_rows(&app) {
            let want = row
                .process
                .starts_with("judged")
                .then_some(SocketVerdict::ZeroWindow);
            assert_eq!(row.verdict, want, "{}", row.process);
        }

        // With nothing judged at all, as on any view but Dense.
        let rows = vec![socket_row(
            "v6",
            "[2001:db8::10]:50001",
            "[2001:db8::1]:443",
        )];
        let app = app_with_sockets(rows, &[]);
        assert_eq!(connection_rows(&app)[0].verdict, None);
    }

    fn row(process: &str, verdict: Option<SocketVerdict>, rate: f64, retrans: u32) -> ConnRow {
        ConnRow {
            process: process.into(),
            quiet: false,
            count: 1,
            state: "estab".into(),
            remote: format!("10.0.0.1:443 [{process}]"),
            app: String::new(),
            rx_rate: Some(rate),
            tx_rate: None,
            rtt_ms: None,
            retrans,
            verdict,
            concern: verdict.map(widgets::socket_verdict_concern).unwrap_or(0),
        }
    }

    fn group(process: &str, conns: Vec<ConnRow>) -> ConnProcess {
        let worst = conns.iter().max_by_key(|c| c.concern);
        let hosts: std::collections::BTreeSet<String> =
            conns.iter().map(|c| remote_host_only(&c.remote)).collect();
        ConnProcess {
            process: process.into(),
            count: conns.len(),
            quiet: false,
            rx_rate: Some(conns.iter().filter_map(|c| c.rx_rate).sum()),
            tx_rate: None,
            rtt_ms: None,
            retrans: conns.iter().map(|c| c.retrans).sum(),
            verdict: worst.and_then(|c| c.verdict),
            concern: worst.map(|c| c.concern).unwrap_or(0),
            hosts: hosts.len(),
            conns,
        }
    }

    #[test]
    fn rtt_timeline_uses_real_times_and_expires_old_readings() {
        use std::{
            collections::VecDeque,
            time::{Duration, Instant},
        };
        let now = Instant::now();
        let times = VecDeque::from([now - Duration::from_secs(8), now - Duration::from_secs(2)]);
        let values = VecDeque::from([Some(0.5), Some(2.0)]);
        let data = timed_rtt_track(&values, &times, now, 3000, 10000, 10);
        assert_eq!(data, vec![0, 0, 500, 500, 500, 0, 0, 0, 2000, 2000]);
        let later = timed_rtt_track(
            &values,
            &times,
            now + Duration::from_secs(2),
            3000,
            10000,
            10,
        );
        assert_eq!(later, vec![500, 500, 500, 0, 0, 0, 2000, 2000, 2000, 0]);
    }

    #[test]
    fn rtt_timeline_keeps_timeout_gaps_and_subsecond_positions() {
        use std::{
            collections::VecDeque,
            time::{Duration, Instant},
        };
        let now = Instant::now();
        let times = VecDeque::from([
            now - Duration::from_millis(750),
            now - Duration::from_millis(250),
        ]);
        let values = VecDeque::from([Some(0.125), None]);
        assert_eq!(
            timed_rtt_track(&values, &times, now, 1000, 1000, 4),
            vec![0, 125, 125, 0]
        );
        assert_eq!(
            timed_rtt_track(&values, &VecDeque::new(), now, 1000, 1000, 4),
            vec![0; 4]
        );
    }

    #[test]
    fn window_labels_read_like_speech() {
        assert_eq!(fmt_window(45), "45s");
        assert_eq!(fmt_window(240), "4m");
        assert_eq!(fmt_window(134), "2m14s");
        assert_eq!(fmt_window(605), "10m05s");
    }

    /// The interfaces panel is a third of the row, bounded at both ends —
    /// wide enough for a full IPv4 on a small screen, and not so wide on a
    /// large one that the address column is mostly padding.
    #[test]
    fn the_interfaces_panel_takes_a_bounded_third() {
        assert_eq!(iface_width(IFACE_BESIDE_CONNS_MIN_W), IFACE_MIN_W);
        assert_eq!(
            iface_width(120),
            IFACE_MIN_W,
            "a third of 120 is under the floor"
        );
        assert_eq!(iface_width(180), 60);
        assert_eq!(iface_width(400), IFACE_MAX_W, "and it stops growing");

        // Whatever it takes, the connections table keeps enough to draw.
        for total in [IFACE_BESIDE_CONNS_MIN_W, 160, 200, 400] {
            assert!(
                total - iface_width(total) >= CONN_MIN_W,
                "{total} columns left connections {} of {CONN_MIN_W}",
                total - iface_width(total)
            );
        }
    }

    /// The verdict column was sized for a padded pill and kept that width
    /// after the pill became a plain word. It is now the longest label plus a
    /// gap, so a shrink has to be checked against the labels themselves.
    #[test]
    fn the_verdict_column_fits_the_longest_label() {
        use crate::diagnose::detectors::SocketVerdict as V;
        let widest = [
            V::Ok,
            V::Bufferbloat,
            V::ReceiverLimited,
            V::AppLimited,
            V::Congestion,
            V::RetransBurst,
            V::ZeroWindow,
        ]
        .iter()
        .map(|v| v.label().chars().count())
        .max()
        .unwrap();
        assert_eq!(widest, 16, "labels changed; the column width must follow");
    }

    /// Interface histories all end at *now* and grow backwards, so they are
    /// aligned at the right edge, never the left. A link that came up
    /// mid-session used to have its whole series pushed into the past.
    #[test]
    fn interface_histories_are_summed_at_the_present_moment() {
        use std::collections::VecDeque;
        let old: VecDeque<u64> = vec![1u64; 10].into();
        let recent: VecDeque<u64> = vec![100u64; 3].into();
        let out = aggregate_iter([&old, &recent].into_iter());

        assert_eq!(out.len(), 10);
        // The newcomer's traffic lands on the last three samples...
        assert_eq!(&out[7..], &[101, 101, 101]);
        // ...and nothing appears on it before it existed.
        assert!(out[..7].iter().all(|&v| v == 1));
    }

    /// A one-socket process is a row, not a header with one child: a fold
    /// control that reveals a single line costs a keystroke to learn nothing.
    #[test]
    fn a_solo_process_renders_as_one_unfoldable_row() {
        let groups = [group(
            "curl",
            vec![row("curl", Some(SocketVerdict::Ok), 1.0, 0)],
        )];
        let fold = DashFold::default();
        let rows = dash_rows(&groups, &fold);
        assert_eq!(rows.len(), 1);
        assert!(matches!(rows[0], DashRow::Solo { .. }));
        assert!(!rows[0].foldable());
    }

    /// A solo row's name gets 13 of the process column's 16. Counted in
    /// chars, an eight-char CJK name fitted them, drew 16 columns after the
    /// indent, and the table cut its last char off with nothing to say so.
    #[test]
    fn a_wide_process_name_ends_in_an_ellipsis_inside_its_column() {
        use crate::collectors::connections::Connection;
        use ratatui::{backend::TestBackend, Terminal};

        let app = crate::app::App::prepare_with_config(crate::config::NetwatchConfig::default());
        let mut conn = Connection {
            protocol: "TCP".into(),
            local_addr: "192.0.2.10:50000".into(),
            remote_addr: "203.0.113.7:443".into(),
            state: "ESTABLISHED".into(),
            pid: Some(4242),
            process_name: Some("接続監視接続監視".into()),
            handshake_rtt_us: None,
            rx_rate: Some(1000.0),
            tx_rate: Some(100.0),
            attribution: Default::default(),
            evidence: Default::default(),
            app_protocol: None,
            retransmits: 0,
            out_of_order: 0,
        };
        // A stale row loses its process name before the view sees it.
        conn.evidence.observe();
        app.connection_collector.publish_for_test(vec![conn]);

        let mut terminal = Terminal::new(TestBackend::new(160, 6)).unwrap();
        terminal
            .draw(|f| render_connections(f, &app, f.area()))
            .unwrap();
        let buf = terminal.backend().buffer();
        // Border, then header, then the row. The table starts a column in
        // from the border, and a wide char's second cell is blank.
        let cells =
            |xs: std::ops::Range<u16>| -> String { xs.map(|x| buf[(x, 2)].symbol()).collect() };
        assert_eq!(cells(2..18).replace(' ', ""), "接続監視接続…");
        assert_eq!(cells(19..34), "203.0.113.7:443");
    }

    /// Folded is one row; expanded is the header plus every socket. Both
    /// answer "what is row N" through the same function the key handlers use.
    #[test]
    fn folding_a_group_hides_exactly_its_children() {
        let groups = [group(
            "claude",
            vec![
                row("claude", Some(SocketVerdict::Ok), 1.0, 0),
                row("claude", Some(SocketVerdict::Ok), 2.0, 0),
                row("claude", Some(SocketVerdict::Ok), 3.0, 0),
            ],
        )];
        let mut fold = DashFold::default();
        assert_eq!(dash_rows(&groups, &fold).len(), 1);

        fold.set("claude", false);
        let rows = dash_rows(&groups, &fold);
        assert_eq!(rows.len(), 4);
        assert!(matches!(
            rows[0],
            DashRow::Group {
                collapsed: false,
                ..
            }
        ));
        assert!(rows[1..].iter().all(|r| matches!(r, DashRow::Child { .. })));
        // A child answers with its parent's name, which is what lets `space`
        // fold the group you are standing inside.
        assert!(rows.iter().all(|r| r.process() == "claude"));
    }

    /// The panel opens what it has rows for, never a folded kind, and what the
    /// reader closed stays closed.
    #[test]
    fn groups_open_to_fill_the_panel() {
        let three = |name: &str| {
            group(
                name,
                vec![
                    row(name, None, 1.0, 0),
                    row(name, None, 2.0, 0),
                    row(name, None, 3.0, 0),
                ],
            )
        };
        let mut groups = [three("claude"), three("firefox"), three(LOOPBACK)];
        groups[2].quiet = true;
        let mut fold = DashFold::default();
        let open = |fold: &DashFold| -> Vec<bool> {
            dash_rows(&groups, fold)
                .iter()
                .filter_map(|r| match r {
                    DashRow::Group { collapsed, .. } => Some(!collapsed),
                    _ => None,
                })
                .collect()
        };
        for (rows, want) in [
            (3, [false, false, false]),
            (5, [false, false, false]),
            (6, [true, false, false]),
            (9, [true, true, false]),
            (50, [true, true, false]),
        ] {
            fold.rows.set(rows);
            assert_eq!(open(&fold), want, "{rows} rows");
        }
        fold.set("claude", true);
        assert_eq!(open(&fold), [false, true, false]);
        fold.set(LOOPBACK, false);
        assert_eq!(open(&fold), [false, true, true]);
    }

    /// A socket in trouble says why under its row, in a closed group too.
    #[test]
    fn trouble_explains_itself() {
        let groups = [group(
            "ncat",
            vec![
                row("ncat", Some(SocketVerdict::ZeroWindow), 5.0, 3),
                row("ncat", Some(SocketVerdict::Ok), 1.0, 0),
            ],
        )];
        let mut fold = DashFold::default();
        for (collapsed, at) in [(true, 1), (false, 2)] {
            fold.set("ncat", collapsed);
            let rows = dash_rows(&groups, &fold);
            let notes: Vec<usize> = (0..rows.len())
                .filter(|&i| matches!(rows[i], DashRow::Note { .. }))
                .collect();
            assert_eq!(notes, [at]);
            assert!(rows[at].foldable());
        }
    }

    /// Closing, unowned and loopback sockets are filed at the bottom; one that
    /// needs attention stays with its process.
    #[test]
    fn sockets_nobody_asks_about_go_to_the_bottom() {
        let mut closing = socket_row("curl", "192.0.2.1:1000", "192.0.2.9:443");
        closing.state = "TIME_WAIT".into();
        let mut unowned = socket_row("x", "192.0.2.1:1001", "192.0.2.9:443");
        unowned.process_name = None;
        unowned.pid = None;
        let local = socket_row("db", "[::ffff:127.0.0.1]:5432", "[::ffff:127.0.0.1]:41000");
        let stuck = socket_row("db", "127.0.0.1:5432", "127.0.0.1:41001");
        let rows = vec![
            closing,
            unowned,
            local,
            stuck,
            socket_row("curl", "192.0.2.1:1002", "192.0.2.9:443"),
            socket_row("curl", "192.0.2.1:1003", "192.0.2.9:443"),
        ];
        let app = app_with_sockets(rows, &[("127.0.0.1:5432", "127.0.0.1:41001")]);
        let groups = connection_groups(&app);
        let seen: Vec<(&str, usize, usize)> = groups
            .iter()
            .map(|g| (g.process.as_str(), g.count, g.conns.len()))
            .collect();
        assert_eq!(
            seen,
            [
                ("db", 1, 1),
                // Two sockets to one remote are one row.
                ("curl", 2, 1),
                (CLOSING, 1, 1),
                (LOOPBACK, 1, 1),
                (NO_OWNER, 1, 1),
            ]
        );
    }

    /// The marker stands at the moment the issue opened, with its name.
    #[test]
    fn an_open_issue_marks_the_throughput_chart() {
        use ratatui::{backend::TestBackend, Terminal};
        let mut app = App::prepare_with_config(crate::config::NetwatchConfig::default());
        let base = crate::diagnose::fixture::baselines();
        let obs = crate::diagnose::fixture::observations_at(60);
        for _ in 0..3 {
            app.diagnose.engine.observe(&obs, &base);
        }
        let titles: Vec<String> = app
            .diagnose
            .engine
            .primary_issues()
            .iter()
            .map(|i| i.title.clone())
            .collect();
        let mut terminal = Terminal::new(TestBackend::new(120, 14)).unwrap();
        terminal
            .draw(|f| render_throughput_chart(f, &app, f.area()))
            .unwrap();
        let buf = terminal.backend().buffer();
        let axis: String = (0..120).map(|x| buf[(x, 12)].symbol()).collect();
        assert!(axis.contains('▲') && axis.contains(&titles[0]), "{axis}");
    }

    /// A rollup must not launder a problem. `claude` holding one zero-window
    /// socket among nine healthy ones is exactly the case the panel exists
    /// to surface, and averaging or first-wins would bury it.
    #[test]
    fn a_group_carries_its_worst_socket_verdict() {
        let g = group(
            "claude",
            vec![
                row("claude", Some(SocketVerdict::Ok), 10.0, 0),
                row("claude", Some(SocketVerdict::ZeroWindow), 5.0, 3),
                row("claude", Some(SocketVerdict::Ok), 10.0, 0),
            ],
        );
        assert_eq!(g.verdict, Some(SocketVerdict::ZeroWindow));
        assert_eq!(
            g.concern,
            widgets::socket_verdict_concern(SocketVerdict::ZeroWindow)
        );
        // Rates and retransmits are the group's, not one member's.
        assert_eq!(g.rx_rate, Some(25.0));
        assert_eq!(g.retrans, 3);
    }

    /// Groups are ranked by the same rule as sockets were, so the panel's
    /// promise ("worst first") survives the change of row granularity.
    #[test]
    fn interfaces_keeps_the_timeline_its_rows() {
        // One interface: the panel asks for five rows and gets them.
        assert_eq!(interfaces_height_for(1, 24), 5);
        // Eight interfaces still fit: 2 borders, a header, eight rows and the
        // idle line.
        assert_eq!(interfaces_height_for(8, 24), 12);
        // Twenty would take the whole column, so the panel is capped at
        // whatever leaves the timeline its minimum.
        assert_eq!(interfaces_height_for(20, 24), 24 - TIMELINE_ROWS);
        // A column too short for both: interfaces keeps its floor, and the
        // caller's guard is what stops the timeline being drawn at all.
        assert_eq!(interfaces_height_for(4, 8), IFACE_MIN_ROWS);
        assert_eq!(interfaces_height_for(1, 0), IFACE_MIN_ROWS);
    }

    #[test]
    fn a_lopsided_link_gets_a_scale_per_direction() {
        // 16 MB/s down, 61 KB/s up: on one scale the whole tx half is under a
        // single row, so it renders empty and "almost idle" cannot be told
        // from "nothing at all".
        assert!(split_scale(16_000_000, 61_000));
        assert!(split_scale(61_000, 16_000_000), "either direction");
        // A comparable pair keeps the shared scale — that comparison is what
        // the mirror is for.
        assert!(!split_scale(4_000_000, 1_000_000));
        assert!(!split_scale(1_000, 999));
        // An idle direction stays flat rather than having its noise magnified
        // to full height.
        assert!(!split_scale(16_000_000, 0));
        assert!(!split_scale(0, 0));
    }

    #[test]
    fn groups_rank_by_concern_not_throughput() {
        let mut groups = [
            group(
                "curl",
                vec![row("curl", Some(SocketVerdict::AppLimited), 4_000_000.0, 0)],
            ),
            group(
                "sshd",
                vec![row("sshd", Some(SocketVerdict::ZeroWindow), 1_000.0, 0)],
            ),
        ];
        groups.sort_by(group_by_concern);
        let order: Vec<&str> = groups.iter().map(|g| g.process.as_str()).collect();
        assert_eq!(order, vec!["sshd", "curl"]);
    }

    /// Distinct hosts, not socket count: forty sockets to one CDN and forty
    /// to forty hosts read very differently, and the panel says which.
    #[test]
    fn host_count_dedupes_ports() {
        let mut conns = Vec::new();
        for port in [443, 8443, 9000] {
            let mut c = row("claude", Some(SocketVerdict::Ok), 1.0, 0);
            c.remote = format!("10.0.0.1:{port}");
            conns.push(c);
        }
        let mut other = row("claude", Some(SocketVerdict::Ok), 1.0, 0);
        other.remote = "10.0.0.2:443".into();
        conns.push(other);
        assert_eq!(group("claude", conns).hosts, 2);
    }

    /// The panel's job is "is anything wrong", so a broken socket outranks a
    /// fast one. v0.29 sorted by rx rate, which put the 4 MB/s healthy
    /// download above the 2 MB/s socket with a collapsed window.
    #[test]
    fn a_broken_socket_outranks_a_faster_healthy_one() {
        let mut rows = [
            row("curl", Some(SocketVerdict::AppLimited), 4_000_000.0, 0),
            row("ncat", Some(SocketVerdict::Bufferbloat), 2_000_000.0, 12),
            row("sshd", Some(SocketVerdict::ZeroWindow), 1_000.0, 0),
        ];
        rows.sort_by(by_concern);
        let order: Vec<&str> = rows.iter().map(|r| r.process.as_str()).collect();
        assert_eq!(order, vec!["sshd", "ncat", "curl"]);
    }

    /// Within one verdict the busiest wins, and identical rows keep a stable
    /// order — a list that reshuffles every frame cannot be read.
    #[test]
    fn ties_break_deterministically() {
        let mk = || {
            vec![
                row("b", Some(SocketVerdict::Ok), 10.0, 0),
                row("a", Some(SocketVerdict::Ok), 10.0, 0),
                row("c", Some(SocketVerdict::Ok), 50.0, 0),
            ]
        };
        let mut first = mk();
        first.sort_by(by_concern);
        let mut second = mk();
        second.sort_by(by_concern);
        let names =
            |v: &[ConnRow]| -> Vec<String> { v.iter().map(|r| r.process.clone()).collect() };
        assert_eq!(names(&first), vec!["c", "a", "b"]);
        assert_eq!(names(&first), names(&second));
    }

    /// Sub-10ms latency keeps a decimal because 0.1 and 0.4 are different
    /// answers; above that the decimal is noise.
    #[test]
    fn milliseconds_are_formatted_at_a_useful_precision() {
        assert_eq!(fmt_ms(0.14), "0.1");
        assert_eq!(fmt_ms(9.96), "10.0");
        assert_eq!(fmt_ms(41.4), "41");
        assert_eq!(fmt_ms(184.6), "185");
    }

    /// An Info route change used to count as an issue behind an alarmed
    /// latency tile, which then dropped "no issue raised" while the status
    /// line beside it said "no issues".
    #[test]
    fn an_observation_is_not_an_issue_behind_a_tile() {
        use crate::diagnose::baseline::{BaselineStore, NetworkFingerprint};
        use crate::diagnose::detectors::{Observations, PathObs};
        use crate::diagnose::fixture::path_before;

        let rerouted = |added_ms: f64| {
            let mut after = path_before();
            after[2].ip = Some("203.0.113.44".into());
            after[2].rtt_p50_ms = after[2].rtt_p50_ms.map(|r| r + added_ms);
            Observations {
                paths: vec![PathObs {
                    target: "1.1.1.1".into(),
                    hops: after,
                    previous: Some(path_before()),
                    traced_at: "2026-09-03 06:48:10".into(),
                    destination_reached: Some(true),
                }],
                ..Default::default()
            }
        };
        let base = BaselineStore::new(NetworkFingerprint::new("eth0", None, vec![], None));
        let mut app = App::prepare_with_config(crate::config::NetwatchConfig::default());
        for _ in 0..3 {
            app.diagnose.engine.observe(&rerouted(2.0), &base);
        }
        assert_eq!(
            app.diagnose.engine.primary().len(),
            1,
            "path.changed is open"
        );
        assert!(!issue_behind(&app, &["path."]));

        // 40 ms added makes the same route change an Issue.
        for _ in 0..3 {
            app.diagnose.engine.observe(&rerouted(40.0), &base);
        }
        assert!(issue_behind(&app, &["path."]));
    }

    /// A tile scores against the σ Diagnose judges with. A resolver that
    /// answers in 1.2 ms give or take 0.05 is 16σ out at 2.0 ms against its
    /// raw σ, and 1.6σ against the 0.5 ms floor: the tile went red on a move
    /// the Diagnose tab called nominal.
    #[test]
    fn a_tile_judges_a_flat_baseline_against_the_floor() {
        use crate::diagnose::fixture::RESOLVER;
        let tile = |config: crate::config::NetwatchConfig| {
            let mut app = App::prepare_with_config(config);
            app.diagnose.baselines = crate::diagnose::fixture::baselines();
            app.diagnose
                .baselines
                .seed(RESOLVER, "dns.rtt_p50", 1.2, 0.05, 2_400);
            let r = Reading::baselined(&app, RESOLVER, "dns.rtt_p50", Some(2.0));
            let t = &app.theme;
            let status = [
                (t.status_good, "good"),
                (t.status_warn, "warn"),
                (t.status_error, "error"),
            ]
            .into_iter()
            .find(|(c, _)| *c == r.severity)
            .map(|(_, name)| name);
            (r.detail, r.word, status)
        };
        assert_eq!(
            tile(crate::config::NetwatchConfig::default()),
            (
                "base 1.2 ±0.5".to_string(),
                "nominal".to_string(),
                Some("good")
            )
        );

        // Both floors at 0 is the raw σ, on the tile as in Diagnose.
        let mut unfloored = crate::config::NetwatchConfig::default();
        unfloored.diagnose_thresholds.sigma_floor_ms = 0.0;
        unfloored.diagnose_thresholds.sigma_floor_pct = 0.0;
        assert_eq!(
            tile(unfloored),
            (
                "base 1.2 ±0.1".to_string(),
                "16.0σ high".to_string(),
                Some("error")
            )
        );
    }
}
