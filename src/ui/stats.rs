use std::time::{Duration, Instant};

use crate::app::{App, StatsRange, Tab};
use crate::collectors::pulse::Way;
use crate::collectors::range_stats::{self, Shares, Window};
use crate::collectors::traffic::InterfaceTraffic;
use crate::graph::{Signal, Trace};
use crate::theme::Theme;
use crate::ui::dashboard::{active_ifaces, mirror_ceilings};
use crate::ui::text::{truncate_end, width};
use crate::ui::widgets::{self, Panel};
use ratatui::{prelude::*, widgets::Paragraph};

const TOTALS_H: u16 = 4;
/// Names each breakdown lists before the rest are one row.
const NAMED: usize = 5;
/// Rows the charts keep.
const CHARTS_MIN_H: u16 = 8;

pub fn render(f: &mut Frame, app: &App, area: Rect) {
    let now = app.graph_now();
    let window = app.range_stats.window(app.ui.stats_range, now);
    let breakdowns = [
        Breakdown::new(app, "protocols", &window.now.protocols, false),
        Breakdown::new(app, "processes", &window.now.processes, false),
        Breakdown::new(app, "remotes", &window.now.remotes, true),
    ];

    let frame = widgets::frame_layout(area);
    widgets::render_header(f, app, frame.header);
    let (strip, body) = widgets::take_top(frame.content, 1);
    let (totals, body) = widgets::take_top(body, TOTALS_H);
    // A bar under each name where there is room for it.
    let rows = breakdowns.iter().map(|b| b.rows.len()).max().unwrap_or(0) as u16;
    let room = body.height.saturating_sub(CHARTS_MIN_H);
    let bars = rows * 2 + 2 <= room;
    let want = (if bars { rows * 2 } else { rows }).max(1) + 2;
    let (shares, charts) = widgets::take_top(body, want.min(room));

    render_strip(f, app, strip);
    render_totals(f, app, &window, totals);
    let thirds = Layout::horizontal([Constraint::Ratio(1, 3); 3]).split(shares);
    for ((b, area), tab) in
        breakdowns
            .iter()
            .zip(thirds.iter())
            .zip([Tab::Packets, Tab::Processes, Tab::Connections])
    {
        render_breakdown(f, app, b, *area, tab, bars);
    }
    let halves =
        Layout::horizontal([Constraint::Ratio(2, 5), Constraint::Ratio(3, 5)]).split(charts);
    render_rtt(f, app, halves[0]);
    render_throughput(f, app, &window, now, halves[1]);
    let hints = vec![widgets::hint("t", "range")];
    widgets::render_footer(f, app, frame.footer, hints);
}

fn render_strip(f: &mut Frame, app: &App, area: Rect) {
    let options = [
        StatsRange::Min1,
        StatsRange::Min5,
        StatsRange::Min15,
        StatsRange::Hour1,
        StatsRange::Hour24,
        StatsRange::Session,
    ]
    .map(|r| (r.label().to_string(), r == app.ui.stats_range));
    let controls = [widgets::Control::new("range", options.to_vec())];
    widgets::render_control_strip(f, &app.theme, area, &controls, Vec::new(), &[]);
}

// ── totals ──────────────────────────────────────────────────

/// What the counts are of, and what they are compared with.
fn totals_meta(range: StatsRange, w: &Window) -> String {
    match range_stats::span(range) {
        None => format!("since netwatch started, {}", span_label(w.covered)),
        Some(span) if w.covered < span => {
            format!("{} of {} so far", span_label(w.covered), range.label())
        }
        Some(_) if w.before.is_some() => {
            format!(
                "last {} against the {} before",
                range.label(),
                range.label()
            )
        }
        Some(_) => format!("last {}", range.label()),
    }
}

fn span_label(d: Duration) -> String {
    crate::uptime::duration(d.as_secs())
}

/// `+12%`, `-40%`, or `×8` from double up. Nothing where there is nothing to
/// compare with.
fn change(now: u64, before: Option<u64>) -> String {
    match before {
        None | Some(0) => String::new(),
        Some(b) => {
            let ratio = now as f64 / b as f64;
            if ratio >= 1.95 {
                format!("×{ratio:.0}")
            } else {
                match (ratio * 100.0 - 100.0).round() as i64 {
                    0 => "same".into(),
                    p => format!("{p:+}%"),
                }
            }
        }
    }
}

fn render_totals(f: &mut Frame, app: &App, w: &Window, area: Rect) {
    let t = &app.theme;
    let inner = Panel::new("totals")
        .meta(totals_meta(app.ui.stats_range, w))
        .render(f, t, area);
    if inner.height < 2 {
        return;
    }
    let (now, before) = (&w.now, w.before.as_ref());
    // Lookups are read from packets, so without any there is no count.
    let captured = !now.protocols.is_empty();
    let dns = if captured {
        widgets::format_count(now.dns_lookups as usize)
    } else {
        "—".into()
    };
    let failed = match (captured, now.dns_failed) {
        (false, _) => (String::new(), t.text_muted),
        (_, 0) => ("0 failed".into(), t.text_muted),
        (_, n) => (format!("{n} failed"), t.status_warn),
    };
    let retransmits = if app.range_stats.retransmits_measured {
        widgets::format_count(now.retransmits as usize)
    } else {
        "—".into()
    };
    let cells = [
        (
            "received",
            widgets::format_bytes_total(now.rx_bytes),
            (
                change(now.rx_bytes, before.map(|b| b.rx_bytes)),
                t.text_muted,
            ),
        ),
        (
            "sent",
            widgets::format_bytes_total(now.tx_bytes),
            (
                change(now.tx_bytes, before.map(|b| b.tx_bytes)),
                t.text_muted,
            ),
        ),
        (
            "packets",
            widgets::format_count(now.packets as usize),
            (change(now.packets, before.map(|b| b.packets)), t.text_muted),
        ),
        ("dns lookups", dns, failed),
        (
            "retransmits",
            retransmits,
            (
                change(now.retransmits, before.map(|b| b.retransmits)),
                t.text_muted,
            ),
        ),
    ];
    let cols = Layout::horizontal([Constraint::Ratio(1, 5); 5]).split(inner);
    for (i, ((label, value, (note, color)), col)) in cells.into_iter().zip(cols.iter()).enumerate()
    {
        let mut col = *col;
        if i > 0 {
            let rule = Line::from(Span::styled("│", Style::default().fg(t.border)));
            f.render_widget(
                Paragraph::new(vec![rule.clone(), rule]),
                Rect { width: 1, ..col },
            );
        }
        col.x += 1 + u16::from(i > 0);
        col.width = col.width.saturating_sub(2 + u16::from(i > 0));
        let room = usize::from(col.width);
        let pad = room.saturating_sub(width(&value) + width(&note));
        let mut line = vec![Span::styled(
            value,
            Style::default().fg(t.text_primary).bold(),
        )];
        // The change goes before it touches the number.
        if pad > 0 {
            line.push(Span::raw(" ".repeat(pad)));
            line.push(Span::styled(note, Style::default().fg(color)));
        }
        f.render_widget(
            Paragraph::new(vec![
                Line::from(Span::styled(
                    truncate_end(label, room),
                    Style::default().fg(t.text_muted),
                )),
                Line::from(line),
            ]),
            Rect { height: 2, ..col },
        );
    }
}

// ── breakdowns ──────────────────────────────────────────────

struct Breakdown {
    title: &'static str,
    /// Name, bytes, and whether it is the row for all the others.
    rows: Vec<(String, u64, bool)>,
    total: u64,
}

impl Breakdown {
    fn new(app: &App, title: &'static str, shares: &Shares, hosts: bool) -> Self {
        let mut named: Vec<(&str, u64)> = shares
            .iter()
            .filter(|(name, _)| *name != range_stats::REST)
            .map(|(name, &bytes)| (name.as_str(), bytes))
            .collect();
        // By bytes, then by name: equal shares must not swap between frames.
        named.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let total = shares.values().sum();
        let shown: u64 = named.iter().take(NAMED).map(|r| r.1).sum();
        let more = named.len().saturating_sub(NAMED);
        let mut rows: Vec<_> = named
            .iter()
            .take(NAMED)
            .map(|&(name, bytes)| {
                let label = hosts
                    .then(|| app.packet_collector.dns_cache.lookup(name))
                    .flatten()
                    .unwrap_or_else(|| name.to_string());
                (label, bytes, false)
            })
            .collect();
        if total > shown {
            // Past what a bucket names there is no telling how many.
            let label = if shares.contains_key(range_stats::REST) || more == 0 {
                "all others".to_string()
            } else {
                format!("{more} more")
            };
            rows.push((label, total - shown, true));
        }
        Self { title, rows, total }
    }
}

fn percent(bytes: u64, total: u64) -> String {
    let p = bytes as f64 / total.max(1) as f64 * 100.0;
    if bytes > 0 && p < 1.0 {
        "<1%".into()
    } else {
        format!("{p:.0}%")
    }
}

fn render_breakdown(f: &mut Frame, app: &App, b: &Breakdown, area: Rect, tab: Tab, bars: bool) {
    if area.is_empty() {
        return;
    }
    let t = &app.theme;
    let inner = Panel::new(b.title)
        .tab_badge(tab)
        .meta("by bytes")
        .render(f, t, area);
    let inner = Rect {
        x: inner.x + 1,
        width: inner.width.saturating_sub(2),
        ..inner
    };
    if inner.is_empty() {
        return;
    }
    if b.rows.is_empty() {
        let why = if app.packet_collector.is_capturing() {
            "nothing in this range"
        } else {
            "needs packet capture"
        };
        f.render_widget(
            Paragraph::new(why).style(Style::default().fg(t.text_muted)),
            inner,
        );
        return;
    }
    let step = if bars { 2 } else { 1 };
    let w = usize::from(inner.width);
    for (i, (label, bytes, rest)) in b.rows.iter().enumerate() {
        let y = inner.y + i as u16 * step;
        if y >= inner.bottom() {
            break;
        }
        let row = Rect {
            y,
            height: 1,
            ..inner
        };
        let size = widgets::format_bytes_total(*bytes);
        let share = percent(*bytes, b.total);
        // The size gives way to the name in a narrow panel.
        let figures = if w >= 30 {
            format!("{size:>9}{share:>6}")
        } else {
            format!("{share:>5}")
        };
        let name = truncate_end(label, w.saturating_sub(figures.len() + 1));
        let pad = w.saturating_sub(width(&name) + figures.len());
        let (size, share) = figures.split_at(figures.len() - if w >= 30 { 6 } else { 5 });
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    name,
                    Style::default().fg(if *rest { t.text_muted } else { t.text_primary }),
                ),
                Span::raw(" ".repeat(pad)),
                Span::styled(size.to_string(), Style::default().fg(t.text_muted)),
                Span::styled(
                    share.to_string(),
                    Style::default().fg(t.text_primary).bold(),
                ),
            ])),
            row,
        );
        if bars && y + 1 < inner.bottom() {
            // Of the whole, as the percentage is, and never empty beside a
            // number.
            let full =
                ((*bytes as f64 / b.total.max(1) as f64 * w as f64).round() as usize).clamp(1, w);
            let color = if *rest { t.text_muted } else { t.neutral() };
            f.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled("■".repeat(full), Style::default().fg(color)),
                    Span::styled("·".repeat(w - full), Style::default().fg(t.border)),
                ])),
                Rect { y: y + 1, ..row },
            );
        }
    }
}

// ── round trips ─────────────────────────────────────────────

/// Bins each cover half a doubling: 1, 1.4, 2, 2.8, 4 … ms. The first takes
/// everything quicker, the last everything slower.
const BINS: usize = 20;

fn bin(ms: f64) -> usize {
    if ms <= 1.0 {
        return 0;
    }
    ((ms.log2() * 2.0).floor() as usize).min(BINS - 1)
}

/// The kernel's round trip to each peer this machine has a connection open to,
/// smallest first.
fn round_trips(app: &App) -> Vec<(f64, String)> {
    let (flows, at) = app.tcp_info.timed_snapshot();
    if !at.is_some_and(|at| at.elapsed() < Duration::from_secs(30)) {
        return Vec::new();
    }
    let mut all: Vec<(f64, String)> = flows
        .iter()
        .filter_map(|((_, remote), info)| {
            let ip = crate::app::addr_parts(remote).0?;
            let addr: std::net::IpAddr = ip.parse().ok()?;
            let ms = f64::from(info.rtt_us.filter(|&us| us > 0)?) / 1000.0;
            (!addr.to_canonical().is_loopback()).then(|| (ms, ip.to_string()))
        })
        .collect();
    all.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    all
}

/// Nearest rank, of values already in order.
fn rank(sorted: &[(f64, String)], q: f64) -> f64 {
    let i = (sorted.len() as f64 * q).ceil() as usize;
    sorted[i.clamp(1, sorted.len()) - 1].0
}

fn ms(v: f64) -> String {
    if v < 10.0 {
        format!("{v:.1} ms")
    } else {
        format!("{v:.0} ms")
    }
}

fn render_rtt(f: &mut Frame, app: &App, area: Rect) {
    if area.is_empty() {
        return;
    }
    let t = &app.theme;
    let trips = round_trips(app);
    let muted = Style::default().fg(t.text_muted);
    let inner = Panel::new("round trips")
        .meta(if trips.is_empty() {
            "now".to_string()
        } else {
            format!("{} now", widgets::plural(trips.len(), "connection"))
        })
        .render(f, t, area);
    let inner = Rect {
        x: inner.x + 1,
        width: inner.width.saturating_sub(2),
        ..inner
    };
    if inner.is_empty() {
        return;
    }
    let Some((slowest, host)) = trips.last() else {
        let why = if app.tcp_info.timed_snapshot().1.is_some() {
            "no open connections to other hosts"
        } else {
            "not measured yet"
        };
        f.render_widget(Paragraph::new(why).style(muted), inner);
        return;
    };

    let mut counts = [0u64; BINS];
    for (v, _) in &trips {
        counts[bin(*v)] += 1;
    }
    let first = counts.iter().position(|&n| n > 0).unwrap_or(0);
    let last = counts.iter().rposition(|&n| n > 0).unwrap_or(0);
    // At least four doublings, so one connection is not a chart of one bar.
    let first = first.min(last.saturating_sub(7));
    let shown = (last + 1 - first).max(8);
    let last = first + shown;

    // The figures under the bars, then who is slowest, as rows allow.
    let notes: u16 = match inner.height {
        0..=4 => 1,
        _ => 2,
    };
    let plot_h = inner.height.saturating_sub(notes + 1);
    let col = inner.width / shown as u16;
    if plot_h > 0 && col > 0 {
        let peak = counts.iter().copied().max().unwrap_or(1);
        let buf = f.buffer_mut();
        // A gap between bars where they are wide enough to spare it.
        let bar = if col >= 3 { col - 1 } else { col };
        for (i, bin) in (first..last).enumerate() {
            let n = counts.get(bin).copied().unwrap_or(0);
            let eighths = (n as f64 / peak as f64 * f64::from(plot_h) * 8.0).round() as u16;
            let eighths = eighths.max(u16::from(n > 0));
            for dy in 0..plot_h {
                let fill = eighths.saturating_sub(dy * 8).min(8);
                if fill == 0 {
                    break;
                }
                let glyph = [" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"][usize::from(fill)];
                for dx in 0..bar {
                    let x = inner.x + i as u16 * col + dx;
                    buf[(x, inner.y + plot_h - 1 - dy)]
                        .set_symbol(glyph)
                        .set_fg(t.neutral());
                }
            }
        }
        // A label where each doubling starts, as they fit.
        let mut free = inner.x;
        for (i, bin) in (first..last).enumerate().filter(|(_, b)| b % 2 == 0) {
            let text = (1u32 << (bin / 2)).to_string();
            let x = inner.x + i as u16 * col;
            let w = text.len() as u16;
            if x >= free && x + w <= inner.right() {
                f.render_widget(
                    Paragraph::new(text).style(muted),
                    Rect::new(x, inner.y + plot_h, w, 1),
                );
                free = x + w + 1;
            }
        }
        let unit = "ms";
        if free + 2 <= inner.right() {
            f.render_widget(
                Paragraph::new(unit).style(muted),
                Rect::new(inner.right() - 2, inner.y + plot_h, 2, 1),
            );
        }
    }
    let figures = [
        ("p50 ", ms(rank(&trips, 0.5))),
        ("p95 ", ms(rank(&trips, 0.95))),
        ("max ", ms(*slowest)),
    ];
    let wide: usize = figures.iter().map(|(l, v)| width(l) + width(v) + 3).sum();
    let all = wide <= usize::from(inner.width) + 3;
    let figures: Vec<Span> = figures
        .into_iter()
        .enumerate()
        .filter(|(i, _)| all || *i != 1)
        .flat_map(|(_, (label, value))| {
            [
                Span::styled(label, muted),
                Span::styled(
                    format!("{value}   "),
                    Style::default().fg(t.text_primary).bold(),
                ),
            ]
        })
        .collect();
    let mut lines = vec![Line::from(figures)];
    if notes > 1 {
        let name = app
            .packet_collector
            .dns_cache
            .lookup(host)
            .unwrap_or_else(|| host.clone());
        let room = usize::from(inner.width).saturating_sub(9);
        lines.push(Line::from(vec![
            Span::styled("slowest  ", muted),
            Span::styled(
                truncate_end(&name, room),
                Style::default().fg(t.text_secondary),
            ),
        ]));
    }
    f.render_widget(
        Paragraph::new(lines),
        Rect {
            y: inner.bottom().saturating_sub(notes),
            height: notes,
            ..inner
        },
    );
}

// ── throughput ──────────────────────────────────────────────

/// Received and sent, as finely as `shown` allows: the refreshes' own readings
/// while they reach back that far, and the buckets for the rest.
///
/// `shown` is what the plot covers now and not the range that was picked. A
/// range of an hour opens on the last few minutes, and one-minute buckets
/// stretched over those are a few wide blocks.
fn signals(app: &App, actives: &[&InterfaceTraffic], shown: Duration, now: Instant) -> [Signal; 2] {
    let tick = Duration::from_millis(app.user_config.refresh_rate_ms.max(1000));
    let kept = tick * crate::app::tick_history_len(app.user_config.refresh_rate_ms) as u32;
    if shown < kept {
        return [Way::Rx, Way::Tx].map(|way| app.traffic_signal(actives, way));
    }
    let (rx, tx, each) = app.range_stats.rates(shown, now);
    let end = app.range_stats.rates_end(shown, now);
    [rx, tx].map(|v| {
        // A bucket is drawn at the first refresh after it is full.
        Signal::regular(v, end, Duration::from_secs(each)).read_every(app.refresh_interval())
    })
}

fn render_throughput(f: &mut Frame, app: &App, w: &Window, now: Instant, area: Rect) {
    if area.is_empty() {
        return;
    }
    let t = &app.theme;
    let range = app.ui.stats_range;
    let span = range_stats::span(range)
        .unwrap_or(w.covered)
        .max(Duration::from_secs(60));
    let interfaces = app.traffic.interfaces();
    let actives = active_ifaces(&interfaces, &app.interface_info);
    let window = app.graph_span(span);
    let [rx, tx] = signals(app, &actives, window.at(now), now);

    let head = |arrow: &str, name: &str, rate: f64, color: Color| {
        vec![
            Span::styled(format!("{arrow} {name} "), Style::default().fg(color)),
            Span::styled(
                widgets::format_bytes_rate(rate),
                Style::default().fg(color).bold(),
            ),
        ]
    };
    let mut meta = head(
        "▲",
        "rx",
        actives.iter().map(|i| i.rx_rate).sum(),
        t.rx_rate,
    );
    meta.push(Span::raw("  "));
    meta.extend(head(
        "▼",
        "tx",
        actives.iter().map(|i| i.tx_rate).sum(),
        t.tx_rate,
    ));
    let inner = Panel::new("throughput")
        .tab_badge(Tab::Interfaces)
        .meta_styled(meta)
        .render(f, t, area);
    if inner.height < 4 || inner.width < 20 {
        return;
    }

    let gutter = 9;
    let plot = Rect {
        x: inner.x + gutter,
        width: inner.width - gutter - 1,
        height: inner.height - 1,
        ..inner
    };
    let slots = usize::from(plot.width) * crate::graph::samples_per_column(app.graph_style);
    let trace = Trace::new(now, window, slots, vec![rx, tx], |v| {
        mirror_ceilings(v).into_iter().map(|m| m.max(1)).collect()
    });
    let ceilings = trace.ceilings();
    let (rx_max, tx_max) = (ceilings[0], ceilings[1]);
    let rx_h = crate::graph::show_mirrored(
        f.buffer_mut(),
        plot,
        &trace,
        app.graph_style,
        (t.rx_rate, t.tx_rate),
        app.graph_opts(),
    );
    let label = |f: &mut Frame, y: u16, text: String| {
        f.render_widget(
            Paragraph::new(text).style(Style::default().fg(t.text_muted)),
            Rect::new(inner.x + 1, y, gutter - 1, 1),
        );
    };
    label(f, plot.y, widgets::format_bytes_total(rx_max));
    if rx_h > 1 {
        label(f, plot.y + rx_h - 1, "0".into());
    }
    if plot.height > rx_h + 1 {
        label(f, plot.bottom() - 1, widgets::format_bytes_total(tx_max));
    }
    render_axis(
        f,
        t,
        Rect {
            y: plot.bottom(),
            height: 1,
            ..plot
        },
        trace.window(),
    );
}

fn render_axis(f: &mut Frame, t: &Theme, area: Rect, span: Duration) {
    let muted = Style::default().fg(t.text_muted);
    let ago = |d: Duration| match d.as_secs() {
        s if s < 120 => format!("-{s}s"),
        // Half of an odd number of minutes.
        s if s < 7_200 && s % 60 != 0 => format!("-{}m{:02}s", s / 60, s % 60),
        s if s < 7_200 => format!("-{}m", s / 60),
        s => format!("-{}h", s / 3_600),
    };
    f.render_widget(Paragraph::new(ago(span)).style(muted), area);
    for (text, align) in [
        (ago(span / 2), Alignment::Center),
        ("now".to_string(), Alignment::Right),
    ] {
        let w = text.len() as u16;
        let x = match align {
            Alignment::Center => area.x + area.width.saturating_sub(w) / 2,
            _ => area.right().saturating_sub(w),
        };
        if area.width >= 24 || align == Alignment::Right {
            f.render_widget(
                Paragraph::new(text).style(muted),
                Rect::new(x, area.y, w, 1),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::range_stats::Counts;
    use crate::collectors::tcp_info::TcpInfo;
    use crate::config::NetwatchConfig;
    use ratatui::{backend::TestBackend, Terminal};

    fn screen(app: &App, w: u16, h: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| render(f, app, f.area())).unwrap();
        let buf = terminal.backend().buffer();
        (0..h)
            .map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn a_change_is_a_percentage_until_it_doubles() {
        assert_eq!(change(112, Some(100)), "+12%");
        assert_eq!(change(60, Some(100)), "-40%");
        assert_eq!(change(800, Some(100)), "×8");
        assert_eq!(change(100, Some(100)), "same");
        assert_eq!(change(5, Some(0)), "");
        assert_eq!(change(5, None), "");
    }

    #[test]
    fn the_totals_say_what_they_cover() {
        let w = |secs, before: bool| Window {
            now: Counts::default(),
            before: before.then(Counts::default),
            covered: Duration::from_secs(secs),
        };
        assert_eq!(
            totals_meta(StatsRange::Min5, &w(43, false)),
            "43s of 5m so far"
        );
        assert_eq!(totals_meta(StatsRange::Min5, &w(300, false)), "last 5m");
        assert_eq!(
            totals_meta(StatsRange::Min5, &w(300, true)),
            "last 5m against the 5m before"
        );
        assert_eq!(
            totals_meta(StatsRange::Session, &w(90, false)),
            "since netwatch started, 1m 30s"
        );
    }

    /// The rows add up to the whole, whatever the buckets left unnamed.
    #[test]
    fn a_breakdown_adds_up() {
        let app = App::prepare_with_config(NetwatchConfig::default());
        let mut shares: Shares = (1..=7u64).map(|i| (format!("p{i}"), i * 100)).collect();
        let b = Breakdown::new(&app, "processes", &shares, false);
        assert_eq!(b.rows[0], ("p7".to_string(), 700, false));
        assert_eq!(b.rows[5], ("2 more".to_string(), 300, true));
        assert_eq!(b.rows.iter().map(|r| r.1).sum::<u64>(), b.total);
        shares.insert(range_stats::REST.into(), 50);
        let b = Breakdown::new(&app, "processes", &shares, false);
        assert_eq!(b.rows[5], ("all others".to_string(), 350, true));
        assert_eq!(percent(1, 1_000), "<1%");
        assert_eq!(percent(0, 0), "0%");
    }

    /// An hour's graph was one-minute blocks for its first hour.
    #[test]
    fn a_long_range_opens_on_the_refreshes_own_readings() {
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        let row = InterfaceTraffic {
            name: "eth0".into(),
            rx_history: (1..=30u64).map(|v| v * 100).collect(),
            tx_history: vec![7; 30].into(),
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
            sample_times: Default::default(),
        };
        let now = app.graph_now();
        for (motion, peak) in [(true, 3_000), (false, 0)] {
            app.user_config.graph_motion = motion;
            // At one step a refresh the plot is an hour long from the start.
            let shown = if motion { 30 } else { 3_600 };
            let [rx, _] = signals(&app, &[&row], Duration::from_secs(shown), now);
            let span = app.graph_span(Duration::from_secs(shown));
            let trace = Trace::single(now, span, 100, rx, |v| v.iter().copied().max().unwrap_or(1));
            assert_eq!(trace.values(0).into_iter().max().unwrap_or(0), peak);
        }
    }

    #[test]
    fn round_trips_are_binned_by_half_doublings() {
        assert_eq!([0.2, 1.0, 1.5, 2.0, 16.0].map(bin), [0, 0, 1, 2, 8]);
        assert_eq!(bin(1e9), BINS - 1);
    }

    /// Round trips need no capture. This machine's own sockets are left out,
    /// and the slowest peer is named.
    #[test]
    fn round_trips_come_from_the_kernel() {
        let app = App::prepare_with_config(NetwatchConfig::default());
        assert!(screen(&app, 150, 45).contains("not measured yet"));
        let flow = |remote: &str, us| {
            (
                ("10.0.0.2:5000".to_string(), remote.to_string()),
                TcpInfo {
                    rtt_us: Some(us),
                    ..Default::default()
                },
            )
        };
        app.tcp_info.publish_for_test(
            [
                flow("203.0.113.5:443", 12_000),
                flow("203.0.113.6:443", 13_000),
                flow("203.0.113.7:443", 180_000),
                flow("127.0.0.1:3000", 20),
            ]
            .into(),
        );
        let s = screen(&app, 150, 45);
        for text in [
            "3 connections now",
            "p50 13 ms",
            "max 180 ms",
            "slowest  203.0.113.7",
            "needs packet capture",
        ] {
            assert!(s.contains(text), "{text}:\n{s}");
        }
    }
}
