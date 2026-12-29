use std::time::{Duration, Instant};

use crate::app::{App, IfaceChangeKind, TimelineFilter, TimelineWindow};
use crate::collectors::network_intel::{Alert, AlertSeverity};
use crate::ui::text::truncate_end as truncate;
use crate::ui::{timeline_tracks, widgets};
use ratatui::{prelude::*, widgets::Paragraph};

fn layout_chunks(area: Rect, events: usize) -> std::rc::Rc<[Rect]> {
    Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // header
            Constraint::Length(1), // filter chips
            Constraint::Length(timeline_tracks::panel_height(area.height, events)),
            Constraint::Min(6),    // events log
            Constraint::Length(3), // footer
        ])
        .split(area)
}

/// Columns the before-and-after pane takes, and the least the tab has to be
/// wide for it. Below that the tracks still read at the cursor.
const AT_WIDTH: u16 = 46;
const AT_FROM: u16 = 116;

pub fn render(f: &mut Frame, app: &App, area: Rect) {
    let now = app.graph_now();
    let events = build_events(app);
    let chunks = layout_chunks(area, filtered(app, &events).len());
    let tracks = timeline_tracks::tracks(app, now);
    let cursor = app.ui.scroll.timeline_cursor.map(|c| c.at);

    widgets::render_header(f, app, chunks[0]);
    render_chip_row(f, app, &events, chunks[1]);
    let marks: Vec<timeline_tracks::Mark> = events
        .iter()
        .filter(|e| filter_matches(TimelineFilter::Notable, e))
        .map(|e| timeline_tracks::Mark {
            when: e.when,
            label: e.summary.clone(),
            color: e.kind.color(&app.theme),
        })
        .collect();
    timeline_tracks::render(f, app, &tracks, &marks, cursor, now, chunks[2]);
    match cursor {
        Some(at) if area.width >= AT_FROM => {
            let split = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Min(0), Constraint::Length(AT_WIDTH)])
                .split(chunks[3]);
            render_events(f, app, &events, split[0]);
            timeline_tracks::render_at(f, app, &tracks, at, now, split[1]);
        }
        _ => render_events(f, app, &events, chunks[3]),
    }
    render_footer(f, app, chunks[4]);
}

// ── Cursor ──────────────────────────────────────────────────

/// A moment on the time axis, and which of the events at that moment the list
/// is on: a browser opens six connections in one tick.
///
/// A time and not a row number, so events arriving at the top of the list do
/// not move it onto another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimelineCursor {
    pub at: Instant,
    pub nth: usize,
}

fn filtered<'a>(app: &App, events: &'a [Event]) -> Vec<&'a Event> {
    events
        .iter()
        .filter(|e| filter_matches(app.ui.timeline_filter, e))
        .collect()
}

/// The row the cursor is on: the event at its time, or the nearest to it. The
/// newest while there is no cursor.
fn selected_index(cursor: Option<TimelineCursor>, events: &[&Event]) -> usize {
    let Some(cursor) = cursor else { return 0 };
    let first = events.partition_point(|e| e.when > cursor.at);
    let same = events[first..]
        .iter()
        .take_while(|e| e.when == cursor.at)
        .count();
    if same > 0 {
        return first + cursor.nth.min(same - 1);
    }
    let gap = |i: usize| {
        let when = events[i].when;
        when.max(cursor.at) - when.min(cursor.at)
    };
    match first {
        0 => 0,
        n if n == events.len() => n - 1,
        n if gap(n - 1) < gap(n) => n - 1,
        n => n,
    }
}

fn cursor_on(events: &[&Event], index: usize) -> Option<TimelineCursor> {
    let at = events.get(index)?.when;
    let first = events.partition_point(|e| e.when > at);
    Some(TimelineCursor {
        at,
        nth: index - first,
    })
}

/// `↑↓`: move by events.
pub fn move_selection(app: &mut App, delta: isize) {
    let events = build_events(app);
    let shown = filtered(app, &events);
    let at = selected_index(app.ui.scroll.timeline_cursor, &shown);
    let to = at
        .saturating_add_signed(delta)
        .min(shown.len().saturating_sub(1));
    let cursor = cursor_on(&shown, to);
    app.ui.scroll.timeline_cursor = cursor;
}

/// `←→`: move through time, a sixtieth of the window a press. Past the right
/// edge is now, which is no cursor.
pub fn move_cursor(app: &mut App, forward: bool) {
    let now = app.graph_now();
    let window = Duration::from_secs(app.ui.timeline_window.seconds());
    let step = window / 60;
    let at = app.ui.scroll.timeline_cursor.map_or(now, |c| c.at);
    let to = if forward {
        at.checked_add(step).filter(|t| *t < now)
    } else {
        let edge = now.checked_sub(window).unwrap_or(at);
        Some(at.checked_sub(step).unwrap_or(at).max(edge))
    };
    app.ui.scroll.timeline_cursor = to.map(|at| TimelineCursor { at, nth: 0 });
}

/// Put the cursor on the event drawn at terminal row `row`, if there is one.
pub fn click(app: &mut App, area: Rect, row: u16) {
    let events = build_events(app);
    let shown = filtered(app, &events);
    let list = layout_chunks(area, shown.len())[3];
    // The border and the column header.
    let Some(line) = row.checked_sub(list.y + 2) else {
        return;
    };
    let visible = list.height.saturating_sub(3);
    if line >= visible {
        return;
    }
    let selected = selected_index(app.ui.scroll.timeline_cursor, &shown);
    let top = crate::ui::processes::window_top(selected, shown.len(), usize::from(visible));
    if let Some(cursor) = cursor_on(&shown, top + usize::from(line)) {
        app.ui.scroll.timeline_cursor = Some(cursor);
    }
}

// ── Event model ─────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Crit,
    Warn,
    Info,
    Ok,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Crit => "crit",
            Kind::Warn => "warn",
            Kind::Info => "info",
            Kind::Ok => "ok",
        }
    }
    fn color(self, t: &crate::theme::Theme) -> Color {
        match self {
            Kind::Crit => t.status_error,
            Kind::Warn => t.status_warn,
            // Routine events take no status colour. A connection opening is
            // not good news and one closing is not information of note; in
            // green and cyan they were most of the colour on the screen, and
            // the amber and red rows they surround are the ones that matter.
            Kind::Info | Kind::Ok => t.text_muted,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum Category {
    Conn,
    Dns,
    Rtt,
    Iface,
    Proc,
    Reset,
    Alert,
    Issue,
}

impl Category {
    fn label(self) -> &'static str {
        match self {
            Category::Conn => "conn",
            Category::Dns => "dns",
            Category::Rtt => "rtt",
            Category::Iface => "iface",
            Category::Proc => "PROC",
            Category::Reset => "RESET",
            Category::Alert => "alert",
            Category::Issue => "issue",
        }
    }
}

struct Event {
    when: Instant,
    kind: Kind,
    category: Category,
    summary: String,
    detail: String,
    /// The far end, for the events that have one: where `↵` goes.
    remote: Option<String>,
    /// How many identical events this row stands for.
    count: usize,
}

fn build_events(app: &App) -> Vec<Event> {
    let mut events: Vec<Event> = Vec::new();

    // Network-intel alerts
    for alert in app.network_intel.active_alerts() {
        events.push(alert_to_event(alert));
    }

    // What Diagnose found, at the moment it started.
    let now = app.graph_now();
    for issue in app.diagnose.engine.issues() {
        let Some(when) = timeline_tracks::issue_opened(app, issue, now) else {
            continue;
        };
        events.push(Event {
            when,
            kind: match issue.severity {
                crate::diagnose::Severity::Critical | crate::diagnose::Severity::High => Kind::Crit,
                crate::diagnose::Severity::Medium => Kind::Warn,
                crate::diagnose::Severity::Info => Kind::Info,
            },
            category: Category::Issue,
            summary: issue.title.clone(),
            detail: issue.subject.label(),
            remote: None,
            count: 1,
        });
    }

    // Connection lifecycle from ConnectionTimeline.tracked
    for tracked in &app.connection_timeline.tracked {
        // A listener or an unconnected datagram socket is a standing fact,
        // not something that happened. They were listed as `established`
        // to `0.0.0.0`, one event per socket.
        if matches!(tracked.state.as_str(), "LISTEN" | "UNCONN") {
            continue;
        }
        let host = remote_host(&tracked.key.remote_addr);
        let verb = if tracked.is_active {
            "opened"
        } else {
            "closed"
        };
        // No process is no name, not a process called `—`: most closed
        // sockets have none by the time they are seen, and `— → 127.0.0.53`
        // down the whole list read as a column of missing data.
        let summary = match &tracked.process_name {
            Some(proc) => format!("{proc} → {host} {verb}"),
            None => format!("{host} {verb}"),
        };
        let detail = format!(
            "{}  age {}",
            tracked.key.protocol,
            duration_label(tracked.last_seen.duration_since(tracked.first_seen))
        );
        events.push(Event {
            // An open connection happened when it was first seen. Stamped
            // with `last_seen`, which every poll moves to now, each live
            // socket was a fresh `0s ago` event on every frame and the list
            // was the connection table again, 400 rows of it.
            when: if tracked.is_active {
                tracked.first_seen
            } else {
                tracked.last_seen
            },
            kind: if tracked.is_active {
                Kind::Ok
            } else {
                Kind::Info
            },
            category: Category::Conn,
            summary,
            detail,
            remote: Some(host.clone()),
            count: 1,
        });
    }

    // Place RTT spikes at their measured completion time, never at redraw time.
    {
        let hs = app.health_prober.status();
        for (label, history, times) in [
            (
                "gateway",
                &hs.gateway_rtt_history,
                &hs.completed.gateway_history,
            ),
            ("DNS", &hs.dns_rtt_history, &hs.completed.dns_history),
        ] {
            let valid: Vec<f64> = history.iter().filter_map(|x| *x).collect();
            if valid.len() < 5 || history.len() != times.len() {
                continue;
            }
            let baseline = valid.iter().sum::<f64>() / valid.len() as f64;
            for (sample, &when) in history.iter().zip(times).rev().take(20) {
                let Some(rtt) = sample else { continue };
                if *rtt > 50.0 && *rtt > baseline * 2.0 {
                    events.push(Event {
                        when,
                        kind: Kind::Warn,
                        category: Category::Rtt,
                        summary: format!(
                            "{} RTT spike {:.0}ms (baseline {:.1}ms)",
                            label, rtt, baseline
                        ),
                        detail: format!("{:.1}× normal", rtt / baseline),
                        remote: None,
                        count: 1,
                    });
                    break;
                }
            }
        }
    }

    // Interface up/down/IP-changed events captured by app.caches.iface_events
    for iface_ev in app.caches.iface_events.iter() {
        let (kind_label, kind) = match iface_ev.kind {
            IfaceChangeKind::Up => ("up", Kind::Ok),
            IfaceChangeKind::Down => ("down", Kind::Warn),
            IfaceChangeKind::IpChanged => ("ip-changed", Kind::Info),
            IfaceChangeKind::Added => ("added", Kind::Info),
            IfaceChangeKind::Removed => ("removed", Kind::Info),
        };
        events.push(Event {
            when: iface_ev.when,
            kind,
            category: Category::Iface,
            summary: format!("{} {}", iface_ev.name, kind_label),
            detail: iface_ev.detail.clone(),
            remote: None,
            count: 1,
        });
    }

    // DNS errors from packets (last ~200)
    let packets = app.packet_collector.get_packets();
    for pkt in packets.iter().rev().take(200) {
        if pkt.protocol != "DNS" {
            continue;
        }
        let info_lc = pkt.info.to_lowercase();
        let (kind, label) = if info_lc.contains("nxdomain") {
            (Kind::Warn, "NXDOMAIN")
        } else if info_lc.contains("server failure") || info_lc.contains("servfail") {
            (Kind::Warn, "SERVFAIL")
        } else if info_lc.contains("refused") {
            (Kind::Warn, "REFUSED")
        } else {
            continue;
        };
        // CapturedPacket only carries timestamp_ns relative to capture start;
        // we don't have a wall-clock Instant. Treat all DNS errors as "now".
        events.push(Event {
            when: Instant::now(),
            kind,
            category: Category::Dns,
            // The endpoints are the detail's job; the summary is the answer.
            summary: format!(
                "{}  {}",
                label,
                truncate(crate::ui::packets::info_after_endpoints(&pkt.info), 120)
            ),
            detail: format!(
                "from {}",
                crate::collectors::packets::format_endpoint(&pkt.src_ip, pkt.src_port.unwrap_or(0))
            ),
            remote: None,
            count: 1,
        });
    }

    events.sort_by_key(|b| std::cmp::Reverse(b.when));
    fold_repeats(events)
}

/// One row for a run of events that say the same thing at the same moment.
///
/// A resolver lookup opens and closes a UDP socket in under a second, and a
/// browser opens six connections to one host at once. Each was its own row,
/// so the list was mostly the same sentence repeated; the ones that differed
/// were pages down. Adjacent events with the same kind and text within two
/// seconds of each other become one row with a count.
fn fold_repeats(events: Vec<Event>) -> Vec<Event> {
    let mut out: Vec<Event> = Vec::with_capacity(events.len());
    for ev in events {
        if let Some(last) = out.last_mut() {
            let near = last.when.saturating_duration_since(ev.when).as_secs() <= 2;
            if near
                && last.kind == ev.kind
                && last.category == ev.category
                && last.summary == ev.summary
            {
                last.count += 1;
                continue;
            }
        }
        out.push(ev);
    }
    out
}

/// The remote address of the event under the cursor, if it has one. Read by
/// `↵`, from the same list the table draws, so the row that is highlighted is
/// the row that is opened.
pub fn selected_remote(app: &App) -> Option<String> {
    let events = build_events(app);
    let shown = filtered(app, &events);
    let at = selected_index(app.ui.scroll.timeline_cursor, &shown);
    shown.get(at).and_then(|e| e.remote.clone())
}

fn alert_to_event(alert: &Alert) -> Event {
    let kind = match alert.severity {
        AlertSeverity::Critical => Kind::Crit,
        AlertSeverity::Warning => Kind::Warn,
    };
    Event {
        when: alert.timestamp,
        kind,
        category: Category::Alert,
        summary: format!("{}  {}", alert.category.label(), alert.message),
        detail: alert.detail.clone(),
        remote: None,
        count: 1,
    }
}

fn filter_matches(filter: TimelineFilter, ev: &Event) -> bool {
    match filter {
        TimelineFilter::All => true,
        // Connections opening and closing is what a network does. Everything
        // else is a thing that happened.
        TimelineFilter::Notable => {
            ev.category != Category::Conn || matches!(ev.kind, Kind::Crit | Kind::Warn)
        }
        TimelineFilter::Crit => ev.kind == Kind::Crit,
        TimelineFilter::Warn => ev.kind == Kind::Warn,
        TimelineFilter::Conn => ev.category == Category::Conn,
        TimelineFilter::Dns => ev.category == Category::Dns,
        TimelineFilter::Rtt => ev.category == Category::Rtt,
        TimelineFilter::Iface => ev.category == Category::Iface,
    }
}

// ── Filter chip row ─────────────────────────────────────────

fn render_chip_row(f: &mut Frame, app: &App, events: &[Event], area: Rect) {
    let t = &app.theme;

    let count_for = |filter: TimelineFilter| -> usize {
        events.iter().filter(|e| filter_matches(filter, e)).count()
    };

    let chips: [TimelineFilter; 8] = [
        TimelineFilter::Notable,
        TimelineFilter::All,
        TimelineFilter::Crit,
        TimelineFilter::Warn,
        TimelineFilter::Conn,
        TimelineFilter::Dns,
        TimelineFilter::Rtt,
        TimelineFilter::Iface,
    ];

    let mut spans: Vec<Span> = vec![Span::styled(" show ", Style::default().fg(t.text_muted))];
    for f in chips.iter() {
        let label = format!("{} {}", f.label(), count_for(*f));
        let active = *f == app.ui.timeline_filter;
        if active {
            spans.push(Span::styled(
                format!(" {} ", label),
                Style::default()
                    .fg(t.text_primary)
                    .bg(t.selection_bg)
                    .bold(),
            ));
        } else {
            spans.push(Span::styled(
                format!(" {} ", label),
                Style::default().fg(t.text_secondary),
            ));
        }
    }

    let range = range_chips(t, app.ui.timeline_window);
    let used: usize = spans.iter().map(|s| s.content.chars().count()).sum();
    let total = area.width as usize;
    let range_w: usize = range.iter().map(|s| s.content.chars().count()).sum();
    if total > used + range_w + 1 {
        spans.push(Span::raw(" ".repeat(total - used - range_w)));
        spans.extend(range);
    }

    f.render_widget(
        Paragraph::new(vec![Line::from(spans), Line::from("")]),
        area,
    );
}

fn range_chips(t: &crate::theme::Theme, current: TimelineWindow) -> Vec<Span<'static>> {
    let mut spans = vec![Span::styled("range ", Style::default().fg(t.text_muted))];
    spans.extend(TimelineWindow::ALL.map(|w| {
        let style = if w == current {
            Style::default()
                .fg(t.text_primary)
                .bg(t.selection_bg)
                .bold()
        } else {
            Style::default().fg(t.text_secondary)
        };
        Span::styled(format!(" {} ", w.label()), style)
    }));
    spans
}

// ── Event log ───────────────────────────────────────────────

fn render_events(f: &mut Frame, app: &App, events: &[Event], area: Rect) {
    let t = &app.theme;

    let filtered = filtered(app, events);
    // Events the default view leaves out, so its list is not read as all
    // there was.
    let folded = if app.ui.timeline_filter == TimelineFilter::Notable {
        events
            .iter()
            .filter(|e| !filter_matches(TimelineFilter::Notable, e))
            .count()
    } else {
        0
    };

    // The list of closed connections stops at the bound, so a window longer
    // than that history does not hold everything that closed in it. What it
    // holds, not the bound: a sweep takes a batch and leaves fewer.
    let closed = if app.connection_timeline.closed_trimmed() {
        format!(
            "  closed: last {}",
            widgets::format_count(app.connection_timeline.closed_len())
        )
    } else {
        String::new()
    };
    let title_right = if app.ui.timeline_filter == TimelineFilter::Notable {
        format!(
            " {} notable · {} folded{closed} ",
            filtered.len(),
            widgets::plural(folded, "connection event")
        )
    } else {
        format!(" {} events  newest first{closed} ", filtered.len())
    };
    let block = widgets::panel_block(t)
        .title(Line::from(Span::styled(
            " events ",
            Style::default().fg(t.title()).bold(),
        )))
        .title(
            Line::from(Span::styled(title_right, Style::default().fg(t.text_muted)))
                .alignment(Alignment::Right),
        );
    let inner = block.inner(area);
    f.render_widget(block, area);

    if inner.height < 2 {
        return;
    }

    let header = "  age        kind  cat    event";
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(
            header,
            Style::default().fg(t.text_muted),
        ))),
        Rect::new(inner.x + 1, inner.y, inner.width.saturating_sub(2), 1),
    );

    if filtered.is_empty() {
        f.render_widget(
            Paragraph::new(Line::from(if folded > 0 {
                vec![
                    Span::styled("nothing notable yet  ", Style::default().fg(t.text_muted)),
                    Span::styled("f", Style::default().fg(t.key_hint).bold()),
                    Span::styled(" connection events", Style::default().fg(t.text_muted)),
                ]
            } else {
                vec![Span::styled(
                    "no events yet",
                    Style::default().fg(t.text_muted),
                )]
            })),
            Rect::new(inner.x + 2, inner.y + 1, inner.width.saturating_sub(2), 1),
        );
        return;
    }

    let max_rows = inner.height.saturating_sub(1) as usize;
    let selected = selected_index(app.ui.scroll.timeline_cursor, &filtered);
    let scroll = crate::ui::processes::window_top(selected, filtered.len(), max_rows);
    let now = app.graph_now();
    // The row's fixed cells take 26 columns. The summary gets what the detail
    // and the repeat count leave, not a flat 50 with half the row empty.
    let text_w = (inner.width as usize).saturating_sub(2 + 26);
    for (i, ev) in filtered.iter().skip(scroll).take(max_rows).enumerate() {
        let detail_w = crate::ui::text::width(&ev.detail).min(50);
        let summary_w = text_w.saturating_sub(detail_w + 2 + 5).max(24);
        let row_y = inner.y + 1 + i as u16;
        let is_selected = i + scroll == selected;
        let age = format_age(now.duration_since(ev.when));
        let line = Line::from(vec![
            Span::styled(
                if is_selected { "▸ " } else { "  " },
                Style::default().fg(t.brand).bold(),
            ),
            Span::styled(format!("{:<10}", age), Style::default().fg(t.text_muted)),
            Span::raw(" "),
            Span::styled(
                format!("{:<5}", ev.kind.label()),
                Style::default().fg(ev.kind.color(t)).bold(),
            ),
            Span::raw(" "),
            Span::styled(
                format!("{:<6}", ev.category.label()),
                Style::default().fg(t.text_muted),
            ),
            Span::raw(" "),
            Span::styled(
                truncate(&ev.summary, summary_w),
                Style::default().fg(t.text_primary),
            ),
            Span::styled(
                if ev.count > 1 {
                    format!(" ×{}", ev.count)
                } else {
                    String::new()
                },
                Style::default().fg(t.text_muted),
            ),
            Span::raw("  "),
            Span::styled(truncate(&ev.detail, 50), Style::default().fg(t.text_muted)),
        ]);
        let row_area = Rect {
            x: inner.x + 1,
            y: row_y,
            width: inner.width.saturating_sub(2),
            height: 1,
        };
        let para = if is_selected {
            Paragraph::new(line).style(Style::default().bg(t.selection_bg))
        } else {
            Paragraph::new(line)
        };
        f.render_widget(para, row_area);
    }
}

fn format_age(d: Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{}s ago", s)
    } else if s < 3600 {
        format!("{}m ago", s / 60)
    } else if s < 86_400 {
        format!("{}h ago", s / 3600)
    } else {
        format!("{}d ago", s / 86_400)
    }
}

fn duration_label(d: Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{}s", s)
    } else if s < 3600 {
        format!("{}m{}s", s / 60, s % 60)
    } else {
        format!("{}h{}m", s / 3600, (s % 3600) / 60)
    }
}

// ── helpers ─────────────────────────────────────────────────

fn render_footer(f: &mut Frame, app: &App, area: Rect) {
    let hints = vec![
        widgets::hint("←→", "cursor"),
        widgets::hint("f", "filter"),
        widgets::hint("t", "range"),
        widgets::hint("↵", "connections"),
    ];
    widgets::render_footer(f, app, area, hints);
}

fn remote_host(addr: &str) -> String {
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
    use crate::collectors::connections::MAX_CLOSED_HISTORY;
    use crate::testutil::connections::synthetic_connections;
    use ratatui::{backend::TestBackend, Terminal};

    fn screen(app: &App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(160, 50)).unwrap();
        terminal.draw(|f| render(f, app, f.area())).unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect()
    }

    /// Past the bound the list of closed connections has lost some, and the
    /// title says so rather than leaving it to look complete.
    #[test]
    fn the_title_says_once_closed_history_is_trimmed() {
        let mut app =
            crate::app::App::prepare_with_config(crate::config::NetwatchConfig::default());
        let rows = synthetic_connections(MAX_CLOSED_HISTORY + 1, 1);

        app.connection_timeline.update(&rows[..MAX_CLOSED_HISTORY]);
        app.connection_timeline.update(&[]);
        assert!(!app.connection_timeline.closed_trimmed());
        assert!(!screen(&app).contains("closed:"));

        // One past the bound sweeps a batch, so it holds fewer than the bound.
        app.connection_timeline.update(&rows);
        app.connection_timeline.update(&[]);
        assert!(app.connection_timeline.closed_trimmed());
        assert_eq!(app.connection_timeline.closed_len(), 1_745);
        assert!(screen(&app).contains("closed: last 1,745"));
    }

    fn event(when: Instant, category: Category, summary: &str) -> Event {
        Event {
            when,
            kind: Kind::Info,
            category,
            summary: summary.into(),
            detail: String::new(),
            remote: None,
            count: 1,
        }
    }

    /// The cursor is a time, so events arriving above it leave it where it
    /// was. As a row number it moved to another event every tick.
    #[test]
    fn new_events_do_not_move_the_selection() {
        let t0 = Instant::now();
        let at = |n| t0 + Duration::from_secs(n);
        // Two events in one tick, as when a page opens several connections.
        let old = [
            event(at(5), Category::Iface, "c"),
            event(at(5), Category::Iface, "b"),
            event(at(1), Category::Iface, "a"),
        ];
        let list: Vec<&Event> = old.iter().collect();
        for i in 0..3 {
            let cursor = cursor_on(&list, i);
            assert_eq!(selected_index(cursor, &list), i);
            let newer = event(at(9), Category::Iface, "d");
            let mut grown = vec![&newer];
            grown.extend(&list);
            assert_eq!(selected_index(cursor, &grown), i + 1);
        }
        assert_eq!(selected_index(None, &list), 0, "no cursor is the newest");
        let between = |n| Some(TimelineCursor { at: at(n), nth: 0 });
        assert_eq!(selected_index(between(2), &list), 2, "the nearest event");
        assert_eq!(selected_index(between(20), &list), 0);
        assert_eq!(selected_index(None, &[]), 0);
    }

    /// The tab opens on what happened, and says how much it left out.
    #[test]
    fn routine_connections_are_folded_until_asked_for() {
        let mut app =
            crate::app::App::prepare_with_config(crate::config::NetwatchConfig::default());
        app.connection_timeline.update(&synthetic_connections(4, 1));
        let quiet = screen(&app);
        assert!(quiet.contains("0 notable"), "{quiet}");
        assert!(quiet.contains("nothing notable yet"), "{quiet}");
        app.ui.timeline_filter = TimelineFilter::All;
        assert!(screen(&app).contains("opened"));

        let now = Instant::now();
        assert!(!filter_matches(
            TimelineFilter::Notable,
            &event(now, Category::Conn, "x")
        ));
        assert!(filter_matches(
            TimelineFilter::Notable,
            &event(now, Category::Iface, "x")
        ));
    }

    /// `t` changed a setting nothing on the tab read.
    #[test]
    fn the_range_key_changes_the_axis() {
        let mut app =
            crate::app::App::prepare_with_config(crate::config::NetwatchConfig::default());
        app.session_started_at -= Duration::from_secs(4000);
        app.ui.timeline_window = TimelineWindow::Min5;
        assert!(screen(&app).contains("last 5 min"));
        app.ui.timeline_window = TimelineWindow::Hour1;
        assert!(screen(&app).contains("last 60 min"));
    }

    /// `←` opens the comparison, `→` past now and `esc` close it.
    #[test]
    fn the_cursor_opens_and_closes_the_comparison() {
        let mut app =
            crate::app::App::prepare_with_config(crate::config::NetwatchConfig::default());
        assert!(!screen(&app).contains("1m before"));
        move_cursor(&mut app, false);
        assert!(screen(&app).contains("1m before"));
        move_cursor(&mut app, true);
        move_cursor(&mut app, true);
        assert_eq!(app.ui.scroll.timeline_cursor, None);
        assert!(!screen(&app).contains("1m before"));
    }
}
