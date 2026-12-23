//! The Timeline's stacked tracks: one metric a row against one time axis, with
//! the notable events marked under it and a cursor through all of them.
//!
//! Every track is drawn from timestamped samples on one grid, so a column is
//! the same moment on each row. What moved together, and what did not, is the
//! question the stack answers.

use std::time::{Duration, Instant};

use crate::app::{App, TimelineWindow};
use crate::ui::widgets;
use ratatui::{prelude::*, widgets::Paragraph};

/// Columns the name takes, and the reading at the right-hand end.
const LABEL: u16 = 14;
const READING: u16 = 11;

/// The cursor's comparison: the minute before it against the ten seconds
/// after. A probe runs every five seconds, so the second holds two of them.
const BEFORE: Duration = Duration::from_secs(60);
const AFTER: Duration = Duration::from_secs(10);

/// One metric's samples, oldest first.
pub struct Track {
    pub label: &'static str,
    /// `None` is a measurement that was tried and got no answer.
    samples: Vec<(Instant, Option<f64>)>,
    /// How long a sample stands for, when no later one replaces it.
    hold: Duration,
    format: fn(f64) -> String,
    color: Color,
    /// When a Diagnose issue on this metric opened, and its colour.
    trouble: Option<(Instant, Color)>,
}

impl Track {
    /// The reading in force at `at`.
    fn value_at(&self, at: Instant) -> Option<f64> {
        let i = self.samples.partition_point(|(when, _)| *when <= at);
        let (when, value) = self.samples.get(i.checked_sub(1)?)?;
        (at.saturating_duration_since(*when) <= self.hold)
            .then_some(*value)
            .flatten()
    }

    fn mean(&self, from: Instant, to: Instant) -> Option<f64> {
        let (n, sum) = self
            .samples
            .iter()
            .filter(|(when, _)| *when >= from && *when < to)
            .filter_map(|(_, v)| *v)
            .fold((0u32, 0.0), |(n, sum), v| (n + 1, sum + v));
        (n > 0).then(|| sum / f64::from(n))
    }

    /// The mean of the minute before `at`, and of the ten seconds from it.
    fn around(&self, at: Instant) -> (Option<f64>, Option<f64>) {
        let before = at.checked_sub(BEFORE).unwrap_or(at);
        (self.mean(before, at), self.mean(at, at + AFTER))
    }

    fn color_at(&self, at: Instant) -> Color {
        match self.trouble {
            Some((since, color)) if at >= since => color,
            _ => self.color,
        }
    }
}

/// The plot's time base.
#[derive(Clone, Copy)]
struct Grid {
    end: Instant,
    slot: Duration,
    slots: usize,
}

impl Grid {
    /// Slot edges sit at fixed moments of the session. Anchored to "now", a
    /// sample crossed an edge on its own tick and the shape shimmered instead
    /// of scrolling.
    fn new(origin: Instant, now: Instant, window: Duration, slots: usize) -> Self {
        let slot = (window / slots.max(1) as u32).max(Duration::from_millis(1));
        let elapsed = now.saturating_duration_since(origin).as_nanos();
        let edges = elapsed / slot.as_nanos() + 1;
        let to_edge = (edges * slot.as_nanos()).saturating_sub(elapsed);
        Self {
            end: now + Duration::from_nanos(to_edge as u64),
            slot,
            slots,
        }
    }

    /// The slot holding `at`: `None` when it is off the left-hand edge.
    fn slot_of(&self, at: Instant) -> Option<usize> {
        let back = self.end.saturating_duration_since(at).as_nanos();
        let back = usize::try_from(back.div_ceil(self.slot.as_nanos())).ok()?;
        self.slots.checked_sub(back.max(1))
    }

    /// Fixed-point readings per slot, zero where there is none. A slot takes
    /// the largest that falls in it, so a one-second spike survives an hour's
    /// window.
    fn plot(&self, track: &Track, now: Instant) -> Vec<u64> {
        let mut out = vec![0u64; self.slots];
        for (i, (when, value)) in track.samples.iter().enumerate() {
            let Some(value) = value.filter(|v| v.is_finite() && *v >= 0.0) else {
                continue;
            };
            let next = track.samples.get(i + 1).map_or(now, |(w, _)| *w);
            let until = next.min(*when + track.hold).min(now);
            // Up to, not including, the moment the next sample takes over.
            let last = until
                .checked_sub(Duration::from_nanos(1))
                .unwrap_or(until)
                .max(*when);
            let Some(last) = self.slot_of(last) else {
                continue;
            };
            let first = self.slot_of(*when).unwrap_or(0);
            let value = (value * 1000.0).round() as u64;
            for cell in &mut out[first..=last.max(first)] {
                *cell = (*cell).max(value);
            }
        }
        out
    }
}

/// The tracks, from what the collectors keep.
pub fn tracks(app: &App, now: Instant) -> Vec<Track> {
    let t = &app.theme;
    let tick = Duration::from_millis(app.user_config.refresh_rate_ms.max(1));
    let probe = tick * crate::app::HEALTH_PROBE_TICKS;
    let hs = app.health_prober.status();

    // Per-tick histories carry no times. They end at the latest tick, which
    // is floored so a redraw between ticks does not slide the series.
    let origin = app.session_started_at;
    let ticks = now.saturating_duration_since(origin).as_nanos() / tick.as_nanos();
    let latest = origin + tick * u32::try_from(ticks).unwrap_or(u32::MAX);
    let total = crate::ui::dashboard::total_throughput(app);
    let throughput = total
        .iter()
        .enumerate()
        .filter_map(|(i, &v)| {
            let back = tick * (total.len() - 1 - i) as u32;
            Some((latest.checked_sub(back)?, Some(v as f64)))
        })
        .collect();

    let rtt = |values: &std::collections::VecDeque<Option<f64>>,
               times: &std::collections::VecDeque<Instant>| {
        if values.len() == times.len() {
            times.iter().copied().zip(values.iter().copied()).collect()
        } else {
            Vec::new()
        }
    };
    let ms = |v: f64| {
        if v < 10.0 {
            format!("{v:.1} ms")
        } else {
            format!("{v:.0} ms")
        }
    };
    let latency = |label, values, times, rules| Track {
        label,
        samples: rtt(values, times),
        // A probe's completion time wanders, so a little over one period.
        hold: probe + tick,
        format: ms,
        color: t.neutral(),
        trouble: trouble(app, rules, now),
    };
    vec![
        Track {
            label: "throughput",
            samples: throughput,
            hold: tick,
            format: widgets::format_bytes_rate,
            color: t.rx_rate,
            trouble: None,
        },
        latency(
            "gateway rtt",
            &hs.gateway_rtt_history,
            &hs.completed.gateway_history,
            "gateway.",
        ),
        latency(
            "dns rtt",
            &hs.dns_rtt_history,
            &hs.completed.dns_history,
            "dns.",
        ),
        latency(
            "internet rtt",
            &hs.internet_rtt_history,
            &hs.completed.internet_history,
            "path.",
        ),
        Track {
            label: "conns opened",
            samples: opened_per_second(app, now),
            hold: Duration::from_secs(1),
            format: |v| {
                // A mean of a few a second is not a whole number.
                if v > 0.0 && v < 10.0 && v.fract() != 0.0 {
                    format!("{v:.1} /s")
                } else {
                    format!("{v:.0} /s")
                }
            },
            color: t.neutral(),
            trouble: None,
        },
    ]
}

/// Connections first seen in each second of the session.
fn opened_per_second(app: &App, now: Instant) -> Vec<(Instant, Option<f64>)> {
    let tracked = &app.connection_timeline.tracked;
    // What the first poll found was already open.
    let Some(first) = tracked.iter().map(|c| c.first_seen).min() else {
        return Vec::new();
    };
    let secs = now.saturating_duration_since(first).as_secs();
    let from = secs.saturating_sub(TimelineWindow::Hour1.seconds());
    let mut counts = vec![0u32; (secs - from + 1) as usize];
    for c in tracked {
        if c.first_seen == first || matches!(c.state.as_str(), "LISTEN" | "UNCONN") {
            continue;
        }
        let at = c.first_seen.saturating_duration_since(first).as_secs();
        if let Some(n) = at
            .checked_sub(from)
            .and_then(|i| counts.get_mut(i as usize))
        {
            *n += 1;
        }
    }
    counts
        .into_iter()
        .enumerate()
        .map(|(i, n)| {
            let at = first + Duration::from_secs(from + i as u64);
            (at, Some(f64::from(n)))
        })
        .collect()
}

/// When an issue's rule first fired, on the monotonic clock. `None` for a
/// time this session does not reach, as in a replayed demo.
pub fn issue_opened(app: &App, issue: &crate::diagnose::Issue, now: Instant) -> Option<Instant> {
    let since = crate::diagnose::engine::parse_ts(&issue.since)?;
    let age = jiff::ZonedDateTime::now().duration_since(&since).as_secs();
    let at = now.checked_sub(Duration::from_secs(u64::try_from(age).ok()?))?;
    // `since` has whole seconds.
    (at + Duration::from_secs(1) >= app.session_started_at).then_some(at)
}

fn trouble(app: &App, rules: &str, now: Instant) -> Option<(Instant, Color)> {
    let open = || {
        app.diagnose
            .engine
            .issues()
            .iter()
            .filter(|i| i.state.is_open() && i.rule.starts_with(rules))
    };
    let since = open().filter_map(|i| issue_opened(app, i, now)).min()?;
    let worst = open().map(|i| i.severity).max()?;
    Some((
        since,
        crate::ui::diagnose::severity_color(worst, &app.theme),
    ))
}

/// An event to mark under the tracks.
pub struct Mark {
    pub when: Instant,
    pub label: String,
    pub color: Color,
}

/// Rows the panel takes in a tab `height` rows tall: taller tracks where
/// there is room, one row each where there is not.
pub fn panel_height(height: u16) -> u16 {
    let row = match height {
        0..=37 => 1,
        38..=51 => 2,
        _ => 3,
    };
    // Five tracks, the marks, the axis and two borders.
    5 * row + 4
}

fn clock(now: Instant, at: Instant) -> String {
    let back = now.saturating_duration_since(at).as_secs() as i64;
    jiff::ZonedDateTime::now()
        .checked_sub(jiff::SignedDuration::from_secs(back))
        .map(|z| z.strftime("%H:%M:%S").to_string())
        .unwrap_or_default()
}

pub fn render(
    f: &mut Frame,
    app: &App,
    tracks: &[Track],
    marks: &[Mark],
    cursor: Option<Instant>,
    now: Instant,
    area: Rect,
) {
    let t = &app.theme;
    let window = app.ui.timeline_window;
    // The window can be longer than the metrics are kept. The left of the
    // plot is then blank, and the title says why.
    let kept = crate::app::HISTORY_WINDOW_SECS;
    let mut meta = format!("last {}", window.label());
    if window.seconds() > kept {
        meta.push_str(&format!(" · metrics kept {}m", kept / 60));
    }
    let inner = widgets::Panel::new("tracks")
        .meta(meta)
        .fit(area.width)
        .render(f, t, area);
    let rows = tracks.len() as u16;
    if inner.height < rows + 2 || inner.width < LABEL + READING + 20 {
        return;
    }
    let track_h = (inner.height - 2) / rows;
    let plot = Rect {
        x: inner.x + LABEL,
        width: inner.width - LABEL - READING,
        height: track_h * rows,
        ..inner
    };
    let per_column = crate::graph::samples_per_column(app.graph_style);
    let grid = Grid::new(
        app.session_started_at,
        now,
        Duration::from_secs(window.seconds()),
        usize::from(plot.width) * per_column,
    );
    let column = |at: Instant| grid.slot_of(at).map(|s| (s / per_column) as u16);
    // Slots are fixed moments, so on a long window the plot moves one slot
    // every few refreshes; it takes all of them over it.
    let motion = crate::graph::Motion {
        pace: grid.slot,
        ..crate::graph::Motion::default().scrolling(
            Duration::from_millis(app.user_config.refresh_rate_ms),
            Duration::from_secs(window.seconds()),
            grid.slots,
        )
    };

    for (i, track) in tracks.iter().enumerate() {
        let y = inner.y + i as u16 * track_h;
        let at = cursor.unwrap_or(now);
        let color = track.color_at(at);
        let alarmed = track.trouble.is_some_and(|(since, _)| at >= since);
        // Name and reading sit on the track's floor, where its line is.
        let floor = y + track_h - 1;
        let name = Style::default().fg(if alarmed { color } else { t.text_muted });
        f.render_widget(
            Paragraph::new(Span::styled(track.label, name)),
            Rect::new(inner.x + 1, floor, LABEL - 1, 1),
        );
        let (reading, style) = match track.value_at(at) {
            Some(v) => (
                (track.format)(v),
                Style::default().fg(if alarmed { color } else { t.text_primary }),
            ),
            None => (
                widgets::NO_VALUE.to_string(),
                Style::default().fg(t.text_muted),
            ),
        };
        f.render_widget(
            Paragraph::new(Span::styled(reading, style)).alignment(Alignment::Right),
            Rect::new(plot.x + plot.width, floor, READING - 1, 1),
        );

        let data = grid.plot(track, now);
        let max = crate::graph::settled(crate::graph::robust_max(&data, 0.95));
        // Nothing was measured before the first sample. A line drawn there
        // claims a zero, so the plot starts where the data does.
        let Some(first) = track.samples.first().map(|(at, _)| *at) else {
            continue;
        };
        let start = column(first).unwrap_or(0);
        let turn = track
            .trouble
            .map_or(plot.width, |(since, _)| column(since).unwrap_or(0))
            .max(start);
        for (from, to, color) in [
            (start, turn, track.color),
            (turn, plot.width, track.trouble.map_or(track.color, |x| x.1)),
        ] {
            if from >= to {
                continue;
            }
            crate::graph::render_with_max(
                f,
                Rect {
                    y,
                    height: track_h,
                    ..plot
                },
                &data,
                max,
                app.graph_style,
                color,
                t.status_warn,
                app.graph_opts().moving(motion).clipped(from, to),
            );
        }
    }

    let cursor = cursor.and_then(|at| Some((column(at)?, at)));
    if let Some((x, _)) = cursor {
        let buf = f.buffer_mut();
        for y in plot.y..plot.y + plot.height {
            buf[(plot.x + x, y)]
                .set_symbol("│")
                .set_style(Style::default().fg(t.brand));
        }
    }

    // Marks that would overlap are dropped: two labels in the same columns
    // are unreadable, and every event is in the list below.
    let mut placed: Vec<(u16, &Mark)> = marks
        .iter()
        .filter_map(|m| Some((column(m.when)?, m)))
        .collect();
    placed.sort_by_key(|(x, _)| *x);
    let marks_y = plot.y + plot.height;
    let mut free = 0;
    for (x, mark) in placed {
        if x < free {
            continue;
        }
        let room = usize::from(plot.width - x);
        let text = format!("▲ {}", mark.label);
        let text = crate::ui::text::truncate_end(&text, room.min(26));
        let w = crate::ui::text::width(&text) as u16;
        f.render_widget(
            Paragraph::new(Span::styled(
                text.to_string(),
                Style::default().fg(mark.color),
            )),
            Rect::new(plot.x + x, marks_y, w, 1),
        );
        free = x + w + 1;
    }

    // The axis: clock times, which is what a log on another machine has. The
    // cursor's own time takes the place of any it covers.
    let axis_y = marks_y + 1;
    let mut labels: Vec<(u16, String, Style)> = Vec::new();
    let muted = Style::default().fg(t.text_muted);
    if let Some((x, at)) = cursor {
        let text = format!(" {} ", clock(now, at));
        let w = text.len() as u16;
        let x = x.saturating_sub(w / 2).min(plot.width.saturating_sub(w));
        let chip = Style::default().fg(t.text_inverse).bg(t.brand).bold();
        labels.push((x, text, chip));
    }
    let back = |frac: f64| {
        let back = Duration::from_secs((window.seconds() as f64 * frac) as u64);
        now.checked_sub(back).map(|at| clock(now, at))
    };
    let ends = [
        (plot.width.saturating_sub(3), Some("now".to_string())),
        (0, back(1.0)),
        ((plot.width / 2).saturating_sub(4), back(0.5)),
    ];
    for (x, text) in ends {
        let Some(text) = text else { continue };
        let w = text.len() as u16;
        let clear = labels
            .iter()
            .all(|(lx, l, _)| x + w < *lx || lx + (l.len() as u16) < x);
        if clear && x + w <= plot.width {
            labels.push((x, text, muted));
        }
    }
    for (x, text, style) in labels {
        let w = text.len() as u16;
        f.render_widget(
            Paragraph::new(Span::styled(text, style)),
            Rect::new(plot.x + x, axis_y, w.min(plot.width - x), 1),
        );
    }
}

/// What each metric read before and after the cursor.
pub fn render_at(
    f: &mut Frame,
    app: &App,
    tracks: &[Track],
    at: Instant,
    now: Instant,
    area: Rect,
) {
    let t = &app.theme;
    let inner = widgets::Panel::new(format!("at {}", clock(now, at)))
        .meta_styled(widgets::hint_spans(t, &[widgets::hint("←→", "move")]))
        .fit(area.width)
        .render(f, t, area);
    let muted = Style::default().fg(t.text_muted);
    let mut lines = vec![Line::from(Span::styled(
        format!(
            " {:<13}{:>10}{:>10}{:>7}",
            "", "1m before", "10s after", "change"
        ),
        muted,
    ))];
    for track in tracks {
        let (before, after) = track.around(at);
        let cell = |v: Option<f64>| v.map_or(widgets::NO_VALUE.to_string(), track.format);
        let change = before.zip(after).and_then(|(b, a)| ratio(b, a));
        let after_style = match track.trouble {
            Some((since, color)) if at + AFTER >= since => Style::default().fg(color).bold(),
            _ if change.is_some() => Style::default().fg(t.text_primary).bold(),
            _ => Style::default().fg(t.text_primary),
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {:<13}", track.label),
                Style::default().fg(t.text_secondary),
            ),
            Span::styled(format!("{:>10}", cell(before)), muted),
            Span::styled(format!("{:>10}", cell(after)), after_style),
            match change {
                Some(c) => Span::styled(format!("{c:>7}"), after_style),
                None => Span::styled(format!("{:>7}", widgets::NO_VALUE), muted),
            },
        ]));
    }
    f.render_widget(Paragraph::new(lines), inner);
}

/// `33×` for a reading that moved by half again or more, up or down.
fn ratio(before: f64, after: f64) -> Option<String> {
    if before <= 0.0 {
        return None;
    }
    let r = after / before;
    (!(2.0 / 3.0..1.5).contains(&r)).then(|| {
        if r >= 9.95 {
            format!("{r:.0}×")
        } else {
            format!("{r:.1}×")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn track(samples: Vec<(Instant, Option<f64>)>, hold: u64) -> Track {
        Track {
            label: "dns rtt",
            samples,
            hold: Duration::from_secs(hold),
            format: |v| format!("{v}"),
            color: Color::White,
            trouble: None,
        }
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// A lost probe and an expired reading are gaps, and a reading holds
    /// until the next one.
    #[test]
    fn a_reading_holds_until_the_next_and_no_longer() {
        let t0 = Instant::now();
        let now = t0 + secs(20);
        let track = track(
            vec![
                (t0, Some(1.0)),
                (t0 + secs(5), None),
                (t0 + secs(10), Some(2.0)),
            ],
            5,
        );
        let plot = Grid::new(t0, now, secs(20), 20).plot(&track, now);
        // The grid ends on the next edge, one slot past `now`.
        assert_eq!(&plot[..4], &[1000; 4]);
        assert_eq!(&plot[4..9], &[0; 5], "the lost probe is not a 1 ms one");
        assert_eq!(&plot[9..14], &[2000; 5]);
        assert_eq!(&plot[14..], &[0; 6], "nor does the last run on to now");
        assert_eq!(track.value_at(t0 + secs(4)), Some(1.0));
        assert_eq!(track.value_at(t0 + secs(7)), None);
        assert_eq!(track.value_at(now), None);
    }

    /// Between two redraws inside one slot, nothing moves.
    #[test]
    fn the_plot_moves_by_whole_slots() {
        let t0 = Instant::now();
        let window = secs(300);
        let sample = t0 + secs(40);
        let at =
            |ms: u64| Grid::new(t0, t0 + Duration::from_millis(ms), window, 100).slot_of(sample);
        assert_eq!(at(60_100), at(62_900));
        assert_eq!(at(63_100), at(62_900).map(|s| s - 1));
    }

    #[test]
    fn a_moment_before_the_window_has_no_column() {
        let t0 = Instant::now();
        let grid = Grid::new(t0, t0 + secs(600), secs(60), 60);
        assert_eq!(grid.slot_of(t0), None);
        assert_eq!(grid.slot_of(t0 + secs(600)), Some(59));
    }

    #[test]
    fn the_cursor_compares_the_minute_before_with_what_followed() {
        let t0 = Instant::now();
        let samples = (0..30)
            .map(|i| (t0 + secs(5 * i), Some(if i < 20 { 1.2 } else { 40.0 })))
            .collect();
        let (before, after) = track(samples, 5).around(t0 + secs(100));
        assert!((before.unwrap() - 1.2).abs() < 1e-9);
        assert!((after.unwrap() - 40.0).abs() < 1e-9);
        assert_eq!(ratio(1.2, 40.0).as_deref(), Some("33×"));
        assert_eq!(ratio(40.0, 10.0).as_deref(), Some("0.2×"));
        assert_eq!(ratio(1.2, 1.3), None, "a wobble is not a change");
        assert_eq!(ratio(0.0, 5.0), None, "nothing to be a multiple of");
    }

    /// A track is plain until its issue opened and coloured from there, the
    /// mark and the cursor stand in the same column, and nothing is drawn
    /// before the first sample.
    #[test]
    fn an_issue_colours_its_track_from_when_it_opened() {
        use ratatui::{backend::TestBackend, Terminal};
        let mut app =
            crate::app::App::prepare_with_config(crate::config::NetwatchConfig::default());
        app.user_config.graph_fade = false;
        app.ui.timeline_window = TimelineWindow::Min5;
        let now = app.session_started_at + secs(300);
        let opened = now - secs(100);
        let samples = (0..40)
            .map(|i| {
                (
                    now - secs(200 - 5 * i),
                    Some(if i < 20 { 5.0 } else { 40.0 }),
                )
            })
            .collect();
        let mut dns = track(samples, 6);
        dns.trouble = Some((opened, Color::Red));
        let mark = Mark {
            when: opened,
            label: "slow dns".into(),
            color: Color::Red,
        };
        let mut terminal = Terminal::new(TestBackend::new(127, 5)).unwrap();
        terminal
            .draw(|f| {
                render(f, &app, &[dns], &[mark], Some(opened), now, f.area());
            })
            .unwrap();
        let buf = terminal.backend().buffer();
        let at = |x: u16, y: u16| &buf[(x, y)];
        // 100 columns of plot from x = 15, so three seconds a column.
        let left = 1 + LABEL;
        let cursor = (left..left + 100)
            .find(|&x| at(x, 1).symbol() == "│")
            .expect("the cursor");
        assert!((65..=68).contains(&(cursor - left)), "{cursor}");
        assert_eq!(at(cursor, 2).symbol(), "▲");
        assert_eq!(at(left + 5, 1).symbol(), " ", "not measured yet");
        assert_eq!(at(cursor - 5, 1).fg, Color::White);
        assert_eq!(at(cursor + 5, 1).fg, Color::Red);
        assert_eq!(at(2, 1).fg, Color::Red, "the name, at the cursor");
        let axis: String = (left..left + 100).map(|x| at(x, 3).symbol()).collect();
        assert!(axis.trim_end().ends_with("now"), "{axis}");
    }
}
