//! The Timeline's stacked tracks: one metric a row against one time axis, with
//! the notable events marked under it and a cursor through all of them.
//!
//! Every track is drawn from timestamped samples on one grid, so a column is
//! the same moment on each row. What moved together, and what did not, is the
//! question the stack answers.

use std::time::{Duration, Instant};

use crate::app::{App, TimelineWindow};
use crate::graph::{Signal, Trace};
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
    /// What the plot draws, where that is finer than the samples.
    signal: Option<Signal>,
    /// How long after its time a sample is complete.
    lag: Duration,
    format: fn(f64) -> String,
    color: Color,
    /// When a Diagnose issue on this metric opened, and its colour.
    trouble: Option<(Instant, Color)>,
}

impl Track {
    fn signal(&self, now: Instant, refresh: Duration) -> Signal {
        if let Some(signal) = &self.signal {
            return signal.clone();
        }
        let points = self
            .samples
            .iter()
            .map(|(at, v)| (*at + self.lag, *v))
            .filter(|(at, _)| *at <= now)
            .map(|(at, v)| {
                let v = v.filter(|v| v.is_finite() && *v >= 0.0);
                (at, v.map(|v| (v * 1000.0).round() as u64))
            });
        Signal::timed(points, self.hold, self.hold).read_every(refresh)
    }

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
    // The refresh's own readings go back ten minutes. A longer range uses the
    // totals the Stats tab keeps, for all of it: the two have different peaks.
    let window = app.graph_span(Duration::from_secs(app.ui.timeline_window.seconds()));
    let window = window.at(now);
    let long = window.as_secs() + 5 > crate::app::HISTORY_WINDOW_SECS;
    let (total, end, every) = if long {
        let (rx, tx, every) = app.range_stats.rates(window, now);
        let both = rx.into_iter().zip(tx).map(|(rx, tx)| rx + tx).collect();
        let end = app.range_stats.rates_end(window, now);
        (both, end, Duration::from_secs(every))
    } else {
        (crate::ui::dashboard::total_throughput(app), latest, tick)
    };
    let throughput: Vec<_> = total
        .iter()
        .enumerate()
        .filter_map(|(i, &v)| {
            let back = every * (total.len() - 1 - i) as u32;
            Some((end.checked_sub(back)?, Some(v as f64)))
        })
        .collect();
    let throughput_signal = if long {
        // A bucket is drawn at the first refresh after it is full.
        Signal::regular(total, end, every).read_every(app.refresh_interval())
    } else {
        crate::ui::dashboard::throughput_signal(app)
    };

    let rtt = |log: &std::collections::VecDeque<(Instant, Option<f64>)>,
               values: &std::collections::VecDeque<Option<f64>>,
               times: &std::collections::VecDeque<Instant>| {
        if !log.is_empty() {
            log.iter().copied().collect()
        } else if values.len() == times.len() {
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
    let latency = |label, log: usize, values, times, rules| Track {
        label,
        samples: rtt(&app.caches.probe_log[log], values, times),
        // A probe's completion time wanders, so a little over one period.
        hold: probe + tick,
        signal: None,
        lag: Duration::ZERO,
        format: ms,
        color: t.neutral(),
        trouble: trouble(app, rules, now),
    };
    vec![
        Track {
            label: "throughput",
            samples: throughput,
            hold: every,
            signal: Some(throughput_signal),
            lag: Duration::ZERO,
            format: widgets::format_bytes_rate,
            color: t.rx_rate,
            trouble: None,
        },
        latency(
            "gateway rtt",
            0,
            &hs.gateway_rtt_history,
            &hs.completed.gateway_history,
            "gateway.",
        ),
        latency(
            "dns rtt",
            1,
            &hs.dns_rtt_history,
            &hs.completed.dns_history,
            "dns.",
        ),
        latency(
            "internet rtt",
            2,
            &hs.internet_rtt_history,
            &hs.completed.internet_history,
            "path.",
        ),
        Track {
            label: "conns opened",
            samples: opened_per_second(app, now),
            hold: Duration::from_secs(1),
            signal: None,
            lag: Duration::from_secs(1),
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
pub fn panel_height(height: u16, events: usize) -> u16 {
    let row = match height {
        0..=37 => 1,
        38..=51 => 2,
        _ => 3,
    };
    // Five tracks, the marks, the axis and two borders. The header, chips and
    // footer take seven rows, and the list what it needs, in steps of ten so
    // that the tracks do not shrink with every event.
    let list = 12 + (events / 10 * 10).min(200) as u16;
    let spare = height.saturating_sub(7 + list + 4) / 5;
    5 * spare.max(row) + 4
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
    let span = app.graph_span(Duration::from_secs(window.seconds()));
    let inner = widgets::Panel::new("tracks")
        .meta(widgets::last(span.at(now)))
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
    let slots = usize::from(plot.width) * crate::graph::samples_per_column(app.graph_style);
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

        let trace = Trace::single(
            now,
            span,
            slots,
            track.signal(now, app.refresh_interval()),
            |v| crate::graph::settled(crate::graph::robust_max(v, 0.95)),
        );
        crate::graph::show_trace(
            f.buffer_mut(),
            Rect {
                y,
                height: track_h,
                ..plot
            },
            &trace,
            0,
            app.graph_style,
            track.color,
            app.graph_opts().turning(track.trouble),
        );
    }

    let marks: Vec<(Instant, String, Color)> = marks
        .iter()
        .map(|m| (m.when, format!("▲ {}", m.label), m.color))
        .collect();
    let line = Style::default().fg(t.brand);
    let chip = Style::default().fg(t.text_inverse).bg(t.brand).bold();
    let muted = Style::default().fg(t.text_muted);
    crate::graph::motion::over(f.buffer_mut(), now, move |buf, now| {
        let shown = span.at(now);
        let column = |at: Instant| {
            let back = now.saturating_duration_since(at).as_secs_f64() / shown.as_secs_f64();
            u64::from(plot.width)
                .checked_sub((back * f64::from(plot.width)) as u64 + 1)
                .map(|x| x as u16)
        };
        let cursor = cursor.and_then(|at| Some((column(at)?, at)));
        if let Some((x, _)) = cursor {
            for y in plot.y..plot.y + plot.height {
                buf[(plot.x + x, y)].set_symbol("│").set_style(line);
            }
        }

        // Marks that would overlap are dropped: two labels in the same columns
        // are unreadable, and every event is in the list below.
        let mut placed: Vec<_> = marks
            .iter()
            .filter_map(|m| Some((column(m.0)?, m)))
            .collect();
        placed.sort_by_key(|(x, _)| *x);
        let marks_y = plot.y + plot.height;
        let mut free = 0;
        for (x, (_, label, color)) in placed {
            if x < free {
                continue;
            }
            let room = usize::from(plot.width - x);
            let text = crate::ui::text::truncate_end(label, room.min(26));
            let w = crate::ui::text::width(&text) as u16;
            buf.set_string(plot.x + x, marks_y, &text, Style::default().fg(*color));
            free = x + w + 1;
        }

        // The axis: clock times, which is what a log on another machine has.
        // The cursor's own time takes the place of any it covers.
        let axis_y = marks_y + 1;
        let mut labels: Vec<(u16, String, Style)> = Vec::new();
        if let Some((x, at)) = cursor {
            let text = format!(" {} ", clock(now, at));
            let w = text.len() as u16;
            let x = x.saturating_sub(w / 2).min(plot.width.saturating_sub(w));
            labels.push((x, text, chip));
        }
        let back = |frac: f64| {
            let back = shown.mul_f64(frac);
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
            let room = usize::from(plot.width - x);
            buf.set_stringn(plot.x + x, axis_y, text, room, style);
        }
    });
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
            signal: None,
            lag: Duration::ZERO,
            format: |v| format!("{v}"),
            color: Color::White,
            trouble: None,
        }
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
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
        assert_eq!(at(left + 5, 1).symbol(), "⣀", "the zero line");
        assert_eq!(at(cursor - 5, 1).fg, Color::White);
        assert_eq!(at(cursor + 5, 1).fg, Color::Red);
        assert_eq!(at(2, 1).fg, Color::Red, "the name, at the cursor");
        let axis: String = (left..left + 100).map(|x| at(x, 3).symbol()).collect();
        assert!(axis.trim_end().ends_with("now"), "{axis}");
    }
}
