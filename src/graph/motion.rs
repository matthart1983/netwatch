//! The frames between two full draws.
//!
//! A refresh comes once a second and redraws everything. In between, this
//! repaints the graphs alone, each as its [`Trace`] says it stands at that
//! moment, over the rest of the last screen. A frame so costs the same with
//! ten connections as with ten thousand. A cell that something else was drawn
//! on after the graph, a cursor or a label, is left alone.
//!
//! State is per thread and off until [`begin`] turns it on, which only the
//! terminal loop does. Everywhere else a graph is a picture of its latest
//! readings.

use super::trace::Trace;
use super::*;
use std::cell::RefCell;
use std::time::{Duration, Instant};

/// What graphs are doing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Pace {
    /// Drawn from the latest readings, once a refresh.
    #[default]
    Off,
    /// Held where they were, as while paused.
    Held,
    /// Moving, with at least this long between frames.
    Moving(Duration),
}

/// Sixty frames a second, for a terminal on this machine.
pub const SMOOTHEST: Duration = Duration::from_millis(16);
/// Thirty, where every frame crosses a network.
pub const REMOTE: Duration = Duration::from_millis(33);
/// How often a graph that is standing still is looked at.
const IDLE: Duration = Duration::from_millis(50);
/// The furthest a column should go in one frame, in dots.
const STRIDE: f32 = 0.5;

/// How a plot turns heights into cells.
#[derive(Clone)]
pub(super) enum Shape {
    Braille {
        ramp: Ramp,
        flip: bool,
        baseline: bool,
    },
    Bars {
        base: Color,
        opts: GraphOpts,
        flip: bool,
    },
}

impl Shape {
    /// Heights a plot of this many rows can tell apart.
    fn levels(&self, rows: u16) -> f32 {
        let row = match self {
            Shape::Braille { .. } => 4.0,
            Shape::Bars { .. } => 8.0,
        };
        row * f32::from(rows)
    }

    pub(super) fn paint(&self, buf: &mut Buffer, area: Rect, data: &[u64], max: u64) {
        match self {
            Shape::Braille {
                ramp,
                flip,
                baseline,
            } => {
                let area = recorded(area, data.len());
                let data = two_per_column(data, area.width);
                area_graph_with(buf, area, &data, max, ramp, *flip, *baseline);
            }
            Shape::Bars { base, opts, flip } if *flip => {
                render_bars_flipped(buf, area, data, max, *base, *opts)
            }
            Shape::Bars { base, opts, .. } => render_bars(buf, area, data, max, *base, *opts),
        }
    }
}

/// The scale heights are painted at.
const UNIT: u64 = 1 << 16;

struct Plot {
    area: Rect,
    shape: Shape,
    /// How it is drawn from a moment on.
    turn: Option<(Instant, Shape)>,
    trace: Trace,
    line: usize,
    /// The heights last painted, newest first.
    heights: Vec<f32>,
    /// The area before and after this plot was painted. After [`end`], the
    /// second holds only the cells still showing it.
    under: Vec<ratatui::buffer::Cell>,
    painted: Vec<Option<ratatui::buffer::Cell>>,
}

impl Plot {
    /// Paint the plot as it stands at `now`, and return the most dots any
    /// column has moved.
    fn paint(&mut self, buf: &mut Buffer, now: Instant, smooth: bool) -> f32 {
        let heights = self.trace.heights(self.line, now, smooth);
        let moved = heights
            .iter()
            .zip(&self.heights)
            .map(|(a, b)| (a - b).abs())
            .fold(0.0, f32::max);
        let data: Vec<u64> = heights
            .iter()
            .rev()
            .map(|h| (h.clamp(0.0, 1.0) * UNIT as f32).round() as u64)
            .collect();
        self.heights = heights;
        self.shape.paint(buf, self.area, &data, UNIT);
        if let Some((at, shape)) = self.turn.as_ref().filter(|(at, _)| *at <= now) {
            let mut turned = Buffer::empty(self.area);
            shape.paint(&mut turned, self.area, &data, UNIT);
            let from = self.trace.column_at(*at, self.area.width, now).unwrap_or(0);
            for at in self.area.positions().filter(|p| p.x >= self.area.x + from) {
                if turned[at].symbol() != " " {
                    buf[at].fg = turned[at].fg;
                }
            }
        }
        moved * self.shape.levels(self.area.height)
    }
}

/// Something that belongs to a moment on a plot, and moves with it.
type Overlay = Box<dyn Fn(&mut Buffer, Instant)>;

#[derive(Default)]
struct State {
    pace: Pace,
    plots: Vec<Plot>,
    overlays: Vec<Overlay>,
    screen: Option<Buffer>,
    /// When the last frame was, and how long to the next.
    last: Option<Instant>,
    wait: Duration,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
    /// Its pace is [`Pace::Off`]. Apart from it, because a plot's scale asks
    /// for this while the plot is being painted.
    static STEPPED: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

/// Whether graphs take one step a refresh, each reading a column of its own.
pub(super) fn stepped() -> bool {
    STEPPED.get()
}

/// Start a full draw.
pub fn begin(now: Instant, pace: Pace) {
    STEPPED.set(pace == Pace::Off);
    STATE.with_borrow_mut(|s| {
        let wait = s.wait;
        *s = State {
            pace,
            last: Some(now),
            wait,
            ..State::default()
        };
    });
}

/// Paint one series, in `turn`'s shape from its moment on.
pub(super) fn show(
    buf: &mut Buffer,
    area: Rect,
    trace: &Trace,
    line: usize,
    shape: Shape,
    turn: Option<(Instant, Shape)>,
) {
    if area.is_empty() {
        return;
    }
    let mut plot = Plot {
        area,
        shape,
        turn,
        trace: trace.clone(),
        line,
        heights: Vec::new(),
        under: copy(buf, area),
        painted: Vec::new(),
    };
    let pace = STATE.with_borrow(|s| s.pace);
    plot.paint(buf, trace.now(), pace != Pace::Off);
    if matches!(pace, Pace::Moving(_)) {
        plot.painted = copy(buf, area).into_iter().map(Some).collect();
        STATE.with_borrow_mut(|s| s.plots.push(plot));
    }
}

fn copy(buf: &Buffer, area: Rect) -> Vec<ratatui::buffer::Cell> {
    area.positions().map(|at| buf[at].clone()).collect()
}

/// Draw something over the plots that moves with them: a mark at a moment, a
/// line where there is no plot. `paint` is called for every frame, after the
/// plots, over a screen without it.
pub fn over(buf: &mut Buffer, now: Instant, paint: impl Fn(&mut Buffer, Instant) + 'static) {
    STATE.with_borrow_mut(|s| match s.pace {
        Pace::Moving(_) => s.overlays.push(Box::new(paint)),
        _ => paint(buf, now),
    });
}

/// Finish a full draw: keep the screen, and which cells still show a plot.
pub fn end(buf: &mut Buffer, now: Instant) {
    STATE.with_borrow_mut(|s| {
        if s.plots.is_empty() {
            s.overlays.iter().for_each(|paint| paint(buf, now));
            return;
        }
        for plot in &mut s.plots {
            for (at, painted) in plot.area.positions().zip(&mut plot.painted) {
                let now = &buf[at];
                if painted
                    .as_ref()
                    .is_none_or(|c| c.symbol() != now.symbol() || c.fg != now.fg)
                {
                    *painted = None;
                }
            }
        }
        s.screen = Some(buf.clone());
        s.overlays.iter().for_each(|paint| paint(buf, now));
    });
}

/// How long until the next frame, or `None` when no graph is moving.
pub fn next_frame(now: Instant) -> Option<Duration> {
    STATE.with_borrow(|s| {
        s.screen.as_ref()?;
        let Pace::Moving(fastest) = s.pace else {
            return None;
        };
        let since = s
            .last
            .map_or(IDLE, |last| now.saturating_duration_since(last));
        Some(s.wait.clamp(fastest, IDLE).saturating_sub(since))
    })
}

/// Draw the frame between two full ones. `false`, having drawn nothing, when
/// the terminal has changed size and only a full draw will do.
pub fn repaint(buf: &mut Buffer, now: Instant) -> bool {
    STATE.with_borrow_mut(|s| {
        let Some(screen) = s.screen.as_ref().filter(|b| b.area == buf.area) else {
            return false;
        };
        buf.clone_from(screen);
        let mut moved = 0f32;
        for plot in &mut s.plots {
            let mut scratch = Buffer::empty(plot.area);
            for (at, was) in plot.area.positions().zip(&plot.under) {
                scratch[at] = was.clone();
            }
            moved = moved.max(plot.paint(&mut scratch, now, true));
            for (at, _) in plot
                .area
                .positions()
                .zip(&plot.painted)
                .filter(|(_, painted)| painted.is_some())
            {
                // The background is whatever the last draw left there: a
                // selected row is highlighted after its graph is painted.
                let cell = &mut buf[at];
                cell.set_symbol(scratch[at].symbol());
                cell.fg = scratch[at].fg;
            }
        }
        s.overlays.iter().for_each(|paint| paint(buf, now));
        // As often as the fastest column needs to move by single dots.
        let took = s
            .last
            .map_or(IDLE, |last| now.saturating_duration_since(last));
        s.wait = if moved > 0.0 {
            took.mul_f32((STRIDE / moved).min(4.0))
        } else {
            IDLE
        };
        s.last = Some(now);
        true
    })
}

#[cfg(test)]
mod tests {
    use super::super::trace::{Signal, Stretch};
    use super::*;

    const S: Duration = Duration::from_secs(1);
    const AREA: Rect = Rect::new(0, 0, 12, 4);
    const MOVING: Pace = Pace::Moving(SMOOTHEST);

    /// Twenty-four slots a second apart, the readings running on past `now`.
    fn trace(now: Instant, data: Vec<u64>) -> Trace {
        let span = Stretch::new(now - S * 600, S * 24);
        let signal = Signal::regular(data, now + S * 8, S);
        Trace::single(now, span, 24, signal, |v| {
            v.iter().copied().max().unwrap_or(0)
        })
    }

    fn draw(buf: &mut Buffer, trace: &Trace, opts: GraphOpts) {
        show_trace(buf, AREA, trace, 0, GraphStyle::Dots, Color::Blue, opts);
    }

    fn full(now: Instant, pace: Pace, trace: &Trace) -> Buffer {
        begin(now, pace);
        let mut buf = Buffer::empty(AREA);
        draw(&mut buf, trace, GraphOpts::default());
        end(&mut buf, now);
        buf
    }

    fn between(now: Instant) -> Buffer {
        let mut buf = Buffer::empty(AREA);
        assert!(repaint(&mut buf, now));
        buf
    }

    /// Dots lit in each sub-column.
    fn dots(buf: &Buffer) -> Vec<u32> {
        (0..AREA.width)
            .flat_map(|x| {
                let bits: Vec<u32> = (0..AREA.height)
                    .map(|y| {
                        (buf[(x, y)].symbol().chars().next().unwrap() as u32)
                            .saturating_sub(BRAILLE_BASE)
                    })
                    .collect();
                BRAILLE_BIT.map(|col| {
                    bits.iter()
                        .map(|b| col.iter().filter(|dot| b & (1 << **dot) != 0).count() as u32)
                        .sum()
                })
            })
            .collect()
    }

    fn noisy() -> Vec<u64> {
        (0..60).map(|i| (i * 7919) % 1000 * (i % 3)).collect()
    }

    #[test]
    fn columns_move_a_dot_at_a_time() {
        let t0 = Instant::now();
        let trace = trace(t0, noisy());
        let mut last = dots(&full(t0, MOVING, &trace));
        for ms in (0..5000).step_by(16) {
            let now = dots(&between(t0 + Duration::from_millis(ms)));
            for (a, b) in last.iter().zip(&now) {
                assert!(a.abs_diff(*b) <= 1, "at {ms} ms: {a} to {b}");
            }
            last = now;
        }
    }

    /// A key press redraws everything, and what it draws is the next frame.
    #[test]
    fn a_full_draw_in_between_does_not_show() {
        let t0 = Instant::now();
        begin(t0, MOVING);
        full(t0, MOVING, &trace(t0, noisy()));
        let at = t0 + Duration::from_millis(1370);
        let frame = between(at);
        let span = Stretch::new(t0 - S * 600, S * 24);
        let signal = Signal::regular(noisy(), t0 + S * 8, S);
        let again = Trace::single(at, span, 24, signal, |v| {
            v.iter().copied().max().unwrap_or(0)
        });
        assert_eq!(dots(&full(at, MOVING, &again)), dots(&frame));
    }

    /// `settled` depends on the pace, and is called while a plot is painted.
    #[test]
    fn a_scale_can_ask_for_the_pace() {
        let t0 = Instant::now();
        begin(t0, MOVING);
        let span = Stretch::new(t0 - S * 600, S * 24);
        let signal = Signal::regular(noisy(), t0 + S * 8, S);
        let scaled = Trace::single(t0, span, 24, signal, |v| {
            crate::graph::settled(v.iter().copied().max().unwrap_or(0))
        });
        full(t0, MOVING, &scaled);
        between(t0 + S / 2);
    }

    #[test]
    fn frames_come_as_fast_as_the_graph_moves() {
        let t0 = Instant::now();
        full(t0, MOVING, &trace(t0, noisy()));
        between(t0 + S / 60);
        let busy = next_frame(t0 + S / 60).unwrap();
        assert!(busy < Duration::from_millis(40), "{busy:?}");
        full(t0, MOVING, &trace(t0, vec![5; 60]));
        between(t0 + S / 60);
        assert_eq!(next_frame(t0 + S / 60), Some(IDLE));
        for pace in [Pace::Off, Pace::Held] {
            full(t0, pace, &trace(t0, noisy()));
            assert_eq!(next_frame(t0), None, "{pace:?}");
        }
    }

    /// With motion off, the newest reading is there in full at once.
    #[test]
    fn a_still_graph_shows_its_latest_reading() {
        let t0 = Instant::now();
        let mut data = vec![10; 60];
        data[51] = 1000;
        let h = dots(&full(t0, Pace::Off, &trace(t0, data)));
        assert_eq!(h[23], 16);
    }

    /// A cursor drawn over a graph stays whole, and a row's highlight stays
    /// under it.
    #[test]
    fn what_is_drawn_over_a_graph_is_left_alone() {
        let t0 = Instant::now();
        begin(t0, MOVING);
        let mut buf = Buffer::empty(AREA);
        draw(&mut buf, &trace(t0, noisy()), GraphOpts::default());
        for y in 0..4 {
            buf[(6, y)].set_symbol("│");
            buf[(3, y)].bg = Color::Gray;
        }
        end(&mut buf, t0);
        let late = between(t0 + S * 2);
        for y in 0..4 {
            assert_eq!(late[(6, y)].symbol(), "│");
            assert_eq!(late[(3, y)].bg, Color::Gray);
        }
        assert_ne!(late, buf, "and the rest has moved");
    }

    /// Two colours in one plot, split where something happened, and a mark
    /// there. All three move together.
    #[test]
    fn a_turn_and_its_mark_move_with_the_plot() {
        let t0 = Instant::now();
        let turned = t0 - S * 10;
        for pace in [Pace::Off, MOVING] {
            begin(t0, pace);
            let mut buf = Buffer::empty(AREA);
            let trace = trace(t0, vec![50; 60]);
            let opts = GraphOpts::default().turning(Some((turned, Color::Red)));
            draw(&mut buf, &trace, opts);
            over(&mut buf, t0, move |buf, now| {
                let x = trace.column_at(turned, 12, now).unwrap();
                buf[(x, 0)].set_symbol("│");
            });
            end(&mut buf, t0);
            let split = |buf: &Buffer, at: u16| {
                for x in 0..12 {
                    let color = if x < at { Color::Blue } else { Color::Red };
                    assert_eq!(buf[(x, 3)].fg, color, "column {x}, {pace:?}");
                    assert_eq!(buf[(x, 0)].symbol() == "│", x == at);
                }
            };
            split(&buf, 6);
            if pace == MOVING {
                split(&between(t0 + S * 4), 4);
            }
        }
    }

    #[test]
    fn a_resized_terminal_needs_a_full_draw() {
        let t0 = Instant::now();
        full(t0, MOVING, &trace(t0, noisy()));
        let mut other = Buffer::empty(Rect::new(0, 0, 20, 4));
        assert!(!repaint(&mut other, t0));
    }
}
