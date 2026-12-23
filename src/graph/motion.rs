//! Graphs that glide between samples instead of stepping.
//!
//! A sample arrives once a refresh, so a graph drawn only then moves once a
//! refresh: every column jumps to its neighbour's height, and a new peak
//! rescales the whole plot in one frame. Here each plot remembers what it last
//! showed and spends the time until the next sample getting to the new
//! picture. A column's height on the way is the line between two samples, so
//! a spike slides along the axis at a steady speed and a new scale is reached
//! rather than cut to.
//!
//! The frames in between repaint the plots and nothing else. The rest of the
//! screen is kept from the last full draw, so they cost the same with ten
//! connections as with ten thousand. A cell that something else was drawn on
//! afterwards, a cursor or a label, is left alone.
//!
//! State is per thread and off until [`begin`] turns it on, which only the
//! terminal loop does. Everywhere else a graph draws its data as it is.

use super::*;
use std::cell::RefCell;
use std::time::{Duration, Instant};

/// How a plot's data moves from one refresh to the next.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Motion {
    /// What the plot shows, when its place does not say: a table row's graph
    /// belongs to the row's subject, and rows change places. Zero is unset.
    pub key: u64,
    /// Slots the data moves when a sample arrives, when that is more than one.
    pub step: f32,
    /// How long one move takes, when that is longer than a refresh.
    pub pace: Duration,
}

impl Motion {
    pub fn keyed(subject: impl std::hash::Hash) -> Self {
        use std::hash::{DefaultHasher, Hasher};
        let mut h = DefaultHasher::new();
        subject.hash(&mut h);
        Self {
            key: h.finish() | 1,
            ..Self::default()
        }
    }

    /// Samples `every` apart on a plot of `slots` covering `window`.
    pub fn scrolling(mut self, every: Duration, window: Duration, slots: usize) -> Self {
        if !window.is_zero() {
            self.step = (every.as_secs_f64() / window.as_secs_f64() * slots as f64) as f32;
        }
        self
    }
}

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
    fn kind(&self) -> (bool, bool) {
        match self {
            Shape::Braille { flip, .. } => (true, *flip),
            Shape::Bars { flip, .. } => (false, *flip),
        }
    }

    fn slots(&self, area: Rect) -> usize {
        usize::from(area.width) * if self.kind().0 { 2 } else { 1 }
    }

    /// Heights a cell can tell apart.
    fn levels(&self) -> f32 {
        if self.kind().0 {
            4.0
        } else {
            8.0
        }
    }

    fn paint(&self, buf: &mut Buffer, area: Rect, data: &[u64], max: u64) {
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

/// The scale heights on the move are painted at.
const UNIT: u64 = 1 << 16;
/// Thirty frames a second. A column moves by whole dots, so more would mostly
/// redraw what is there.
const FASTEST: Duration = Duration::from_millis(33);
const SLOWEST: Duration = Duration::from_millis(200);
/// A move lasts until the next sample, but on a slow refresh a graph should
/// not spend five seconds showing what it already knows.
const LONGEST: Duration = Duration::from_secs(1);
const LONGEST_PACE: Duration = Duration::from_secs(2);

/// Where one plot is coming from and going to. Heights are fractions of the
/// plot, newest first: plots grow to the left, so "samples ago" is what stays
/// put when one gets wider.
struct Move {
    from: Vec<f32>,
    step: f32,
    start: Instant,
    length: Duration,
    /// The furthest any column has to go, in dots.
    dots: f32,
}

struct Plot {
    area: Rect,
    clip: (u16, u16),
    shape: Shape,
    motion: Motion,
    data: Vec<u64>,
    max: u64,
    to: Vec<f32>,
    /// `None` once it has arrived.
    moving: Option<Move>,
    /// The area before and after this plot was painted. After [`end`], the
    /// second holds only the cells still showing it.
    under: Vec<ratatui::buffer::Cell>,
    painted: Vec<Option<ratatui::buffer::Cell>>,
}

/// A height between two slots.
fn sample(heights: &[f32], at: f32) -> Option<f32> {
    if at < -0.001 {
        return None;
    }
    let at = at.max(0.0);
    let i = at as usize;
    let near = *heights.get(i)?;
    let far = heights.get(i + 1).copied().unwrap_or(near);
    Some(near + (far - near) * at.fract())
}

impl Plot {
    /// The heights on show at `now`, newest first, or `None` once the plot
    /// has arrived and its own data is what to draw.
    fn shown(&self, now: Instant) -> Option<Vec<f32>> {
        let m = self.moving.as_ref()?;
        let p = now.saturating_duration_since(m.start).as_secs_f32() / m.length.as_secs_f32();
        if p >= 1.0 {
            return None;
        }
        // The old picture pushed on and the new one held back, so that the
        // same sample is in the same place in both, and one fades into the
        // other only where they disagree.
        Some(
            (0..self.shape.slots(self.area))
                .map_while(|ago| {
                    let ago = ago as f32;
                    let old = sample(&m.from, ago - m.step * p);
                    let new = sample(&self.to, ago + m.step * (1.0 - p));
                    match (old, new) {
                        (Some(a), Some(b)) => Some(a + (b - a) * p),
                        // The record has got longer: its oldest end rises
                        // into place, as the newest does on the right.
                        (None, Some(b)) if ago >= m.step * p => Some(b * p),
                        (a, b) => a.or(b),
                    }
                })
                .collect(),
        )
    }

    fn paint(&self, buf: &mut Buffer, now: Instant) {
        match self.shown(now) {
            Some(heights) => {
                let data: Vec<u64> = heights
                    .iter()
                    .rev()
                    .map(|h| (h.clamp(0.0, 1.0) * UNIT as f32).round() as u64)
                    .collect();
                self.shape.paint(buf, self.area, &data, UNIT);
            }
            None => self.shape.paint(buf, self.area, &self.data, self.max),
        }
    }

    fn clipped(&self) -> Rect {
        Rect {
            x: self.area.x + self.clip.0,
            width: self.clip.1 - self.clip.0,
            ..self.area
        }
    }

    /// Whether `other` is the same plot a frame later.
    fn same(&self, other: &Plot) -> bool {
        self.shape.kind() == other.shape.kind()
            && self.motion.key == other.motion.key
            && (self.motion.key != 0
                || (self.area.right(), self.area.y, self.area.height)
                    == (other.area.right(), other.area.y, other.area.height))
    }
}

/// How far the data moved between two pictures: `step` slots, or none, when
/// only the slot being filled has changed.
///
/// A source slower than the refresh hands over the same samples several times
/// before it moves, and a grid whose slots do not divide the refresh moves by
/// one slot more or less. The pictures say which it was.
fn travelled(from: &[f32], to: &[f32], step: f32) -> f32 {
    if step <= 1.0 {
        return 0.0;
    }
    let miss = |by: f32| -> f32 {
        let (mut sum, mut n) = (0.0, 0u32);
        for (ago, old) in from.iter().enumerate() {
            let Some(new) = sample(to, ago as f32 + by) else {
                break;
            };
            sum += (new - old).abs();
            n += 1;
        }
        sum / n.max(1) as f32
    };
    [step.floor(), step.ceil(), step, 0.0]
        .into_iter()
        .map(|by| (miss(by), by))
        .min_by(|a, b| a.0.total_cmp(&b.0))
        .map_or(0.0, |(_, by)| by)
}

#[derive(Default)]
struct State {
    on: bool,
    /// Whether samples have arrived since the last full draw.
    sampled: bool,
    refresh: Duration,
    now: Option<Instant>,
    before: Vec<Plot>,
    plots: Vec<Plot>,
    screen: Option<Buffer>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

/// Start a full draw. `sampled` says whether a refresh has happened since the
/// last one: a graph that changes without one is showing something else, a new
/// selection or scale, and is drawn as it is.
pub fn begin(now: Instant, on: bool, sampled: bool, refresh: Duration) {
    STATE.with_borrow_mut(|s| {
        if !on {
            *s = State::default();
            return;
        }
        s.on = true;
        s.sampled = sampled;
        s.refresh = refresh.min(LONGEST);
        s.now = Some(now);
        s.before = std::mem::take(&mut s.plots);
        s.screen = None;
    });
}

/// Paint one plot, or the columns `clip` of it.
pub(super) fn draw(
    buf: &mut Buffer,
    area: Rect,
    data: &[u64],
    max: u64,
    shape: Shape,
    motion: Motion,
    clip: Option<(u16, u16)>,
) {
    if area.is_empty() || max == 0 {
        return;
    }
    let clip = clip.map_or((0, area.width), |(a, b)| {
        (a.min(area.width), b.min(area.width).max(a.min(area.width)))
    });
    let state = STATE.with_borrow_mut(|s| match (s.on, s.now) {
        (true, Some(now)) => Some((now, s.sampled, s.refresh)),
        _ => None,
    });
    let mut plot = Plot {
        area,
        clip,
        motion,
        data: Vec::new(),
        max,
        to: Vec::new(),
        moving: None,
        under: Vec::new(),
        painted: Vec::new(),
        shape,
    };
    let Some((now, sampled, refresh)) = state else {
        if clip == (0, area.width) {
            return plot.shape.paint(buf, area, data, max);
        }
        plot.data = data.to_vec();
        plot.under = copy(buf, area);
        plot.paint(buf, Instant::now());
        restore_outside(buf, &plot);
        return;
    };

    plot.data = data.to_vec();
    plot.to = data
        .iter()
        .rev()
        // What is about to leave on the left is still on show.
        .take(plot.shape.slots(area) + motion.step.max(0.0).ceil() as usize + 1)
        .map(|v| (*v).min(max) as f32 / max as f32)
        .collect();
    let old = STATE.with_borrow_mut(|s| {
        let i = s.before.iter().position(|old| old.same(&plot))?;
        Some(s.before.remove(i))
    });
    if let Some(old) = old {
        if old.to == plot.to {
            plot.moving = old.moving;
        } else if sampled {
            let from = match old.shown(now) {
                // A refresh a few milliseconds early finds it all but there.
                Some(shown)
                    if old.moving.as_ref().is_some_and(|m| {
                        now.saturating_duration_since(m.start) < m.length.mul_f32(0.9)
                    }) =>
                {
                    shown
                }
                _ => old.to,
            };
            let step = travelled(&from, &plot.to, motion.step);
            let levels = plot.shape.levels() * f32::from(area.height);
            let height = |v: &[f32], i: usize| v.get(i).copied().unwrap_or(0.0);
            let far = (0..plot.to.len())
                .map(|i| {
                    let change = (height(&plot.to, i) - height(&from, i)).abs();
                    let slope = (height(&plot.to, i) - height(&plot.to, i + 1)).abs();
                    change.max(if step > 0.0 { slope * step } else { 0.0 })
                })
                .fold(0.0, f32::max);
            plot.moving = Some(Move {
                from,
                step,
                start: now,
                length: motion
                    .pace
                    .min(LONGEST_PACE)
                    .max(refresh)
                    .max(Duration::from_millis(1)),
                dots: far * levels,
            })
            .filter(|m| m.dots > 0.0);
        }
    }

    plot.under = copy(buf, area);
    plot.paint(buf, now);
    restore_outside(buf, &plot);
    plot.painted = copy(buf, area).into_iter().map(Some).collect();
    STATE.with_borrow_mut(|s| s.plots.push(plot));
}

fn copy(buf: &Buffer, area: Rect) -> Vec<ratatui::buffer::Cell> {
    area.positions().map(|at| buf[at].clone()).collect()
}

/// Undo a plot's painting outside its clip.
fn restore_outside(buf: &mut Buffer, plot: &Plot) {
    if plot.clip == (0, plot.area.width) {
        return;
    }
    let keep = plot.clipped();
    for (at, was) in plot.area.positions().zip(&plot.under) {
        if !keep.contains(at) {
            buf[at] = was.clone();
        }
    }
}

/// Finish a full draw: keep the screen, and which cells still show a plot.
pub fn end(buf: &Buffer) {
    STATE.with_borrow_mut(|s| {
        s.before.clear();
        if !s.on || s.plots.iter().all(|p| p.moving.is_none()) {
            return;
        }
        for plot in &mut s.plots {
            let keep = plot.clipped();
            for (at, painted) in plot.area.positions().zip(&mut plot.painted) {
                let now = &buf[at];
                if !keep.contains(at)
                    || painted
                        .as_ref()
                        .is_none_or(|c| c.symbol() != now.symbol() || c.fg != now.fg)
                {
                    *painted = None;
                }
            }
        }
        s.screen = Some(buf.clone());
    });
}

/// How long until the next frame is worth drawing, or `None` when every graph
/// is where it is going.
pub fn next_frame(now: Instant) -> Option<Duration> {
    STATE.with_borrow(|s| {
        s.screen.as_ref()?;
        s.plots
            .iter()
            .filter_map(|p| {
                let m = p.moving.as_ref()?;
                let left = (m.start + m.length).saturating_duration_since(now);
                // Two frames to a dot, so columns do not all move at once.
                let pace = m.length.div_f32((m.dots * 2.0).max(1.0));
                Some(pace.clamp(FASTEST, SLOWEST).min(left))
            })
            .min()
    })
}

/// Draw the frame between two full ones: the last screen, with its graphs
/// moved on. `false`, having drawn nothing, when the terminal has changed size
/// and only a full draw will do.
pub fn repaint(buf: &mut Buffer, now: Instant) -> bool {
    STATE.with_borrow_mut(|s| {
        let Some(screen) = s.screen.as_ref().filter(|b| b.area == buf.area) else {
            return false;
        };
        buf.clone_from(screen);
        for plot in &mut s.plots {
            if plot.moving.is_none() {
                continue;
            }
            let mut scratch = Buffer::empty(plot.area);
            for (at, was) in plot.area.positions().zip(&plot.under) {
                scratch[at] = was.clone();
            }
            plot.paint(&mut scratch, now);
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
            if plot.shown(now).is_none() {
                plot.moving = None;
                // It has to stay in the kept screen, or the next frame of a
                // plot still moving would put this one back.
                if let Some(screen) = s.screen.as_mut() {
                    for at in plot.area.positions() {
                        screen[at] = buf[at].clone();
                    }
                }
            }
        }
        true
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TICK: Duration = Duration::from_secs(1);
    const AREA: Rect = Rect::new(0, 0, 12, 4);

    fn opts(motion: Motion) -> GraphOpts {
        GraphOpts {
            motion,
            ..GraphOpts::default()
        }
    }

    /// One full draw of `data`, as the terminal loop does it.
    fn full(now: Instant, sampled: bool, data: &[u64], max: u64, motion: Motion) -> Buffer {
        begin(now, true, sampled, TICK);
        let mut buf = Buffer::empty(AREA);
        render_dots(&mut buf, AREA, data, max, Color::Blue, opts(motion));
        end(&buf);
        buf
    }

    fn between(now: Instant) -> Buffer {
        let mut buf = Buffer::empty(AREA);
        assert!(repaint(&mut buf, now));
        buf
    }

    /// Dots lit in each sub-column.
    fn heights(buf: &Buffer) -> Vec<u32> {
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

    fn still(data: &[u64], max: u64) -> Buffer {
        let mut buf = Buffer::empty(AREA);
        Shape::Braille {
            ramp: Ramp::flat(Color::Blue),
            flip: false,
            baseline: true,
        }
        .paint(&mut buf, AREA, data, max);
        buf
    }

    /// The point of the module: from one sample to the next no column ever
    /// moves by more than a dot between two frames, goes back on itself, or
    /// ends anywhere but on the data.
    #[test]
    fn columns_glide_from_one_sample_to_the_next() {
        let t0 = Instant::now();
        let mut data: Vec<u64> = (0..24).map(|i| (i * 37) % 100).collect();
        full(t0, true, &data, 100, Motion::default());
        let before = still(&data, 100);
        data.remove(0);
        data.push(80);
        let first = full(t0 + TICK, true, &data, 100, Motion::default());
        assert_eq!(first, before, "it starts from what was on show");

        let after = heights(&still(&data, 100));
        let mut last = heights(&before);
        let start = last.clone();
        for ms in (0..=1000).step_by(33).chain([1000]) {
            let now = heights(&between(t0 + TICK + Duration::from_millis(ms)));
            for i in 0..24 {
                assert!(
                    now[i].abs_diff(last[i]) <= 1,
                    "column {i} jumped at {ms} ms"
                );
                let (lo, hi) = (start[i].min(after[i]), start[i].max(after[i]));
                assert!((lo..=hi).contains(&now[i]), "column {i} overshot");
            }
            last = now;
        }
        assert_eq!(last, after);
        assert_eq!(next_frame(t0 + TICK * 2), None, "and then it rests");
    }

    /// While the record is filling, the plot grows at its old end too, and a
    /// tall first sample does not appear there in one frame.
    #[test]
    fn a_growing_record_rises_into_place() {
        let t0 = Instant::now();
        let mut data = vec![100, 20, 20, 20];
        full(t0, true, &data, 100, Motion::default());
        data.push(20);
        full(t0 + TICK, true, &data, 100, Motion::default());
        let at = |ms| heights(&between(t0 + TICK + Duration::from_millis(ms)));
        assert_eq!([at(0)[19], at(500)[19], at(1000)[19]], [1, 8, 16]);
        assert_eq!([at(0)[18], at(500)[18]], [1, 1], "nothing older than it");
    }

    /// Where a sample crosses several columns, its spike travels across them.
    /// Fading the old picture into the new would sink it on the left while
    /// another rose on the right.
    #[test]
    fn a_spike_travels_when_a_sample_spans_several_columns() {
        let t0 = Instant::now();
        let motion = Motion::default().scrolling(TICK, TICK * 6, 24);
        assert_eq!(motion.step, 4.0);
        let spike = |at: usize| {
            let mut d = vec![10u64; 24];
            d[at..at + 4].fill(100);
            d
        };
        full(t0, true, &spike(12), 100, motion);
        full(t0 + TICK, true, &spike(8), 100, motion);
        for ms in [0, 125, 250, 500, 750, 999] {
            let h = heights(&between(t0 + TICK + Duration::from_millis(ms)));
            assert_eq!(h.iter().max(), Some(&16), "full height at {ms} ms: {h:?}");
            let high: Vec<usize> = (0..24).filter(|i| h[*i] > 8).collect();
            assert!(high.len() <= 5, "one spike at {ms} ms: {h:?}");
            assert_eq!(high.len(), high[high.len() - 1] - high[0] + 1);
        }
    }

    /// A slow source gives the same samples for several refreshes, and the
    /// plot holds still for them.
    #[test]
    fn a_sample_that_has_not_moved_is_not_pushed_along() {
        let mut a = vec![0.1; 24];
        a[10] = 1.0;
        let mut b = a.clone();
        b[0] = 0.5;
        assert_eq!(travelled(&a, &b, 4.0), 0.0);
        let mut c = vec![0.1; 24];
        c[13] = 1.0;
        assert_eq!(travelled(&a, &c, 3.4), 3.0, "to the whole slot");
    }

    #[test]
    fn a_new_scale_is_reached_and_not_cut_to() {
        let t0 = Instant::now();
        let data = [50u64; 24];
        full(t0, true, &data, 100, Motion::default());
        full(t0 + TICK, true, &data, 400, Motion::default());
        let at = |ms| heights(&between(t0 + TICK + Duration::from_millis(ms)))[12];
        assert_eq!([at(0), at(500), at(1000)], [8, 5, 2]);
    }

    /// A different selection or range is a different graph. Morphing one into
    /// the other would draw readings that were in neither.
    #[test]
    fn a_change_without_a_new_sample_is_immediate() {
        let t0 = Instant::now();
        full(t0, true, &[10; 24], 100, Motion::default());
        let buf = full(t0 + TICK / 10, false, &[90; 24], 100, Motion::default());
        assert_eq!(buf, still(&[90; 24], 100));
        assert_eq!(next_frame(t0 + TICK / 10), None);
    }

    /// A key press redraws everything halfway through; the motion goes on.
    #[test]
    fn a_redraw_in_between_does_not_restart_the_motion() {
        let t0 = Instant::now();
        full(t0, true, &[0; 24], 100, Motion::default());
        full(t0 + TICK, true, &[100; 24], 100, Motion::default());
        let half = t0 + TICK + TICK / 2;
        let was = between(half);
        assert_eq!(full(half, false, &[100; 24], 100, Motion::default()), was);
    }

    /// Rows trade places as their traffic changes. The graph goes with its
    /// subject, and never fades from one program's traffic into another's.
    #[test]
    fn a_row_graph_follows_its_subject() {
        let t0 = Instant::now();
        let rows = |now, sampled, order: [(&str, u64); 2]| {
            begin(now, true, sampled, TICK);
            let mut buf = Buffer::empty(AREA);
            for (y, (name, v)) in order.into_iter().enumerate() {
                let row = Rect::new(0, y as u16 * 2, 12, 2);
                render_dots(
                    &mut buf,
                    row,
                    &[v; 24],
                    100,
                    Color::Blue,
                    opts(Motion::keyed(name)),
                );
            }
            end(&buf);
            buf
        };
        rows(t0, true, [("a", 100), ("b", 0)]);
        let swapped = rows(t0 + TICK, true, [("b", 0), ("a", 100)]);
        assert_eq!(next_frame(t0 + TICK), None, "neither series changed");
        assert_eq!(swapped[(5, 0)].symbol(), " ");
        assert_eq!(swapped[(5, 3)].symbol(), "⣿");
    }

    /// A cursor drawn over a graph stays whole, and a row's highlight stays
    /// under it.
    #[test]
    fn what_is_drawn_over_a_graph_is_left_alone() {
        let t0 = Instant::now();
        full(t0, true, &[0; 24], 100, Motion::default());
        begin(t0 + TICK, true, true, TICK);
        let mut buf = Buffer::empty(AREA);
        render_dots(
            &mut buf,
            AREA,
            &[100; 24],
            100,
            Color::Blue,
            GraphOpts::default(),
        );
        for y in 0..4 {
            buf[(6, y)].set_symbol("│");
            buf[(3, y)].bg = Color::Gray;
        }
        end(&buf);
        let late = between(t0 + TICK + Duration::from_millis(900));
        for y in 0..4 {
            assert_eq!(late[(6, y)].symbol(), "│");
            assert_eq!(late[(3, y)].bg, Color::Gray);
        }
        assert_eq!(late[(3, 2)].symbol(), "⣿");
    }

    /// Two series in one plot, split where the colour changes.
    #[test]
    fn a_clipped_plot_paints_only_its_columns() {
        for on in [false, true] {
            begin(Instant::now(), on, true, TICK);
            let mut buf = Buffer::empty(AREA);
            for (clip, color) in [((2, 7), Color::Blue), ((7, 12), Color::Red)] {
                let o = GraphOpts {
                    clip: Some(clip),
                    ..GraphOpts::default()
                };
                render_dots(&mut buf, AREA, &[50; 24], 100, color, o);
            }
            let row: Vec<Color> = (0..12).map(|x| buf[(x, 3)].fg).collect();
            assert_eq!(row[..2], [Color::Reset; 2]);
            assert_eq!(row[2..7], [Color::Blue; 5]);
            assert_eq!(row[7..], [Color::Red; 5]);
        }
    }

    #[test]
    fn a_resized_terminal_needs_a_full_draw() {
        let t0 = Instant::now();
        full(t0, true, &[0; 24], 100, Motion::default());
        full(t0 + TICK, true, &[100; 24], 100, Motion::default());
        let mut other = Buffer::empty(Rect::new(0, 0, 20, 4));
        assert!(!repaint(&mut other, t0 + TICK));
    }
}
