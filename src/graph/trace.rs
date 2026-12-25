//! What a graph shows, as a function of time.
//!
//! A graph drawn from a list of samples can only change when the list does.
//! Here each series is a value that holds from one moment to the next, a plot
//! is a window sliding over it, and a column's height can be asked for at any
//! moment. Asking thirty times a second is what makes a graph move.
//!
//! Three rules make the motion even:
//!
//! - A slot shows the **largest** value in its stretch of time, and that
//!   stretch is long enough that one slot always has the whole of a peak. A
//!   short burst crosses the plot at one height instead of pulsing each time
//!   it falls between two columns.
//! - The scale is divided out first, and the result is averaged over the last
//!   [`Trace::blend`], a second or two. No column can then move faster than
//!   its full height in that time, whatever the traffic or the scale does.
//! - Everything is computed from the data and the time alone. A key press, a
//!   new selection or a row that changes place cannot disturb it, because
//!   there is no state to disturb.

use crate::collectors::pulse::Feed;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Milliseconds between moments a trace is evaluated at.
pub const GRID_MS: i64 = 100;
/// The shortest window. A plot opens on this much and grows to its full one.
const SHORTEST_MS: i64 = 10_000;

/// Time as milliseconds, from a fixed point far enough back that no history
/// starts before it.
pub fn millis(at: Instant) -> i64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    const BACK: i64 = 1 << 40;
    let origin = *ORIGIN.get_or_init(Instant::now);
    match at.checked_duration_since(origin) {
        Some(d) => BACK + d.as_millis() as i64,
        // Down, as after the origin, or a stretch across it is 1 ms short.
        None => BACK - origin.duration_since(at).as_nanos().div_ceil(1_000_000) as i64,
    }
}

/// The stretch of time a plot covers.
///
/// It starts at `from` and grows until it is `full`, then slides. A window of
/// full length from the start would leave most of the plot blank for minutes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Stretch {
    from: i64,
    full: i64,
    shortest: i64,
    /// Full length from the start.
    fixed: bool,
    /// Nothing from before this is shown.
    after: i64,
}

impl Stretch {
    pub fn new(from: Instant, full: Duration) -> Self {
        Self {
            from: millis(from),
            full: (full.as_millis() as i64).max(1),
            shortest: SHORTEST_MS,
            fixed: false,
            after: i64::MIN,
        }
    }

    /// Full length from the start, as a graph that takes one step a refresh
    /// has it. A sample then has one column all its life: it comes in at the
    /// right edge and moves left, and the plot fills up behind it. Stretched
    /// over the plot, a few samples are a few wide blocks.
    pub fn fixed(mut self) -> Self {
        self.fixed = true;
        self
    }

    /// Full from the first reading on, for a graph of one thing that shares
    /// its time axis with nothing else.
    pub fn from_first(mut self) -> Self {
        self.shortest = 2000;
        self
    }

    /// Leave out what came before `at`.
    pub fn after(mut self, at: Instant) -> Self {
        self.after = millis(at);
        self
    }

    fn ms(&self, at: i64) -> i64 {
        if self.fixed {
            return self.full;
        }
        (at - self.from).max(self.shortest).min(self.full)
    }

    /// How much of the past is on show at `at`.
    pub fn at(&self, at: Instant) -> Duration {
        Duration::from_millis(self.ms(millis(at)) as u64)
    }
}

/// The most a refresh takes to get from its clock to the screen.
const DRAWN_LATE_MS: i64 = 300;

/// A value over time. Each reading holds until the next.
#[derive(Clone, Default)]
pub struct Signal {
    /// From when, and what. `None` is a reading that was not to be had.
    points: Vec<(i64, Option<u64>)>,
    /// The least time a reading holds.
    every: i64,
    /// The most, for a source that can fall silent.
    hold: Option<i64>,
    /// Finer readings than `points`, still arriving.
    feed: Option<Feed>,
    /// How long after its time a reading can still arrive.
    late: i64,
}

impl Signal {
    /// One reading every `every`, the last of them taken at `end`.
    pub fn regular(values: impl IntoIterator<Item = u64>, end: Instant, every: Duration) -> Self {
        let every = (every.as_millis() as i64).max(1);
        let values: Vec<u64> = values.into_iter().collect();
        let end = millis(end);
        let n = values.len() as i64;
        Self {
            points: (0..n)
                .map(|i| end - (n - 1 - i) * every)
                .zip(values.into_iter().map(Some))
                .collect(),
            every,
            late: DRAWN_LATE_MS,
            ..Self::default()
        }
    }

    /// Readings with their own times, oldest first, each good for at most
    /// `hold`.
    pub fn timed(
        points: impl IntoIterator<Item = (Instant, Option<u64>)>,
        every: Duration,
        hold: Duration,
    ) -> Self {
        Self {
            points: points.into_iter().map(|(at, v)| (millis(at), v)).collect(),
            every: (every.as_millis() as i64).max(1),
            hold: Some(hold.as_millis() as i64),
            feed: None,
            late: 1000 + DRAWN_LATE_MS,
        }
    }

    /// Readings reach the graph up to `refresh` after they were taken. A
    /// moving plot holds its newest edge until then: a reading that changed
    /// what was already drawn would make it jump.
    pub fn read_every(mut self, refresh: Duration) -> Self {
        self.late = refresh.as_millis() as i64 + DRAWN_LATE_MS;
        self
    }

    /// Use `feed` for as much of the time as it covers.
    pub fn fed(mut self, feed: Option<Feed>) -> Self {
        if let Some(feed) = feed {
            // The refresh's first reading is over a moment, and netwatch's own
            // start is in it: a spike at the very edge of the plot.
            if let (Some(from), Some(&(at, _))) = (feed.start(), self.points.first()) {
                if from - at <= 2000 {
                    let mut first = [0];
                    feed.read_into(from.div_euclid(GRID_MS), GRID_MS, &mut first);
                    self.points = vec![(at, Some(first[0]))];
                }
            }
            // A feed's readings are means over a second.
            self.every = crate::collectors::pulse::MEAN_MS;
            self.late = 2 * GRID_MS;
            self.feed = Some(feed);
        }
        self
    }

    /// Hold the first reading back to `from` if it came right after that. Its
    /// time is reckoned from the latest refresh, so it wanders a little, and
    /// the edge of the plot must not wander with it.
    fn back_to(mut self, from: i64) -> Self {
        if let Some(&(at, first)) = self.points.first() {
            if self.hold.is_none() && at > from && at <= from + self.every + 1000 {
                self.points.insert(0, (from, first));
            }
        }
        self
    }

    pub fn is_empty(&self) -> bool {
        self.start().is_none()
    }

    /// The first moment there is a reading for.
    fn start(&self) -> Option<i64> {
        let points = self.points.iter().find(|p| p.1.is_some()).map(|p| p.0);
        let feed = self.feed.as_ref().and_then(Feed::start);
        match (points, feed) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// Largest reading in each cell of a time grid.
struct Line {
    signal: Signal,
    /// Milliseconds a cell, and the first cell.
    cell: i64,
    first: i64,
    cells: Vec<u64>,
    /// Cells a slot reaches back over.
    reach: usize,
    /// `cells`, each the largest of the last `reach`.
    tops: Vec<u64>,
}

impl Line {
    fn new(signal: Signal, cell: i64, from: i64, to: i64, reach: usize) -> Self {
        let first = from.div_euclid(cell);
        let count = (to.div_euclid(cell) - first + 1).max(0) as usize;
        let mut cells = vec![0u64; count];
        let fed_from = signal.feed.as_ref().and_then(Feed::start);
        for (i, &(at, value)) in signal.points.iter().enumerate() {
            let Some(value) = value else { continue };
            let next = signal.points.get(i + 1).map(|p| p.0);
            let mut until = next.unwrap_or(i64::MAX);
            if let Some(hold) = signal.hold {
                until = until.min(at + hold);
            }
            if let Some(fed) = fed_from {
                until = until.min(fed);
            }
            // The cells it holds through any part of; a cell ends at its
            // index, so that nothing shows before it was measured.
            let a = (at.div_euclid(cell) - first + i64::from(at.rem_euclid(cell) != 0)).max(0);
            let b = (until.saturating_add(cell - 1).div_euclid(cell) - first).min(count as i64);
            for c in cells.iter_mut().take(b.max(0) as usize).skip(a as usize) {
                *c = (*c).max(value);
            }
        }
        let mut line = Self {
            signal,
            cell,
            first,
            cells,
            reach: reach.max(1),
            tops: Vec::new(),
        };
        if let Some(feed) = &line.signal.feed {
            let known = feed.read_into(line.first, line.cell, &mut line.cells);
            // What is not measured yet is left for `extend`.
            line.cells.truncate(known);
        }
        line.top_up();
        line
    }

    fn top_up(&mut self) {
        // A queue of candidates, largest first: each cell enters and leaves
        // it once.
        let from = self.tops.len();
        let mut queue: VecDeque<usize> = VecDeque::new();
        for i in from.saturating_sub(self.reach)..self.cells.len() {
            while queue
                .back()
                .is_some_and(|&b| self.cells[b] <= self.cells[i])
            {
                queue.pop_back();
            }
            queue.push_back(i);
            while queue.front().is_some_and(|&f| f + self.reach <= i) {
                queue.pop_front();
            }
            if i >= from {
                self.tops.push(self.cells[queue[0]]);
            }
        }
    }

    /// Take what the feed has measured since.
    fn extend(&mut self, to: i64) {
        let Some(feed) = &self.signal.feed else {
            return;
        };
        let have = self.cells.len();
        let want = (to - self.first + 1).max(0) as usize;
        if want <= have {
            return;
        }
        let mut more = vec![0u64; want - have];
        let known = feed.read_into(self.first + have as i64, self.cell, &mut more);
        more.truncate(known);
        self.cells.extend(more);
        self.top_up();
    }

    /// Cells back from now that may still change.
    fn late(&self) -> i64 {
        (self.signal.late + self.cell - 1).div_euclid(self.cell)
    }

    fn cell_at(&self, at: i64) -> u64 {
        let i = (at - self.first).max(0) as usize;
        self.cells
            .get(i.min(self.cells.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0)
    }

    /// The largest reading in the cells `from..=to`.
    fn most(&self, from: i64, to: i64) -> u64 {
        let i = |at: i64| (at - self.first).clamp(0, self.cells.len() as i64) as usize;
        let cells = &self.cells[i(from)..i(to + 1).max(i(from))];
        cells.iter().copied().max().unwrap_or(0)
    }

    /// The largest reading in the stretch ending at cell `at`. The latest
    /// holds until there is another.
    fn top(&self, at: i64) -> u64 {
        if at < self.first || self.tops.is_empty() {
            return 0;
        }
        let i = ((at - self.first) as usize).min(self.tops.len() - 1);
        self.tops[i]
    }
}

/// Each series' ceiling, from what each has on show.
pub type Scale = Rc<dyn Fn(&[Vec<u64>]) -> Vec<u64>>;

struct Inner {
    lines: Vec<Line>,
    /// The ceilings at recent cells, for a moving plot or a picture.
    ceilings: VecDeque<((i64, bool), Vec<u64>)>,
}

/// One plot's worth of series, sharing a window.
#[derive(Clone)]
pub struct Trace {
    inner: Rc<RefCell<Inner>>,
    now: Instant,
    span: Stretch,
    slots: usize,
    cell: i64,
    blend: i64,
    /// Slots stand at fixed moments, and the plot moves a whole one at a time.
    pinned: bool,
    start: Option<i64>,
    scale: Scale,
    map: fn(u64) -> u64,
}

impl Trace {
    pub fn new(
        now: Instant,
        span: Stretch,
        slots: usize,
        signals: Vec<Signal>,
        scale: impl Fn(&[Vec<u64>]) -> Vec<u64> + 'static,
    ) -> Self {
        let slots = slots.max(1);
        let at = millis(now);
        let window = span.ms(at);
        let slot = window as f64 / slots as f64;
        // One step a refresh puts each reading in its own columns, so the grid
        // has to divide the time between readings: otherwise a reading falls
        // in one cell more or less from one refresh to the next.
        let stepped = super::motion::stepped();
        let every = signals.iter().map(|s| s.every).min().unwrap_or(GRID_MS);
        let divides = |cell: &i64| every % cell == 0;
        // Reckoned back from now, slots that readings do not fill evenly held
        // other readings after each refresh, and every bar changed its shape.
        let pinned = stepped && span.fixed && (every * slots as i64) % window != 0;
        let mut cell = match (20..=GRID_MS).rev().find(divides) {
            Some(cell) if stepped => cell,
            _ => GRID_MS,
        };
        // Coarser where a slot is long, and still a whole number to a reading.
        let fits = |c: i64| {
            let whole = !stepped || every % c == 0 || c % every == 0;
            whole && (c * 5) as f64 <= slot
        };
        while let Some(by) = [2, 5].into_iter().find(|by| fits(cell * by)) {
            cell *= by;
        }
        let blend = (slot as i64).clamp(1000, 2000);
        let signals: Vec<Signal> = signals
            .into_iter()
            .map(|mut s| {
                if stepped {
                    s.points.retain(|p| p.0 <= at && p.0 >= span.after);
                    // A reading is of the time that ended at it, and stands
                    // still until the next. Drawn from its own moment on, the
                    // newest was a sliver at the edge, and the graph a reading
                    // behind the figure beside it.
                    if s.hold.is_none() {
                        let back = (s.every - cell).max(0);
                        s.points.iter_mut().for_each(|p| p.0 -= back);
                    }
                }
                if span.fixed {
                    s
                } else {
                    s.back_to(span.from)
                }
            })
            .collect();
        let start = signals.iter().filter_map(Signal::start).min();
        // The first cell of a reading is one it holds through all of.
        let start = start.map(|at| if stepped { at - (cell - 1) } else { at });
        // Frames go on until the next full draw, at most a slow refresh away.
        let to = at + 12_000;
        let lines = signals
            .into_iter()
            .map(|s| {
                let blend = if stepped { 0 } else { blend };
                let reach = (slot as i64 + blend - s.every).max(0);
                let reach = (reach as usize).div_ceil(cell as usize) + 1;
                let reach = if stepped { reach } else { reach.max(2) };
                let spare = if pinned { slot as i64 + s.every } else { 0 };
                let from = at - window - blend - spare - (reach as i64 + 2) * cell;
                Line::new(s, cell, from, to, reach)
            })
            .collect();
        Self {
            inner: Rc::new(RefCell::new(Inner {
                lines,
                ceilings: VecDeque::new(),
            })),
            now,
            span,
            slots,
            cell,
            blend,
            pinned,
            start,
            scale: Rc::new(scale),
            map: |v| v,
        }
    }

    /// One series, scaled by what is on show.
    pub fn single(
        now: Instant,
        span: Stretch,
        slots: usize,
        signal: Signal,
        ceiling: impl Fn(&[u64]) -> u64 + 'static,
    ) -> Self {
        Self::new(now, span, slots, vec![signal], move |v| {
            vec![ceiling(&v[0])]
        })
    }

    /// Plot `map` of every value and ceiling, a logarithm say.
    pub fn mapped(mut self, map: fn(u64) -> u64) -> Self {
        self.map = map;
        self
    }

    pub(super) fn now(&self) -> Instant {
        self.now
    }

    /// How much of the past is on show.
    pub fn window(&self) -> Duration {
        self.span.at(self.now)
    }

    /// Whole cells back from `at` to slot `ago`.
    fn back(&self, at: i64, ago: usize) -> i64 {
        let slot = self.span.ms(at * self.cell) as f64 / self.slots as f64;
        (ago as f64 * slot / self.cell as f64) as i64
    }

    /// Series `line` in every slot at cell `at`, newest first.
    fn tops(&self, line: &Line, at: i64, smooth: bool) -> Vec<u64> {
        let late = if smooth { line.late() } else { 0 };
        if !self.pinned || smooth {
            return (0..self.slots)
                .map(|ago| line.top(at - self.back(at, ago).max(late)))
                .collect();
        }
        // The last cell of slot `n`, counted from the origin of time.
        let slots = self.slots as i128 * i128::from(self.cell);
        let full = i128::from(self.span.full);
        let end = |n: i64| (i128::from(n) * full).div_euclid(slots) as i64;
        // A reading that lies across two slots is in the one it ends in, or
        // in the next: never in both, unless it is longer than a slot.
        let reading = (line.signal.every / self.cell).max(1);
        let first = |n: i64| (end(n - 1) + reading).min(end(n));
        let mut newest = (i128::from(at) * slots).div_euclid(full) as i64 + 2;
        while first(newest) > at {
            newest -= 1;
        }
        (0..self.slots as i64)
            .map(|ago| line.most(first(newest - ago), end(newest - ago).min(at)))
            .collect()
    }

    /// Slots, from the newest, that reach back no further than the record.
    fn recorded(&self, at: i64) -> usize {
        let Some(start) = self.start else { return 0 };
        let slot = self.span.ms(at) as f64 / self.slots as f64;
        (((at + 1 - start) as f64 / slot).ceil().max(0.0) as usize).min(self.slots)
    }

    /// What series `line` has on show, oldest first, without the part of the
    /// window from before there was a record.
    pub fn values(&self, line: usize) -> Vec<u64> {
        let mut out = self.slots_at(line, self.latest(self.now), false);
        out.truncate(self.recorded(millis(self.now)));
        out.reverse();
        out
    }

    /// The mean of series `line` over what is on show.
    pub fn mean(&self, line: usize) -> u64 {
        let ms = millis(self.now);
        let last = self.latest(self.now);
        let from = (ms - self.span.ms(ms)).max(self.start.unwrap_or(ms));
        let from = from.div_euclid(self.cell) + 1;
        let mut inner = self.inner.borrow_mut();
        let line = &mut inner.lines[line];
        line.extend(last);
        let cells: Vec<u64> = (from..=last).map(|at| line.cell_at(at)).collect();
        let sum: u128 = cells.iter().map(|v| u128::from(*v)).sum();
        sum.checked_div(cells.len() as u128).unwrap_or(0) as u64
    }

    fn slots_at(&self, line: usize, at: i64, smooth: bool) -> Vec<u64> {
        let mut inner = self.inner.borrow_mut();
        let line = &mut inner.lines[line];
        line.extend(at);
        self.tops(line, at, smooth)
    }

    #[cfg(test)]
    fn slots_at_now(&self) -> Vec<u64> {
        self.slots_at(0, self.latest(self.now), false)
    }

    /// Every series' ceiling now, for the labels beside the plot.
    pub fn ceilings(&self) -> Vec<u64> {
        self.ceilings_at(self.latest(self.now), false)
    }

    /// The first cell to start at `now` or after, where a reading just taken
    /// begins.
    fn latest(&self, now: Instant) -> i64 {
        (millis(now) - 1).div_euclid(self.cell) + 1
    }

    /// The column of a `width`-wide plot that shows `at`, or `None` when that
    /// is off its left edge.
    pub fn column(&self, at: Instant, width: u16) -> Option<u16> {
        self.column_at(at, width, self.now)
    }

    /// The same, as the plot stands at `now`.
    pub fn column_at(&self, at: Instant, width: u16, now: Instant) -> Option<u16> {
        let age = now.saturating_duration_since(at).as_secs_f64();
        let back = (age / self.span.at(now).as_secs_f64() * f64::from(width)) as u64;
        u64::from(width).checked_sub(back + 1).map(|x| x as u16)
    }

    fn ceilings_at(&self, at: i64, smooth: bool) -> Vec<u64> {
        let known = |inner: &Inner| {
            let hit = inner.ceilings.iter().find(|c| c.0 == (at, smooth))?;
            Some(hit.1.clone())
        };
        if let Some(hit) = known(&self.inner.borrow()) {
            return hit;
        }
        let lines = self.inner.borrow().lines.len();
        let shown: Vec<Vec<u64>> = (0..lines).map(|l| self.slots_at(l, at, smooth)).collect();
        let tops = (self.scale)(&shown);
        let mut inner = self.inner.borrow_mut();
        inner.ceilings.push_back(((at, smooth), tops.clone()));
        let keep = (self.blend / self.cell) as usize + 4;
        while inner.ceilings.len() > keep {
            inner.ceilings.pop_front();
        }
        tops
    }

    /// Fractions of the plot's height, newest first. `smooth` is for a plot
    /// that is being animated; without it the latest reading is at full
    /// height at once, which is what a picture that stands still should show.
    pub(super) fn heights(&self, line: usize, now: Instant, smooth: bool) -> Vec<f32> {
        let ms = millis(now);
        let last = if smooth {
            ms.div_euclid(self.cell)
        } else {
            self.latest(now)
        };
        // From before the record too: the zero line runs the whole width. A
        // graph of nothing at all has none.
        let slots = self.start.map_or(0, |_| self.slots);
        let mut out = vec![0f32; slots];
        let from = if smooth {
            (ms - self.blend).div_euclid(self.cell)
        } else {
            last
        };
        for at in from..=last {
            let weight = if smooth {
                let a = (at * self.cell).max(ms - self.blend);
                let b = ((at + 1) * self.cell).min(ms);
                (b - a).max(0) as f32 / self.blend as f32
            } else {
                1.0
            };
            if weight <= 0.0 {
                continue;
            }
            let ceiling = (self.map)(self.ceilings_at(at, smooth)[line]).max(1) as f32;
            let mut inner = self.inner.borrow_mut();
            let line = &mut inner.lines[line];
            line.extend(at);
            for (h, v) in out.iter_mut().zip(self.tops(line, at, smooth)) {
                *h += weight * ((self.map)(v) as f32 / ceiling).min(1.0);
            }
        }
        // Slots come into the record one by one. Each grows out of the floor.
        if let Some(start) = self.start.filter(|_| smooth) {
            let slot = self.span.ms(ms) as f64 / self.slots as f64;
            let ramp = (2 * self.cell) as f64;
            for (ago, h) in out.iter_mut().enumerate().rev() {
                let inside = (ms - start) as f64 - ago as f64 * slot;
                if inside >= ramp {
                    break;
                }
                *h *= (inside / ramp).max(0.0) as f32;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    fn peak(v: &[u64]) -> u64 {
        v.iter().copied().max().unwrap_or(0)
    }

    /// Plot ten seconds of frames and return them, newest slot first.
    fn frames(trace: &Trace, t0: Instant) -> Vec<Vec<f32>> {
        (0..300)
            .map(|i| trace.heights(0, t0 + Duration::from_millis(i * 33), true))
            .collect()
    }

    fn moving(now: Instant) {
        let pace = super::super::motion::SMOOTHEST;
        super::super::motion::begin(now, super::super::motion::Pace::Moving(pace));
    }

    fn noisy(n: u64) -> Vec<u64> {
        (0..n).map(|i| (i * 7919) % 1000 * (i % 3)).collect()
    }

    /// The promise the module makes: at thirty frames a second a column moves
    /// at most a thirtieth of its height a frame, however the readings and
    /// the scale jump.
    #[test]
    fn no_column_ever_moves_faster_than_its_height_a_second() {
        let t0 = Instant::now();
        moving(t0);
        let mut data = noisy(400);
        data[395] = 1_000_000;
        data[60] = 500_000;
        let full = Duration::from_secs(300);
        for slots in [40, 300, 1200] {
            // The readings run on past `t0`, so new ones arrive as it moves.
            let signal = Signal::regular(data.clone(), t0 + S * 10, S);
            let span = Stretch::new(t0 - full * 2, full);
            let trace = Trace::single(t0, span, slots, signal, peak);
            let all = frames(&trace, t0);
            for pair in all.windows(2) {
                for (a, b) in pair[0].iter().zip(&pair[1]) {
                    assert!((a - b).abs() <= 0.0345, "{slots} slots: {a} to {b}");
                }
            }
        }
    }

    /// A one-second burst keeps its height all the way across, including
    /// while it is between two slots.
    #[test]
    fn a_burst_does_not_pulse_as_it_travels() {
        let t0 = Instant::now();
        moving(t0);
        let mut data = vec![10u64; 120];
        data[80] = 1000;
        for slots in [30, 60, 200] {
            let signal = Signal::regular(data.clone(), t0, S);
            let span = Stretch::new(t0 - S * 600, S * 60);
            let trace = Trace::single(t0, span, slots, signal, |_| 1000);
            for (i, f) in frames(&trace, t0).iter().enumerate() {
                let top = f.iter().copied().fold(0.0, f32::max);
                assert!(top > 0.93, "{slots} slots, frame {i}: {top}");
            }
        }
    }

    /// Times before the clock's origin were rounded up and later ones down.
    #[test]
    fn a_stretch_across_the_origin_keeps_its_length() {
        let now = Instant::now();
        millis(now);
        for step in 0..1000 {
            let from = now - S + Duration::from_micros(step * 7);
            assert_eq!(millis(from + S * 12) - millis(from), 12_000, "{step}");
        }
    }

    /// A plot is full from its first seconds, and never shows a stretch of
    /// time it has no record of.
    #[test]
    fn the_window_grows_with_the_record() {
        let t0 = Instant::now();
        let span = Stretch::new(t0, S * 300);
        for (secs, window) in [(12, 12), (100, 100), (299, 299), (300, 300), (900, 300)] {
            let now = t0 + S * secs;
            assert_eq!(span.at(now), S * window);
            let signal = Signal::regular(vec![5; secs as usize + 1], now, S);
            let trace = Trace::single(now, span, 200, signal, peak);
            assert_eq!(trace.values(0).len(), 200, "at {secs} s");
            assert!(trace.values(0).iter().all(|v| *v == 5));
        }
        // Something that started later than the rest shares their time axis.
        let now = t0 + S * 100;
        let late = Signal::regular(vec![5; 26], now, S);
        let trace = Trace::single(now, span, 200, late, peak);
        // Twenty-six readings of a second each, of a hundred.
        assert_eq!(trace.values(0).len(), 52);
    }

    /// Tracks drawn one above the other are read down as well as along: the
    /// same moment is the same column, however often each source is read, and
    /// a slow source has no holes between its readings.
    #[test]
    fn sources_of_different_cadence_line_up() {
        let now = Instant::now();
        let span = Stretch::new(now - S * 900, S * 300);
        let step = |every: u32| {
            let n = 400 / every;
            let v = (0..=n).map(|i| if (n - i) * every > 100 { 1 } else { 9 });
            Signal::regular(v.collect::<Vec<_>>(), now, S * every)
        };
        for slots in [50, 268, 900] {
            let rise = |every| {
                let v = Trace::single(now, span, slots, step(every), peak).values(0);
                assert_eq!(v.len(), slots);
                assert!(v.iter().all(|v| *v > 0), "a hole at {every} s a reading");
                v.iter().position(|v| *v == 9).unwrap() * 300 / slots
            };
            assert!(rise(1).abs_diff(rise(5)) <= 6, "{} {}", rise(1), rise(5));
            assert!((195..=206).contains(&rise(1)), "{}", rise(1));
        }
    }

    #[test]
    fn a_reading_shows_at_its_time() {
        let now = Instant::now();
        let mut data = vec![0u64; 61];
        data[30] = 9;
        let span = Stretch::new(now - S * 600, S * 60);
        let trace = Trace::single(now, span, 60, Signal::regular(data, now, S), peak);
        let v = trace.values(0);
        let at: Vec<usize> = (0..60).filter(|i| v[*i] == 9).collect();
        assert!(
            at.iter().all(|i| (28..=31).contains(i)) && !at.is_empty(),
            "{at:?}"
        );
        assert_eq!(trace.ceilings(), [9]);
    }

    /// Stepped, a refresh moves every reading exactly one slot along and
    /// changes nothing else about it, at any refresh rate.
    #[test]
    fn a_step_moves_every_reading_one_slot() {
        let t0 = Instant::now();
        let data = noisy(200);
        for ms in [100, 250, 333, 1000, 1500, 5000] {
            let every = Duration::from_millis(ms);
            let at = |tick: usize| {
                let now = t0 + every * tick as u32;
                let signal = Signal::regular(data[..100 + tick].to_vec(), now, every);
                let span = Stretch::new(t0 - every * 99, every * 60);
                Trace::single(now, span, 60, signal, peak).values(0)
            };
            for tick in 0..40 {
                assert_eq!(at(tick), data[40 + tick..100 + tick], "{ms} ms, {tick}");
            }
        }
    }

    /// Stepped, the plot is its full length from the start: a reading comes in
    /// at the right edge, one slot wide, and what is left of the first is
    /// blank.
    #[test]
    fn a_fixed_window_fills_from_the_right() {
        let t0 = Instant::now();
        let span = Stretch::new(t0, S * 60).fixed();
        for secs in [1, 5, 40, 60, 90] {
            let now = t0 + S * secs;
            let data: Vec<u64> = (1..=u64::from(secs)).collect();
            let signal = Signal::regular(data.clone(), now, S);
            let shown = Trace::single(now, span, 60, signal.clone(), peak).values(0);
            assert_eq!(shown, data[data.len().saturating_sub(60)..], "at {secs} s");
            // What came before a sleep is not shown as if it led up to now.
            let woke = span.after(now);
            let shown = Trace::single(now, woke, 60, signal, peak).values(0);
            assert_eq!(shown, [u64::from(secs)]);
        }
    }

    /// Five minutes in 182 slots: each refresh put other readings together, so
    /// every bar grew, shrank and split as it crossed the Stats plot.
    #[test]
    fn a_step_moves_the_bars_and_does_not_change_them() {
        super::super::motion::begin(Instant::now(), super::super::motion::Pace::Off);
        let t0 = Instant::now();
        let data = noisy(900);
        for (secs, slots) in [
            (300u32, 182usize),
            (300, 288),
            (60, 182),
            (900, 182),
            (90, 100),
        ] {
            let span = Stretch::new(t0, S * secs).fixed();
            let shown = |n: usize| {
                let signal = Signal::regular(data[..n].to_vec(), t0 + S * n as u32, S);
                Trace::single(t0 + S * n as u32, span, slots, signal, peak).slots_at_now()
            };
            let mut last = shown(500);
            for n in 501..600 {
                let next = shown(n);
                // All but the newest reading's slots and the oldest slot.
                let settled = slots.div_ceil(secs as usize) + 1;
                let by = (0..=settled)
                    .find(|by| next[by + settled..slots - 1] == last[settled..slots - 1 - by]);
                assert!(by.is_some(), "{secs} s in {slots} slots, at {n}");
                last = next;
            }
            // Every reading still on show is in some slot, or under a larger.
            let top = *data[600 - secs.min(599) as usize + 5..599]
                .iter()
                .max()
                .unwrap();
            assert!(last.contains(&top), "{secs} s in {slots} slots");
        }
    }

    /// With several slots to a reading, the newest has as many as the others.
    /// It had one more when it came exactly on a line of the grid.
    #[test]
    fn a_step_draws_the_newest_reading_in_full() {
        let now = Instant::now();
        for past in 0..100 {
            let t0 = now + Duration::from_millis(past);
            for ms in [100, 250, 1000, 5000] {
                let every = Duration::from_millis(ms);
                let signal = Signal::regular((1..=40).collect::<Vec<_>>(), t0, every);
                let span = Stretch::new(t0 - every * 100, every * 30);
                // A slot is a cell of the time grid here, or more.
                let each = if ms == 100 { 1 } else { 2 };
                let v = Trace::single(t0, span, 30 * each, signal, peak).values(0);
                let slots = |n| v.iter().filter(|v| **v == n).count();
                assert_eq!(slots(40), each, "{ms} ms, {past} ms on: {v:?}");
                assert_eq!(slots(39), each, "{ms} ms, {past} ms on: {v:?}");
            }
        }
    }

    /// A probe that got no answer, or a source that stopped, is not drawn as
    /// its last reading for ever.
    #[test]
    fn a_reading_holds_only_as_long_as_it_may() {
        let now = Instant::now();
        let at = |s: u32| now - S * s;
        let points = [(at(50), Some(7)), (at(45), None), (at(20), Some(7))];
        let signal = Signal::timed(points, S * 5, S * 6);
        let span = Stretch::new(now - S * 600, S * 60);
        let v = Trace::single(now, span, 60, signal, peak).values(0);
        let v: Vec<u64> = v.into_iter().rev().collect();
        assert_eq!([v[47], v[30], v[17], v[5]], [7, 0, 7, 0]);
    }

    /// Two series on one scale stay comparable, and `mapped` bends both.
    #[test]
    fn series_can_share_a_scale() {
        let now = Instant::now();
        let flat = |v| Signal::regular(vec![v; 100], now, S);
        let span = Stretch::new(now - S * 600, S * 60);
        let trace = Trace::new(now, span, 60, vec![flat(100), flat(50)], |v| {
            vec![peak(&v[0]).max(peak(&v[1])); 2]
        });
        assert!((trace.heights(1, now, true)[5] - 0.5).abs() < 1e-3);
        let bent = trace.mapped(|v| v * v);
        assert!((bent.heights(1, now, true)[5] - 0.25).abs() < 1e-3);
    }
}
