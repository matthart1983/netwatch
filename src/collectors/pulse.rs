//! Interface byte counters ten times a second, for the throughput graphs.
//!
//! The refresh reads everything about an interface, and once a second is
//! right for figures someone reads. A graph that moves wants more: with one
//! reading a second it can only guess how the traffic got from one to the
//! next. This reads two numbers an interface from one file, which is cheap
//! enough to do ten times as often whatever the refresh rate is.
//!
//! Each reading is kept as the mean of the second that ends at it, so a graph
//! has the same peaks as the figures beside it and not ten times higher ones.
//!
//! Linux only. Elsewhere the counters come from another program or a much
//! larger call, and the graphs move between the refresh's own readings.

// Elsewhere nothing fills the record, and the tests are all that does.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::graph::trace::{millis, GRID_MS};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::Instant;

/// The stretch each reading is a mean over.
pub const MEAN_MS: i64 = 1000;
const MEAN_CELLS: usize = (MEAN_MS / GRID_MS) as usize;
/// A little over what the longest graph shows.
const KEPT: usize = (crate::app::HISTORY_WINDOW_SECS as usize + 20) * MEAN_CELLS;

type Pair = (u64, u64);

#[derive(Default)]
struct Series {
    /// The cell of `rates[0]`. An interface that has carried nothing has no
    /// rates, so a host with hundreds of idle ones keeps nothing for them.
    first: i64,
    rates: VecDeque<(f32, f32)>,
    /// Bytes at the last cells, newest last: one more than a mean covers.
    bytes: VecDeque<Pair>,
}

#[derive(Default)]
struct Record {
    /// The first and last cells measured.
    first: Option<i64>,
    last: i64,
    /// When the counters were last read, and what they were.
    read: Option<(i64, HashMap<String, Pair>)>,
    series: HashMap<String, Series>,
}

impl Record {
    /// Take one reading. Cells are at whole tenths of a second and a reading
    /// never quite is, so a cell gets the bytes on the line between two.
    fn take(&mut self, at: i64, now: HashMap<String, Pair>) {
        let cell = at.div_euclid(GRID_MS);
        let Some((before, was)) = self.read.replace((at, now)) else {
            self.first = Some(cell + 1);
            self.last = cell;
            return;
        };
        let now = &self.read.as_ref().expect("just set").1;
        self.series.retain(|name, _| now.contains_key(name));
        // After a suspend, no more than there is room for.
        let from = (self.last + 1).max(cell - KEPT as i64);
        for (name, &(rx, tx)) in now {
            // A counter that went back was reset, and one that is new has no
            // rate yet.
            let old = was.get(name).copied().unwrap_or((rx, tx));
            let old = (old.0.min(rx), old.1.min(tx));
            let s = self.series.entry(name.clone()).or_default();
            if s.bytes.is_empty() {
                s.bytes.push_back(old);
            }
            if s.bytes.back().is_some_and(|b| b.0 > rx || b.1 > tx) {
                s.bytes.clear();
                s.bytes.push_back(old);
            }
            for c in from..=cell {
                let part = (c * GRID_MS - before) as f64 / (at - before).max(1) as f64;
                let on = |a: u64, b: u64| a + ((b - a) as f64 * part.clamp(0.0, 1.0)) as u64;
                let bytes = (on(old.0, rx), on(old.1, tx));
                s.bytes.push_back(bytes);
                if s.bytes.len() > MEAN_CELLS + 1 {
                    s.bytes.pop_front();
                }
                let (a, b) = (s.bytes[0], bytes);
                let rate = (
                    b.0.saturating_sub(a.0) as f32 * 1000.0 / MEAN_MS as f32,
                    b.1.saturating_sub(a.1) as f32 * 1000.0 / MEAN_MS as f32,
                );
                if s.rates.is_empty() {
                    if rate == (0.0, 0.0) {
                        continue;
                    }
                    s.first = c;
                }
                s.rates.push_back(rate);
                if s.rates.len() > KEPT {
                    s.rates.pop_front();
                    s.first += 1;
                }
            }
        }
        self.last = cell;
        self.first = self.first.map(|f| f.max(cell - KEPT as i64 + 1));
    }
}

/// The record, shared with the thread that fills it.
#[derive(Clone, Default)]
pub struct Pulse(Arc<RwLock<Record>>);

/// Which way a [`Feed`] looks.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Way {
    Rx,
    Tx,
    Both,
}

/// Some interfaces' traffic, added up.
#[derive(Clone)]
pub struct Feed {
    pulse: Pulse,
    names: Vec<String>,
    way: Way,
}

impl Pulse {
    /// Read the counters from now until the session ends.
    #[cfg(target_os = "linux")]
    pub fn start(&self) {
        let pulse = self.clone();
        crate::sandbox::worker::spawn("pulse", move || {
            while !crate::sandbox::worker::stopping() {
                if let Some(bytes) = crate::platform::interface_bytes() {
                    pulse.take(Instant::now(), bytes);
                }
                let past = millis(Instant::now()).rem_euclid(GRID_MS);
                std::thread::sleep(std::time::Duration::from_millis((GRID_MS - past) as u64));
            }
        });
    }

    #[cfg(not(target_os = "linux"))]
    pub fn start(&self) {}

    fn take(&self, at: Instant, bytes: HashMap<String, Pair>) {
        if let Ok(mut record) = self.0.write() {
            record.take(millis(at), bytes);
        }
    }

    /// `None` when there is nothing measured, as before the first second and
    /// where [`Pulse::start`] does nothing.
    pub fn feed<S: Into<String>>(
        &self,
        names: impl IntoIterator<Item = S>,
        way: Way,
    ) -> Option<Feed> {
        let feed = Feed {
            pulse: self.clone(),
            names: names.into_iter().map(Into::into).collect(),
            way,
        };
        feed.start().map(|_| feed)
    }
}

impl Feed {
    /// The first moment measured.
    pub fn start(&self) -> Option<i64> {
        let record = self.pulse.0.read().ok()?;
        let first = record.first?;
        (record.last >= first).then_some(first * GRID_MS)
    }

    /// Raise `out`, cells of `cell` milliseconds starting at `first`, to the
    /// largest rate in each. Returns how many of them have been measured in
    /// full.
    pub fn read_into(&self, first: i64, cell: i64, out: &mut [u64]) -> usize {
        let Ok(record) = self.pulse.0.read() else {
            return 0;
        };
        let fine = (cell / GRID_MS).max(1);
        // A cell ends at its index and holds the moments since the one before.
        let known = (record.last.div_euclid(fine) - first + 1).clamp(0, out.len() as i64) as usize;
        let from = (first - 1) * fine + 1;
        let mut sum = vec![0f32; known * fine as usize];
        for s in self.names.iter().filter_map(|n| record.series.get(n)) {
            let skip = (from - s.first).max(0) as usize;
            let at = (s.first - from).max(0) as usize;
            for (sum, &(rx, tx)) in sum.iter_mut().skip(at).zip(s.rates.iter().skip(skip)) {
                *sum += match self.way {
                    Way::Rx => rx,
                    Way::Tx => tx,
                    Way::Both => rx + tx,
                };
            }
        }
        for (out, part) in out.iter_mut().zip(sum.chunks(fine as usize)) {
            *out = (*out).max(part.iter().copied().fold(0.0, f32::max) as u64);
        }
        known
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(rx: u64, tx: u64) -> HashMap<String, Pair> {
        HashMap::from([("a".to_string(), (rx, tx)), ("idle".to_string(), (5, 5))])
    }

    fn cells(p: &Pulse, way: Way, from: i64, n: usize) -> Vec<u64> {
        let mut out = vec![0; n];
        let known = p
            .feed(["a"], way)
            .unwrap()
            .read_into(from, GRID_MS, &mut out);
        out.truncate(known);
        out
    }

    /// Reading late, early or not at all for a while does not show in the
    /// rate of steady traffic.
    #[test]
    fn uneven_readings_give_an_even_rate() {
        let p = Pulse::default();
        let mut r = p.0.write().unwrap();
        for ms in [0, 103, 197, 340, 401, 950, 1000, 1105, 1290, 2000, 2310] {
            r.take(1_000_000 + ms, at(ms as u64 * 50, ms as u64));
        }
        drop(r);
        let rx = cells(&p, Way::Rx, 10_011, 40);
        assert_eq!(rx.len(), 13, "up to the last reading and no further");
        assert!(rx.iter().all(|v| v.abs_diff(50_000) <= 100), "{rx:?}");
        let both = cells(&p, Way::Both, 10_011, 40);
        assert!(both.iter().all(|v| v.abs_diff(51_000) <= 100), "{both:?}");
    }

    /// A burst counts as what it adds to its second, as in the figure beside
    /// the graph.
    #[test]
    fn a_burst_is_a_mean_over_its_second() {
        let p = Pulse::default();
        for i in 0..40 {
            let bytes = if i >= 15 { 9000 } else { 0 };
            p.0.write().unwrap().take(1_000_000 + i * 100, at(bytes, 0));
        }
        let rx = cells(&p, Way::Rx, 10_000, 40);
        assert_eq!(rx.iter().filter(|v| **v == 9000).count(), MEAN_CELLS);
        assert_eq!(rx.iter().sum::<u64>(), 9000 * MEAN_CELLS as u64);
    }

    #[test]
    fn a_counter_reset_is_not_a_burst() {
        let p = Pulse::default();
        for (i, b) in [1_000_000, 1_000_100, 50, 150].into_iter().enumerate() {
            p.0.write()
                .unwrap()
                .take(1_000_000 + i as i64 * 100, at(b, 0));
        }
        assert!(cells(&p, Way::Rx, 10_000, 10).iter().all(|v| *v <= 200));
    }

    #[test]
    fn idle_interfaces_and_old_readings_take_no_room() {
        let p = Pulse::default();
        let mut r = p.0.write().unwrap();
        for i in 0..(KEPT as i64 + 50) {
            r.take(i * 100, at(i as u64 * 10, 0));
        }
        assert!(r.series["idle"].rates.is_empty());
        assert_eq!(r.series["a"].rates.len(), KEPT);
        // A long gap fills what is kept, not the whole of it.
        let bytes = at(999_999, 0);
        r.take(i64::from(u32::MAX), bytes);
        assert!(r.series["a"].rates.len() <= KEPT);
    }
}
