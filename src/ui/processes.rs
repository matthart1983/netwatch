use std::collections::HashMap;

use crate::app::App;
use crate::collectors::connections::{Connection, UNATTRIBUTED};
use crate::collectors::process_bandwidth::ProcessBandwidth;
use crate::diagnose::detectors::SocketVerdict;
use crate::sort::{apply_direction, cmp_case_insensitive, cmp_f64, SortColumn, TabSortState};
use crate::ui::text::truncate_end as truncate;
use crate::ui::widgets;
use ratatui::{prelude::*, widgets::Paragraph};

pub const COLUMNS: &[SortColumn] = &[
    SortColumn { name: "Process" },
    SortColumn { name: "PID" },
    SortColumn { name: "Conns" },
    SortColumn { name: "Rx Rate" },
    SortColumn { name: "Tx Rate" },
    SortColumn { name: "Total Rate" },
    SortColumn { name: "Rx Total" },
    SortColumn { name: "Tx Total" },
    SortColumn { name: "RTT" },
    SortColumn { name: "CPU%" },
];

pub const DEFAULT_SORT: TabSortState = TabSortState {
    column: 5, // Total Rate desc
    ascending: false,
};

pub fn sort(procs: &mut [ProcessBandwidth], column: usize, ascending: bool) {
    procs.sort_by(|a, b| compare(a, b, column, ascending));
}

fn compare(
    a: &ProcessBandwidth,
    b: &ProcessBandwidth,
    column: usize,
    ascending: bool,
) -> std::cmp::Ordering {
    let col_name = COLUMNS.get(column).map(|c| c.name).unwrap_or("");
    let ord = match col_name {
        "Process" => cmp_case_insensitive(&a.process_name, &b.process_name),
        "PID" => a.pid.cmp(&b.pid),
        "Conns" => a.connection_count.cmp(&b.connection_count),
        "Rx Rate" => cmp_f64(a.rx_rate, b.rx_rate),
        "Tx Rate" => cmp_f64(a.tx_rate, b.tx_rate),
        "Total Rate" => cmp_f64(a.rx_rate + a.tx_rate, b.rx_rate + b.tx_rate),
        "Rx Total" => a.rx_bytes.cmp(&b.rx_bytes),
        "Tx Total" => a.tx_bytes.cmp(&b.tx_bytes),
        "RTT" => cmp_f64(
            a.rtt_ms.unwrap_or(f64::INFINITY),
            b.rtt_ms.unwrap_or(f64::INFINITY),
        ),
        "CPU%" => cmp_f64(a.cpu_percent.unwrap_or(0.0), b.cpu_percent.unwrap_or(0.0)),
        _ => std::cmp::Ordering::Equal,
    };
    // Ties keep one order from tick to tick. An idle machine is all
    // ties — every rate is zero — and the collector's map order under
    // them reshuffled the table once a second with the cursor on a
    // different process each time.
    apply_direction(ord, ascending)
        .then_with(|| cmp_case_insensitive(&a.process_name, &b.process_name))
        .then_with(|| a.pid.cmp(&b.pid))
}

/// What a row stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Program,
    /// One pid of the program above.
    Pid,
    /// Sockets no process claims.
    NoOwner,
    /// The programs that have sockets open and have moved nothing.
    Idle,
}

/// The fold key of the idle row. No program can be called this.
const IDLE: &str = "\0idle";

/// One row of the table: a program, or one of its pids.
///
/// A program with several pids used to take a row for each, so seven copies
/// of one name pushed the next program off the list. They fold under one row
/// that adds them up, and `space` opens it.
pub struct ProcRow {
    /// The figures the row draws. Summed when it stands for several pids, and
    /// `pid` is then the lowest of them.
    pub proc: ProcessBandwidth,
    pids: Vec<Option<u32>>,
    /// The worst verdict on its sockets.
    verdict: Option<SocketVerdict>,
    /// Retransmits the kernel counts on its open connections.
    retransmits: Option<u64>,
    /// `Some` on a row that opens.
    pub collapsed: Option<bool>,
    kind: Kind,
    /// Programs under an idle row.
    names: Vec<String>,
}

impl ProcRow {
    fn one(proc: ProcessBandwidth, extra: &Extra, kind: Kind) -> Self {
        Self {
            pids: vec![proc.pid],
            verdict: extra.verdict,
            retransmits: extra.retransmits,
            proc,
            collapsed: None,
            kind,
            names: Vec::new(),
        }
    }

    fn owns(&self, c: &Connection) -> bool {
        self.pids.contains(&c.pid)
            && crate::collectors::connections::process_label(c.process_name.as_deref(), c.pid)
                == self.proc.process_name
    }

    fn pid_cell(&self) -> String {
        match (self.pids.len(), self.proc.pid) {
            (n, _) if n > 1 => format!("{n} pids"),
            (_, Some(pid)) => pid.to_string(),
            (_, None) => String::new(),
        }
    }

    fn label(&self) -> &str {
        match self.kind {
            Kind::NoOwner => "no owner",
            Kind::Idle => "idle",
            Kind::Program | Kind::Pid => &self.proc.process_name,
        }
    }

    /// How far up its sockets put it.
    fn concern(&self) -> u8 {
        self.verdict
            .filter(|v| widgets::needs_attention(*v))
            .map_or(0, widgets::socket_verdict_concern)
    }

    fn moved_nothing(&self) -> bool {
        self.proc.rx_bytes + self.proc.tx_bytes == 0 && self.proc.rx_rate + self.proc.tx_rate == 0.0
    }
}

/// What is known of one process beside its bandwidth.
#[derive(Default, Clone)]
struct Extra {
    verdict: Option<SocketVerdict>,
    retransmits: Option<u64>,
    rtt_ms: Option<f64>,
}

type Extras = HashMap<(String, Option<u32>), Extra>;

fn sum_of(pids: &[ProcessBandwidth]) -> ProcessBandwidth {
    let first = &pids[0];
    ProcessBandwidth {
        process_name: first.process_name.clone(),
        pid: pids.iter().filter_map(|p| p.pid).min(),
        rx_bytes: pids.iter().map(|p| p.rx_bytes).sum(),
        tx_bytes: pids.iter().map(|p| p.tx_bytes).sum(),
        rx_rate: pids.iter().map(|p| p.rx_rate).sum(),
        tx_rate: pids.iter().map(|p| p.tx_rate).sum(),
        connection_count: pids.iter().map(|p| p.connection_count).sum(),
        rtt_ms: pids.iter().filter_map(|p| p.rtt_ms).min_by(f64::total_cmp),
        cpu_percent: pids
            .iter()
            .filter_map(|p| p.cpu_percent)
            .reduce(|a, b| a + b),
    }
}

/// The table's rows, in the order drawn. The renderer, the mouse and the keys
/// all read this one list.
pub fn rows(app: &App) -> Vec<ProcRow> {
    let conns = app.connection_collector.connections();
    let verdicts = app.diagnose.sampler.socket_verdicts(&conns);
    let mut extras: Extras = app
        .caches
        .proc_tcp
        .iter()
        .map(|(key, tcp)| {
            (
                key.clone(),
                Extra {
                    verdict: None,
                    retransmits: tcp.rtt_ms.map(|_| tcp.retransmits),
                    rtt_ms: tcp.rtt_ms,
                },
            )
        })
        .collect();
    for c in conns.iter() {
        let Some(v) = verdicts.for_row(c) else {
            continue;
        };
        let name = crate::collectors::connections::process_label(c.process_name.as_deref(), c.pid);
        let at = &mut extras.entry((name, c.pid)).or_default().verdict;
        *at = Some(at.map_or(v, |was| worse(was, v)));
    }
    build_rows(
        app.process_bandwidth.ranked(),
        &extras,
        app.ui
            .sort_states
            .get(&crate::app::Tab::Processes)
            .copied()
            .unwrap_or(DEFAULT_SORT),
        &app.ui.process_collapsed,
    )
}

/// The program under the cursor, for `↵` to list its connections.
pub fn selected_program(app: &App) -> Option<String> {
    let rows = rows(app);
    let at = app.ui.scroll.process_scroll.min(rows.len().checked_sub(1)?);
    let row = &rows[at];
    matches!(row.kind, Kind::Program | Kind::Pid).then(|| row.proc.process_name.clone())
}

fn worse(a: SocketVerdict, b: SocketVerdict) -> SocketVerdict {
    // `app-limited` says more than `ok`, and the two rank the same.
    let rank = |v| (widgets::socket_verdict_concern(v), v != SocketVerdict::Ok);
    if rank(b) > rank(a) {
        b
    } else {
        a
    }
}

fn build_rows(
    ranked: &[ProcessBandwidth],
    extras: &Extras,
    order: TabSortState,
    fold: &crate::ui::tree::FoldState,
) -> Vec<ProcRow> {
    let none = Extra::default();
    let extra = |p: &ProcessBandwidth| {
        extras
            .get(&(p.process_name.clone(), p.pid))
            .unwrap_or(&none)
    };
    // The kernel's round trip is of now, and there without capture. The
    // handshake's is from when the connection opened.
    let ranked: Vec<ProcessBandwidth> = ranked
        .iter()
        .map(|p| ProcessBandwidth {
            rtt_ms: extra(p).rtt_ms.or(p.rtt_ms),
            ..p.clone()
        })
        .collect();
    // An order the reader picked is kept as picked. Only the one the tab
    // opens on puts trouble first.
    let pinned = order == DEFAULT_SORT;
    let cmp = |a: &ProcRow, b: &ProcRow| {
        let pin = if pinned {
            b.concern().cmp(&a.concern())
        } else {
            std::cmp::Ordering::Equal
        };
        pin.then_with(|| compare(&a.proc, &b.proc, order.column, order.ascending))
    };

    let mut programs: Vec<(ProcRow, Vec<ProcRow>)> =
        crate::ui::tree::group_by_str(ranked.iter(), |p| p.process_name.as_str())
            .into_iter()
            .map(|(name, pids)| {
                if let [only] = pids[..] {
                    let kind = if name == UNATTRIBUTED {
                        Kind::NoOwner
                    } else {
                        Kind::Program
                    };
                    return (ProcRow::one(only.clone(), extra(only), kind), vec![]);
                }
                let pids: Vec<ProcessBandwidth> = pids.into_iter().cloned().collect();
                let head = ProcRow {
                    proc: sum_of(&pids),
                    pids: pids.iter().map(|p| p.pid).collect(),
                    verdict: pids.iter().filter_map(|p| extra(p).verdict).reduce(worse),
                    retransmits: pids
                        .iter()
                        .filter_map(|p| extra(p).retransmits)
                        .reduce(|a, b| a + b),
                    collapsed: Some(fold.is_collapsed(name)),
                    kind: Kind::Program,
                    names: Vec::new(),
                };
                let mut children: Vec<ProcRow> = pids
                    .into_iter()
                    .map(|p| {
                        let extra = extra(&p);
                        ProcRow::one(p, extra, Kind::Pid)
                    })
                    .collect();
                children.sort_by(cmp);
                (head, children)
            })
            .collect();
    programs.sort_by(|a, b| cmp(&a.0, &b.0));

    // What nobody would look for goes last. Only under the opening order, and
    // only once something has moved: without capture every program is at zero.
    let mut idle = Vec::new();
    let mut no_owner = Vec::new();
    if pinned && programs.iter().any(|(head, _)| !head.moved_nothing()) {
        let quiet = |p: &(ProcRow, _)| p.0.moved_nothing() && p.0.concern() == 0;
        let (last, busy): (Vec<_>, Vec<_>) = programs.into_iter().partition(quiet);
        programs = busy;
        (no_owner, idle) = last
            .into_iter()
            .partition(|(head, _)| head.kind == Kind::NoOwner);
        if idle.len() < 2 {
            programs.append(&mut idle);
        }
    } else if pinned {
        (no_owner, programs) = programs
            .into_iter()
            .partition(|(head, _)| head.kind == Kind::NoOwner && head.moved_nothing());
    }
    programs.append(&mut no_owner);

    let flat = |list: Vec<(ProcRow, Vec<ProcRow>)>| {
        list.into_iter().flat_map(|(head, children)| {
            let open = head.collapsed == Some(false);
            std::iter::once(head).chain(children.into_iter().filter(move |_| open))
        })
    };
    let mut out: Vec<ProcRow> = flat(programs).collect();
    if !idle.is_empty() {
        let heads: Vec<ProcessBandwidth> = idle.iter().map(|(h, _)| h.proc.clone()).collect();
        let collapsed = fold.is_collapsed(IDLE);
        out.push(ProcRow {
            proc: ProcessBandwidth {
                process_name: IDLE.into(),
                pid: None,
                rtt_ms: None,
                ..sum_of(&heads)
            },
            pids: Vec::new(),
            verdict: None,
            retransmits: None,
            collapsed: Some(collapsed),
            kind: Kind::Idle,
            names: heads.into_iter().map(|p| p.process_name).collect(),
        });
        if !collapsed {
            out.extend(flat(idle));
        }
    }
    out
}

/// First row drawn, so the cursor stays on screen.
pub fn window_top(selected: usize, total: usize, visible: usize) -> usize {
    if selected < visible {
        0
    } else {
        selected
            .saturating_sub(visible / 2)
            .min(total.saturating_sub(visible))
    }
}

/// Rows the detail panel takes when the table can spare them, and the fewest
/// it is drawn in.
const DETAIL_ROWS: u16 = 19;
const DETAIL_MIN_ROWS: u16 = 9;

/// Header, table, detail, footer. The table is as tall as its rows: ten
/// programs used to sit in a twenty-row box above a graph three rows high.
fn layout_chunks(area: Rect, rows: usize) -> [Rect; 4] {
    let (header, rest) = widgets::take_top(area, widgets::ATTRIBUTION_HEADER_ROWS);
    let (body, footer) = widgets::take_top(rest, rest.height.saturating_sub(3));
    let wanted = u16::try_from(rows.max(1))
        .unwrap_or(u16::MAX)
        .saturating_add(3);
    // Half and half when both want more than there is.
    let detail = if body.height < DETAIL_MIN_ROWS + 6 {
        0
    } else {
        (body.height / 2).clamp(DETAIL_MIN_ROWS, DETAIL_ROWS)
    };
    let table = if detail == 0 {
        body.height
    } else {
        wanted.clamp(6, body.height - detail)
    };
    let (table, detail) = widgets::take_top(body, table);
    [header, table, detail, footer]
}

pub fn table_inner_area(area: Rect, rows: usize) -> Rect {
    let [_, table, ..] = layout_chunks(area, rows);
    Rect::new(
        table.x + 1,
        table.y + 1,
        table.width.saturating_sub(2),
        table.height.saturating_sub(2),
    )
}

pub fn render(f: &mut Frame, app: &App, area: Rect) {
    let rows = rows(app);
    let [header, table, detail, footer] = layout_chunks(area, rows.len());
    widgets::render_attribution_header(f, app, header, vec![]);
    let no_rates = rates_unavailable(app, &rows);
    render_process_table(f, app, &rows, no_rates, table);
    let selected = rows.get(
        app.ui
            .scroll
            .process_scroll
            .min(rows.len().saturating_sub(1)),
    );
    if detail.height > 0 {
        // A graph needs the width; the words do not.
        if detail.width >= 110 {
            let cols =
                Layout::horizontal([Constraint::Length(56), Constraint::Min(0)]).split(detail);
            render_detail(f, app, selected, no_rates, cols[0]);
            render_graphs(f, app, selected, no_rates, cols[1]);
        } else {
            render_detail(f, app, selected, no_rates, detail);
        }
    }
    render_footer(f, app, &rows, footer);
}

// ── Table ───────────────────────────────────────────────────

/// One column of the process table: the header and every row are cut from
/// this, so they cannot disagree about where a column starts.
struct Col {
    header: &'static str,
    width: usize,
    right: bool,
    /// Per-process rates and totals come from captured packets.
    needs_capture: bool,
}

impl Col {
    /// `text` in this column, with the column's one-space gutter.
    fn cell(&self, text: &str) -> String {
        let text = truncate(text, self.width);
        let pad = self.width.saturating_sub(crate::ui::text::width(&text));
        if self.right {
            format!("{}{text} ", " ".repeat(pad))
        } else {
            format!("{text}{} ", " ".repeat(pad))
        }
    }
}

const fn col(header: &'static str, width: usize, right: bool, needs_capture: bool) -> Col {
    Col {
        header,
        width,
        right,
        needs_capture,
    }
}

const COLS: [Col; 10] = [
    col("process", 18, false, false),
    // `pid_max` on a 64-bit kernel is 4194304: seven digits.
    col("pid", 8, true, false),
    col("conns", 6, true, false),
    col("rx/s", 10, true, true),
    col("tx/s", 10, true, true),
    col("total", 9, true, true),
    col("rtt", 7, true, false),
    col("retr", 6, true, false),
    col("cpu", 7, true, false),
    // One column in, so it does not run into the figure before it.
    col(" verdict", 17, false, false),
];

/// Columns a row's own figures take, chevron included.
fn row_width(keep: &[bool; COLS.len()]) -> usize {
    2 + COLS
        .iter()
        .zip(keep)
        .filter(|(_, k)| **k)
        .map(|(c, _)| c.width + 1)
        .sum::<usize>()
}

/// The narrowest and widest the graph at the end of a row is drawn.
const SPARK: std::ops::RangeFrom<usize> = 12..;
/// What the graph covers.
const SPARK_SECS: u64 = 60;

/// True when capture is off and no process has a rate or a total: the columns
/// that need packets would be `–` on every row, so the table leaves them out
/// and its title says why.
fn rates_unavailable(app: &App, rows: &[ProcRow]) -> bool {
    widgets::capture_failure(app).is_some() && rows.iter().all(ProcRow::moved_nothing)
}

/// Which of [`COLS`] a table `width` columns wide draws: without the capture
/// columns when nothing can fill them, then without the least-read ones until
/// the row fits.
fn visible_cols(no_rates: bool, width: usize) -> [bool; COLS.len()] {
    let mut keep = COLS.map(|c| !no_rates || !c.needs_capture);
    // total, retr, verdict, rtt.
    for drop in [5usize, 7, 9, 6] {
        if row_width(&keep) <= width {
            break;
        }
        keep[drop] = false;
    }
    keep
}

fn render_process_table(f: &mut Frame, app: &App, rows: &[ProcRow], no_rates: bool, area: Rect) {
    let t = &app.theme;
    let programs = rows.iter().filter(|r| r.kind == Kind::Program).count()
        + rows
            .iter()
            .filter(|r| r.kind == Kind::Idle && r.collapsed == Some(true))
            .map(|r| r.names.len())
            .sum::<usize>();
    let sort = app
        .ui
        .sort_states
        .get(&crate::app::Tab::Processes)
        .copied()
        .unwrap_or(DEFAULT_SORT);
    let order = match COLUMNS.get(sort.column).map(|c| c.name) {
        Some("Total Rate") => "traffic".to_string(),
        Some(name) => name.to_lowercase(),
        None => String::new(),
    };
    let order = format!(
        "sorted by {order}{}",
        if sort.ascending { ", lowest first" } else { "" }
    );
    let inner = widgets::Panel::new("processes")
        .meta(if no_rates {
            format!("{programs} using the network · rates need capture · {order}")
        } else {
            format!("{programs} using the network · {order}")
        })
        .fit(area.width)
        .render(f, t, area);
    if inner.height < 2 {
        return;
    }
    let line = |y| Rect::new(inner.x + 1, y, inner.width.saturating_sub(2), 1);
    let width = usize::from(inner.width.saturating_sub(2));
    let keep = visible_cols(no_rates, width);
    let spare = width.saturating_sub(row_width(&keep));
    let spark = (!no_rates && spare >= SPARK.start).then_some(spare);

    let mut header: String = std::iter::once("  ".to_string())
        .chain(
            COLS.iter()
                .zip(keep)
                .filter(|&(_, k)| k)
                .map(|(c, _)| c.cell(c.header)),
        )
        .collect();
    if spark.is_some() {
        header.push_str(&widgets::last(spark_span(app).at(app.graph_now())));
    }
    f.render_widget(
        Paragraph::new(header).style(Style::default().fg(t.text_muted)),
        line(inner.y),
    );

    let visible = inner.height.saturating_sub(1) as usize;
    let selected = app
        .ui
        .scroll
        .process_scroll
        .min(rows.len().saturating_sub(1));
    let window_top = window_top(selected, rows.len(), visible);
    for (i, row) in rows.iter().enumerate().skip(window_top).take(visible) {
        let at = line(inner.y + 1 + (i - window_top) as u16);
        render_process_row(f, app, at, row, i == selected, keep);
        if let Some(spark) = spark.filter(|_| row.kind != Kind::Idle) {
            let plot = Rect::new(at.x + row_width(&keep) as u16, at.y, spark as u16, 1);
            let both = add_series(
                history(row, &app.caches.top_proc_rx_history),
                &history(row, &app.caches.top_proc_tx_history),
            );
            render_spark(f, app, plot, app.tick_signal(both));
        }
    }

    if rows.is_empty() {
        f.render_widget(
            Paragraph::new("  No process has a connection open")
                .style(Style::default().fg(t.text_muted)),
            line(inner.y + 1),
        );
    }
}

type Histories = HashMap<(String, Option<u32>), std::collections::VecDeque<u64>>;

/// Two series lined up at their newest sample: a pid that started later has
/// the shorter one.
pub(super) fn add_series(mut sum: Vec<u64>, more: &[u64]) -> Vec<u64> {
    if more.len() > sum.len() {
        sum.splice(0..0, std::iter::repeat_n(0, more.len() - sum.len()));
    }
    for (total, v) in sum.iter_mut().rev().zip(more.iter().rev()) {
        *total += v;
    }
    sum
}

fn history(row: &ProcRow, map: &Histories) -> Vec<u64> {
    row.pids
        .iter()
        .filter_map(|pid| map.get(&(row.proc.process_name.clone(), *pid)))
        .fold(Vec::new(), |sum, h| {
            add_series(sum, &h.iter().copied().collect::<Vec<_>>())
        })
}

/// The shortest round trip of its pids at each dump, in microseconds.
fn rtt_history(row: &ProcRow, app: &App) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    for pid in &row.pids {
        let Some(tcp) = app
            .caches
            .proc_tcp
            .get(&(row.proc.process_name.clone(), *pid))
        else {
            continue;
        };
        let h = &tcp.rtt_history;
        if h.len() > out.len() {
            out.splice(0..0, std::iter::repeat_n(0, h.len() - out.len()));
        }
        for (best, v) in out.iter_mut().rev().zip(h.iter().rev()) {
            *best = [*best, *v]
                .into_iter()
                .filter(|v| *v > 0)
                .min()
                .unwrap_or(0);
        }
    }
    out
}

/// When the first of what [`render_graphs`] draws of a program was measured.
fn known_since(row: &ProcRow, app: &App, no_rates: bool) -> Option<std::time::Instant> {
    let timed = row.pids.iter().filter_map(|pid| {
        let key = (row.proc.process_name.clone(), *pid);
        app.caches.proc_tcp.get(&key)?.since
    });
    let rates = [
        &app.caches.top_proc_rx_history,
        &app.caches.top_proc_tx_history,
    ]
    .into_iter()
    .filter(|_| !no_rates)
    .map(|map| history(row, map).len() as u32)
    .filter(|n| *n > 0)
    .filter_map(|n| {
        app.graph_tick()
            .checked_sub(app.refresh_interval() * (n - 1))
    });
    timed.chain(rates).min()
}

fn spark_span(app: &App) -> crate::graph::Stretch {
    app.graph_span(std::time::Duration::from_secs(SPARK_SECS))
}

/// The last minute, drawn in a table row.
pub(super) fn render_spark(f: &mut Frame, app: &App, area: Rect, signal: crate::graph::Signal) {
    let slots = usize::from(area.width) * crate::graph::samples_per_column(app.graph_style);
    let trace = crate::graph::Trace::single(app.graph_now(), spark_span(app), slots, signal, |v| {
        crate::graph::settled(v.iter().copied().max().unwrap_or(0))
    });
    // A row of zeros is a line that says less than nothing.
    if trace.ceilings()[0] == 0 {
        return;
    }
    crate::graph::show_trace(
        f.buffer_mut(),
        area,
        &trace,
        0,
        app.graph_style,
        app.theme.neutral(),
        app.graph_opts(),
    );
}

fn render_process_row(
    f: &mut Frame,
    app: &App,
    area: Rect,
    row: &ProcRow,
    is_selected: bool,
    keep: [bool; COLS.len()],
) {
    let t = &app.theme;
    let proc = &row.proc;
    // Muted text on the selected row would be invisible in the `terminal`
    // theme, where muted text and the selection ground are both ANSI 8: the
    // cursor on an idle process was a blank grey band.
    let (secondary, muted) = if is_selected {
        (t.text_primary, t.text_primary)
    } else {
        (t.text_secondary, t.text_muted)
    };
    let folded = matches!(row.kind, Kind::NoOwner | Kind::Idle);
    let mut spans = vec![Span::styled(
        // The chevron stays under the cursor, as in Connections: it says
        // whether the row is open.
        match row.collapsed {
            Some(true) => "▶ ",
            Some(false) => "▼ ",
            None if is_selected => "▸ ",
            None => "  ",
        },
        Style::default().fg(if row.kind == Kind::Idle {
            muted
        } else {
            t.brand
        }),
    )];

    let quiet = |text: String| (text, muted);
    let figure = |v: f64, text: String, color| if v > 0.0 { (text, color) } else { quiet(text) };
    let total = proc.rx_bytes + proc.tx_bytes;
    // In `COLS` order. A figure that is zero or unmeasured is muted; a round
    // trip is not judged, since what is long depends on where it goes.
    let cells: [(String, Color); COLS.len()] = [
        match row.kind {
            // The row above has the name.
            Kind::Pid => quiet(String::new()),
            Kind::Program => (proc.process_name.clone(), t.text_primary),
            Kind::NoOwner | Kind::Idle => quiet(row.label().to_string()),
        },
        (row.pid_cell(), secondary),
        (proc.connection_count.to_string(), secondary),
        figure(
            proc.rx_rate,
            widgets::format_bytes_rate(proc.rx_rate),
            t.rx_rate,
        ),
        figure(
            proc.tx_rate,
            widgets::format_bytes_rate(proc.tx_rate),
            t.tx_rate,
        ),
        figure(
            total as f64,
            widgets::format_bytes_total(total),
            t.text_primary,
        ),
        match proc.rtt_ms {
            Some(rtt) if rtt < 10.0 => (format!("{rtt:.1}ms"), secondary),
            Some(rtt) => (format!("{rtt:.0}ms"), secondary),
            None => quiet(widgets::NO_VALUE.into()),
        },
        match row.retransmits {
            Some(0) => quiet("0".into()),
            Some(n) => (n.to_string(), t.text_primary),
            None => quiet(widgets::NO_VALUE.into()),
        },
        match proc.cpu_percent {
            Some(cpu) if cpu > 0.0 => (format!("{cpu:.1}%"), t.text_primary),
            Some(cpu) => quiet(format!("{cpu:.1}%")),
            None => quiet(widgets::NO_VALUE.into()),
        },
        match row.verdict {
            Some(v) if widgets::needs_attention(v) => (
                format!(" {}", v.label()),
                widgets::socket_verdict_chip(t, v)
                    .style
                    .fg
                    .unwrap_or(t.status_warn),
            ),
            Some(v) => quiet(format!(" {}", v.label())),
            None => quiet(format!(" {}", widgets::NO_VALUE)),
        },
    ];
    if folded && row.moved_nothing() {
        // The figures are all zero: what they are says more.
        for (i, (text, color)) in cells.into_iter().enumerate().take(3) {
            spans.push(Span::styled(
                COLS[i].cell(&text),
                Style::default().fg(color),
            ));
        }
        let used: usize = 2 + COLS[..3].iter().map(|c| c.width + 1).sum::<usize>();
        let what = match row.kind {
            Kind::Idle => row.names.join(", "),
            _ => "no process claims them; most are closing".to_string(),
        };
        spans.push(Span::styled(
            truncate(
                &format!("  {what}"),
                usize::from(area.width).saturating_sub(used),
            )
            .to_string(),
            Style::default().fg(muted),
        ));
    } else {
        spans.extend(
            COLS.iter()
                .zip(cells)
                .zip(keep)
                .enumerate()
                .filter(|&(_, (_, k))| k)
                .map(|(i, ((c, (text, color)), _))| {
                    let style = Style::default().fg(color);
                    // The name is the row's handle, bold as a group's is in
                    // Connections.
                    let bold = i == 0 && row.kind == Kind::Program;
                    Span::styled(c.cell(&text), if bold { style.bold() } else { style })
                }),
        );
    }
    let bg = if is_selected {
        Style::default().bg(t.selection_bg)
    } else {
        Style::default()
    };
    f.render_widget(Paragraph::new(Line::from(spans)).style(bg), area);
}

// ── Detail ──────────────────────────────────────────────────

/// `60 estab, 3 time-wait`, the most first.
fn socket_words(states: &[String]) -> String {
    let mut counts: std::collections::BTreeMap<&str, usize> = Default::default();
    for s in states {
        *counts.entry(s).or_default() += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    counts
        .iter()
        .map(|(state, n)| format!("{n} {state}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A remote and what goes to it.
struct Remote {
    host: String,
    rate: f64,
    conns: u32,
}

/// Where the process's connections go, most traffic first, or most
/// connections when nothing is measured.
fn remotes(row: &ProcRow, conns: &[Connection]) -> Vec<Remote> {
    let mut per_host: HashMap<&str, (f64, u32)> = HashMap::new();
    for c in conns.iter().filter(|c| row.owns(c)) {
        // A wildcard is where a listener waits, not a remote it talks to.
        let Some(host) = crate::app::addr_parts(&c.remote_addr).0.filter(|h| {
            !h.is_empty()
                && *h != "*"
                && !h
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_unspecified())
        }) else {
            continue;
        };
        let at = per_host.entry(host).or_default();
        at.0 += c.rx_rate.unwrap_or(0.0) + c.tx_rate.unwrap_or(0.0);
        at.1 += 1;
    }
    let mut out: Vec<Remote> = per_host
        .into_iter()
        .map(|(host, (rate, conns))| Remote {
            host: host.to_string(),
            rate,
            conns,
        })
        .collect();
    out.sort_by(|a, b| {
        b.rate
            .total_cmp(&a.rate)
            .then_with(|| b.conns.cmp(&a.conns))
            .then_with(|| a.host.cmp(&b.host))
    });
    out
}

fn render_detail(f: &mut Frame, app: &App, row: Option<&ProcRow>, no_rates: bool, area: Rect) {
    let t = &app.theme;
    let mut panel = widgets::Panel::new(
        truncate(
            row.map_or("detail", ProcRow::label),
            usize::from(area.width / 2),
        )
        .to_string(),
    );
    if let Some(row) = row.filter(|r| r.proc.pid.is_some()) {
        panel = panel.meta(match row.pids.len() {
            1 => format!("pid {}", row.pid_cell()),
            _ => row.pid_cell(),
        });
    }
    let inner = panel.fit(area.width).render(f, t, area);
    let inner = inner.inner(Margin::new(1, 0));
    let Some(row) = row else { return };
    let muted = Style::default().fg(t.text_muted);
    let width = usize::from(inner.width);
    let kv = |k: &str, v: String| {
        Line::from(vec![
            Span::styled(format!("{k:<11}"), muted),
            Span::styled(
                truncate(&v, width.saturating_sub(11)).to_string(),
                Style::default().fg(t.text_primary),
            ),
        ])
    };

    if row.kind == Kind::Idle {
        let mut lines = vec![
            Line::styled("They have sockets open and have moved nothing", muted),
            Line::styled("since netwatch started.", muted),
            Line::default(),
        ];
        lines.extend(
            row.names
                .iter()
                .map(|n| Line::styled(n.clone(), Style::default().fg(t.text_primary))),
        );
        f.render_widget(Paragraph::new(lines), inner);
        return;
    }

    let conns = app.connection_collector.connections();
    let states: Vec<String> = conns
        .iter()
        .filter(|c| row.owns(c))
        .map(|c| match c.state.as_str() {
            "" | "UNCONN" => "udp".to_string(),
            s => widgets::state_label(s),
        })
        .collect();
    let remotes = remotes(row, &conns);
    drop(conns);

    let mut lines = Vec::new();
    if let Some(facts) = row.proc.pid.and_then(|p| app.process_bandwidth.facts(p)) {
        let now = std::time::SystemTime::now();
        lines.push(kv("command", facts.command));
        lines.push(kv("user", facts.user));
        lines.push(kv("started", started(facts.started, now)));
        if let Some((name, pid)) = facts.parent {
            lines.push(kv("parent", format!("{name} {pid}")));
        }
    } else if row.kind == Kind::NoOwner {
        lines.push(Line::styled(
            "A closing socket has no process any more. For",
            muted,
        ));
        lines.push(Line::styled(
            "others, netwatch may lack the permission to look.",
            muted,
        ));
    }
    // A blank only where there is room to spare one.
    let roomy = inner.height >= 15;
    if roomy {
        lines.push(Line::default());
    }
    if !no_rates {
        lines.push(kv("sent", widgets::format_bytes_total(row.proc.tx_bytes)));
        lines.push(kv(
            "received",
            widgets::format_bytes_total(row.proc.rx_bytes),
        ));
    }
    lines.push(kv("sockets", socket_words(&states)));
    if row.kind != Kind::NoOwner {
        lines.push(kv(
            "policy",
            crate::ui::egress::standing(app, &row.proc.process_name),
        ));
    }
    if roomy {
        lines.push(Line::default());
    }

    let room = usize::from(inner.height).saturating_sub(lines.len());
    if room >= 2 && !remotes.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("destinations", muted),
            Span::styled(
                format!(
                    "{:>1$}",
                    if no_rates { "connections" } else { "now" },
                    width.saturating_sub(12)
                ),
                muted,
            ),
        ]));
        let rows = room - 1;
        let shown = if remotes.len() <= rows {
            remotes.len()
        } else {
            rows - 1
        };
        let weight = |r: &Remote| {
            if no_rates {
                f64::from(r.conns)
            } else {
                r.rate
            }
        };
        let most = remotes.first().map_or(0.0, weight);
        // Name, bar, figure.
        let bar_w = 8;
        let name_w = width.saturating_sub(bar_w + 12);
        for r in &remotes[..shown] {
            let name = app
                .packet_collector
                .dns_cache
                .lookup(&r.host)
                .unwrap_or_else(|| r.host.clone());
            let name = truncate(&name, name_w).to_string();
            let pad = name_w.saturating_sub(crate::ui::text::width(&name));
            let filled = if most > 0.0 {
                (weight(r) / most * bar_w as f64).round() as usize
            } else {
                0
            };
            let value = if no_rates {
                r.conns.to_string()
            } else {
                widgets::format_bytes_rate(r.rate)
            };
            lines.push(Line::from(vec![
                Span::styled(name, Style::default().fg(t.text_secondary)),
                Span::raw(" ".repeat(pad + 1)),
                Span::styled("■".repeat(filled), Style::default().fg(t.neutral())),
                Span::styled("·".repeat(bar_w - filled), Style::default().fg(t.border)),
                Span::styled(format!("{value:>11}"), Style::default().fg(t.text_primary)),
            ]));
        }
        if shown < remotes.len() {
            lines.push(Line::styled(
                format!("{} more", remotes.len() - shown),
                muted,
            ));
        }
    }
    f.render_widget(Paragraph::new(lines), inner);
}

// ── Graphs ──────────────────────────────────────────────────

/// What the graphs cover.
const GRAPH_SECS: u64 = 300;
/// Columns for a graph's name at the left, and its reading at the right.
const GRAPH_LABEL: u16 = 10;
const GRAPH_VALUE: u16 = 12;

/// A scale a lone slow answer cannot set, with a little room over one that
/// holds steady: it would be a solid block, and with much more the top of the
/// panel is blank.
fn rtt_ceiling(shown: &[u64]) -> u64 {
    let mut timed: Vec<u64> = shown.iter().copied().filter(|v| *v > 0).collect();
    timed.sort_unstable();
    let Some(last) = timed.len().checked_sub(1) else {
        return 1;
    };
    let median = timed[timed.len() / 2];
    timed[last * 98 / 100].max(median + median / 10)
}

/// The selected program's rates and round trip on one axis.
fn render_graphs(f: &mut Frame, app: &App, row: Option<&ProcRow>, no_rates: bool, area: Rect) {
    let t = &app.theme;
    let muted = Style::default().fg(t.text_muted);
    let full = if app.user_config.graph_motion {
        std::time::Duration::from_secs(GRAPH_SECS)
    } else {
        // A sample a column, or half of one.
        let slots =
            area.width.saturating_sub(4) * crate::graph::samples_per_column(app.graph_style) as u16;
        app.refresh_interval() * u32::from(slots.max(1))
    };
    let from = row.and_then(|row| known_since(row, app, no_rates));
    let span = app.graph_span_since(from.unwrap_or(app.graph_now()), full);
    let window = span.at(app.graph_now());
    let inner = widgets::Panel::new(if no_rates {
        "round trip"
    } else {
        "rate and round trip"
    })
    .meta(widgets::last(window))
    .fit(area.width)
    .render(f, t, area)
    .inner(Margin::new(1, 0));
    let Some(row) = row.filter(|r| r.kind != Kind::Idle) else {
        return;
    };
    if inner.height < 3 || inner.width < GRAPH_LABEL + GRAPH_VALUE + 10 {
        return;
    }
    let tick = app.user_config.refresh_rate_ms.max(1);
    let mut tracks: Vec<(&str, Vec<u64>, u64, String, Color)> = Vec::new();
    if !no_rates {
        for (name, map, rate, color) in [
            (
                "received",
                &app.caches.top_proc_rx_history,
                row.proc.rx_rate,
                t.rx_rate,
            ),
            (
                "sent",
                &app.caches.top_proc_tx_history,
                row.proc.tx_rate,
                t.tx_rate,
            ),
        ] {
            tracks.push((
                name,
                history(row, map),
                tick,
                widgets::format_bytes_rate(rate),
                color,
            ));
        }
    }
    let rtt = rtt_history(row, app);
    if !rtt.is_empty() {
        let now = match row.proc.rtt_ms {
            Some(ms) if ms < 10.0 => format!("{ms:.1} ms"),
            Some(ms) => format!("{ms:.0} ms"),
            None => widgets::NO_VALUE.into(),
        };
        tracks.push((
            "round trip",
            rtt,
            tick * crate::app::HEALTH_PROBE_TICKS as u64,
            now,
            t.neutral(),
        ));
    }
    if tracks.is_empty() {
        f.render_widget(
            Paragraph::new("No TCP connection to time, and rates need capture.").style(muted),
            inner,
        );
        return;
    }
    let count = tracks.len() as u16;
    // With the rows for it, name and reading sit on a line of their own and
    // the plot has the width of the panel. Otherwise they are beside it.
    let above = u16::from((inner.height - 1) / count >= 4);
    let (left_w, right_w) = match above {
        1 => (0, 0),
        _ => (GRAPH_LABEL, GRAPH_VALUE),
    };
    let plot_w = inner.width - left_w - right_w;
    let slots = usize::from(plot_w) * crate::graph::samples_per_column(app.graph_style);
    let mut y = inner.y;
    for (i, (name, data, every, value, color)) in tracks.into_iter().enumerate() {
        // An even part of what is left, so that no row goes spare.
        let rows = (inner.bottom() - 1 - y) / (count - i as u16);
        let h = rows.saturating_sub(above);
        if h == 0 {
            break;
        }
        let every = std::time::Duration::from_millis(every);
        let steady = name == "round trip";
        // A round trip is as old as the kernel dump it is from.
        let end = app.caches.proc_tcp_at.filter(|_| steady);
        let signal = crate::graph::Signal::regular(data, end.unwrap_or(app.graph_tick()), every)
            .read_every(app.refresh_interval());
        let plot = Rect::new(inner.x + left_w, y + above, plot_w, h);
        let trace = crate::graph::Trace::single(app.graph_now(), span, slots, signal, move |v| {
            let max = if steady {
                rtt_ceiling(v)
            } else {
                crate::graph::spike_capped_max(v).0
            };
            crate::graph::settled(max.max(1))
        });
        let max = trace.ceilings()[0];
        let clipped = trace.values(0).iter().any(|v| *v > max);
        crate::graph::show_trace(
            f.buffer_mut(),
            plot,
            &trace,
            0,
            app.graph_style,
            color,
            app.graph_opts(),
        );
        f.render_widget(
            Paragraph::new(name).style(muted),
            Rect::new(inner.x, y, GRAPH_LABEL, 1),
        );
        let at_right = |f: &mut Frame, right: u16, y: u16, text: &str, style| {
            f.render_widget(
                Paragraph::new(text)
                    .style(style)
                    .alignment(Alignment::Right),
                Rect::new(right - GRAPH_VALUE, y, GRAPH_VALUE, 1),
            );
        };
        let bold = Style::default().fg(t.text_primary).bold();
        at_right(f, inner.right(), y, &value, bold);
        if clipped && above == 1 {
            at_right(f, inner.right() - GRAPH_VALUE, y, "spike cut", muted);
        } else if clipped && h > 1 {
            at_right(f, inner.right(), y + 1, "spike cut", muted);
        }
        y += rows;
    }
    f.render_widget(
        Paragraph::new(crate::graph::time_axis(plot_w, window.as_secs())).style(muted),
        Rect::new(inner.x + left_w, y.min(inner.bottom() - 1), plot_w, 1),
    );
}

// ── helpers ─────────────────────────────────────────────────

fn render_footer(f: &mut Frame, app: &App, rows: &[ProcRow], area: Rect) {
    let mut hints = Vec::new();
    // Only while a program has pids to fold.
    if rows.iter().any(|r| r.collapsed.is_some()) {
        hints.push(widgets::hint("space", "fold"));
        hints.push(widgets::hint("z", "fold all"));
    }
    hints.extend([
        widgets::hint("s", "sort"),
        widgets::hint("e", "export csv"),
        widgets::hint("↵", "its connections"),
    ]);
    widgets::render_footer(f, app, area, hints);
}

/// `today 16:23, 1h ago`.
fn started(at: std::time::SystemTime, now: std::time::SystemTime) -> String {
    let day = crate::ui::egress::since(at, now);
    if day.ends_with("ago") || day == "just now" {
        return day;
    }
    let secs = now.duration_since(at).map_or(0, |d| d.as_secs());
    let ago = match secs {
        0..=86_399 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    };
    format!("{day}, {ago} ago")
}

#[cfg(test)]
mod tests {
    fn app() -> crate::app::App {
        let mut app =
            crate::app::App::prepare_with_config(crate::config::NetwatchConfig::default());
        app.user_config.graph_fade = false;
        app
    }

    /// The states are counted in the tool's words, the most first.
    #[test]
    fn sockets_are_counted_by_state() {
        let states = ["time-wait", "estab", "estab", "udp"].map(String::from);
        assert_eq!(super::socket_words(&states), "2 estab, 1 time-wait, 1 udp");
        assert_eq!(super::socket_words(&[]), "");
    }

    /// An idle process is still a row to read: its name is primary text, as
    /// a connection's is in the Connections table. Only the unmeasured cell
    /// is muted. The whole row was, so with capture off the table was grey.
    #[test]
    fn an_idle_process_row_is_not_greyed_out() {
        use ratatui::{backend::TestBackend, layout::Rect, Terminal};
        let app = app();
        let mut proc = pb("quiet", 42, 0.0);
        proc.connection_count = 3;
        proc.rtt_ms = None;
        let row = super::ProcRow::one(proc, &super::Extra::default(), super::Kind::Program);
        let mut terminal = Terminal::new(TestBackend::new(120, 1)).unwrap();
        terminal
            .draw(|f| {
                super::render_process_row(
                    f,
                    &app,
                    Rect::new(0, 0, 120, 1),
                    &row,
                    false,
                    [true; super::COLS.len()],
                )
            })
            .unwrap();
        let buf = terminal.backend().buffer().clone();
        let t = &app.theme;
        let fg_at = |needle: &str| {
            let row: String = (0..120).map(|x| buf[(x, 0)].symbol()).collect();
            let byte = row
                .find(needle)
                .unwrap_or_else(|| panic!("{needle} in {row}"));
            let x = row[..byte].chars().count() as u16;
            buf[(x, 0)].fg
        };
        assert_eq!(fg_at("quiet"), t.text_primary);
        assert_eq!(fg_at("42"), t.text_secondary);
        assert_eq!(fg_at(crate::ui::widgets::NO_VALUE), t.text_muted);
    }

    fn pb(name: &str, pid: u32, rate: f64) -> super::ProcessBandwidth {
        super::ProcessBandwidth {
            process_name: name.into(),
            pid: Some(pid),
            rx_bytes: 10,
            tx_bytes: 0,
            rx_rate: rate,
            tx_rate: 0.0,
            connection_count: 2,
            rtt_ms: Some(f64::from(pid)),
            cpu_percent: None,
        }
    }

    fn listed(rows: &[super::ProcRow]) -> Vec<(String, String)> {
        rows.iter()
            .map(|r| (r.proc.process_name.clone(), r.pid_cell()))
            .collect()
    }

    /// Seven `claude` rows are one, which adds them up, and opening it lists
    /// them. A program with one pid has nothing to fold.
    #[test]
    fn a_programs_pids_fold_under_one_row() {
        use crate::ui::tree::FoldState;
        let ranked = [
            pb("curl", 1, 50.0),
            pb("claude", 2, 30.0),
            pb("claude", 3, 40.0),
        ];
        let none = super::Extras::new();
        let build = |fold| super::build_rows(&ranked, &none, super::DEFAULT_SORT, &fold);

        let folded = build(FoldState::new(true));
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(
            listed(&folded),
            [pair("claude", "2 pids"), pair("curl", "1")]
        );
        assert_eq!(folded[0].proc.rx_rate, 70.0);
        assert_eq!(folded[0].proc.connection_count, 4);
        assert_eq!(folded[0].proc.rtt_ms, Some(2.0), "the best, not a sum");
        assert_eq!(folded[1].collapsed, None);

        let open = build(FoldState::new(false));
        assert_eq!(
            listed(&open),
            [
                pair("claude", "2 pids"),
                pair("claude", "3"),
                pair("claude", "2"),
                pair("curl", "1")
            ]
        );
    }

    /// Trouble leads the order the tab opens on. An order the reader picked
    /// is left as picked.
    #[test]
    fn trouble_comes_first_until_the_reader_picks_an_order() {
        use crate::diagnose::detectors::SocketVerdict;
        let ranked = [pb("curl", 1, 50.0), pb("ncat", 2, 1.0)];
        let worst = std::collections::HashMap::from([(
            ("ncat".to_string(), Some(2)),
            super::Extra {
                verdict: Some(SocketVerdict::Bufferbloat),
                ..Default::default()
            },
        )]);
        let fold = crate::ui::tree::FoldState::new(true);
        let first = |order| {
            super::build_rows(&ranked, &worst, order, &fold)[0]
                .proc
                .process_name
                .clone()
        };
        assert_eq!(first(super::DEFAULT_SORT), "ncat");
        let by_rx = crate::sort::TabSortState {
            column: 3,
            ascending: false,
        };
        assert_eq!(first(by_rx), "curl");
    }

    /// What has moved nothing is one row at the end, after the sockets no
    /// process claims. An order the reader picked folds nothing away.
    #[test]
    fn what_has_moved_nothing_is_folded_last() {
        let quiet = |name: &str, pid| super::ProcessBandwidth {
            rx_bytes: 0,
            ..pb(name, pid, 0.0)
        };
        let mut nobody = quiet(super::UNATTRIBUTED, 0);
        nobody.pid = None;
        let ranked = [
            nobody,
            quiet("cups", 7),
            quiet("avahi", 8),
            pb("curl", 1, 50.0),
        ];
        let none = super::Extras::new();
        let build = |ranked: &[_], order, closed| {
            let fold = crate::ui::tree::FoldState::new(closed);
            super::build_rows(ranked, &none, order, &fold)
                .iter()
                .map(|r| r.label().to_string())
                .collect::<Vec<_>>()
        };
        let order = super::DEFAULT_SORT;
        assert_eq!(build(&ranked, order, true), ["curl", "no owner", "idle"]);
        assert_eq!(
            build(&ranked, order, false),
            ["curl", "no owner", "idle", "avahi", "cups"]
        );
        let by_name = crate::sort::TabSortState {
            column: 0,
            ascending: true,
        };
        assert_eq!(
            build(&ranked, by_name, true),
            ["avahi", "cups", "curl", "no owner"]
        );
        // Nothing measured: nothing is known to be idle.
        assert_eq!(
            build(&ranked[..3], order, true),
            ["avahi", "cups", "no owner"]
        );
    }

    /// The kernel times and counts every process's open connections, with or
    /// without capture, and the shortest round trip is the process's.
    #[test]
    fn the_kernels_figures_reach_the_row() {
        use crate::state::ProcTcp;
        let mut app = app();
        let tcp = |ms: f64, retransmits, history: &[u64]| ProcTcp {
            rtt_ms: Some(ms),
            retransmits,
            since: None,
            rtt_history: history.iter().copied().collect(),
        };
        app.caches
            .proc_tcp
            .insert(("claude".into(), Some(2)), tcp(12.0, 3, &[9, 12]));
        app.caches
            .proc_tcp
            .insert(("claude".into(), Some(3)), tcp(8.0, 1, &[8]));
        let extras = app
            .caches
            .proc_tcp
            .iter()
            .map(|(k, v)| {
                let extra = super::Extra {
                    rtt_ms: v.rtt_ms,
                    retransmits: Some(v.retransmits),
                    ..Default::default()
                };
                (k.clone(), extra)
            })
            .collect();
        let ranked = [pb("claude", 2, 1.0), pb("claude", 3, 1.0)];
        let fold = crate::ui::tree::FoldState::new(true);
        let rows = super::build_rows(&ranked, &extras, super::DEFAULT_SORT, &fold);
        assert_eq!(rows[0].proc.rtt_ms, Some(8.0));
        assert_eq!(rows[0].retransmits, Some(4));
        assert_eq!(super::rtt_history(&rows[0], &app), [9, 8]);
    }

    /// Rates over a round trip on one axis, each named and with its reading,
    /// and nothing drawn before the first sample.
    #[test]
    fn the_graphs_share_an_axis() {
        use ratatui::{backend::TestBackend, layout::Rect, Terminal};
        let mut app = app();
        app.session_started_at -= std::time::Duration::from_secs(400);
        let key = ("curl".to_string(), Some(1));
        app.caches
            .top_proc_rx_history
            .insert(key.clone(), vec![1000; 150].into());
        app.caches.proc_tcp.insert(
            key,
            crate::state::ProcTcp {
                rtt_ms: Some(11.0),
                retransmits: 0,
                since: None,
                rtt_history: vec![11_000; 30].into(),
            },
        );
        let mut proc = pb("curl", 1, 1000.0);
        proc.rtt_ms = Some(11.0);
        let row = super::ProcRow::one(proc, &super::Extra::default(), super::Kind::Program);
        // Stepped, its 150 samples have half a column each, up to the right
        // edge. Moving, they fill the width: the graphs start with the program.
        for (motion, starts) in [(false, 11), (true, 0)] {
            app.user_config.graph_motion = motion;
            let mut terminal = Terminal::new(TestBackend::new(100, 15)).unwrap();
            terminal
                .draw(|f| {
                    super::render_graphs(f, &app, Some(&row), false, Rect::new(0, 0, 100, 15))
                })
                .unwrap();
            let buf = terminal.backend().buffer();
            let lines: Vec<String> = (0..15)
                .map(|y| (0..100).map(|x| buf[(x, y)].symbol()).collect())
                .collect();
            assert!(lines[1].contains("received") && lines[1].contains("1 KB/s"));
            assert!(lines[5].contains("sent"));
            assert!(lines[9].contains("round trip") && lines[9].contains("11 ms"));
            assert!(lines[13].contains("-1") && lines[13].contains("now"));
            for y in [3, 11] {
                let plot: String = lines[y].chars().skip(12).take(74).collect();
                let first = plot.chars().position(|c| c != ' ').unwrap();
                assert!(first.abs_diff(starts) <= 1, "{y}: starts at {first}");
            }
        }
    }
}
