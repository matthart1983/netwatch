//! Egress tab — per-process egress profiles and policy drift.
//!
//! Two lists. "To review" is what the policy does not cover, each with the
//! reason; "allowed" is what it does, grouped by process. Under them, the
//! selected destination and the lines that allowing it would add to
//! `egress-policy.toml`. The linter warns, it never blocks, and nothing is
//! written until `↵`.

use crate::app::App;
use crate::collectors::egress::{EgressDest, EgressProfile, ProcessRule, Verdict};
use crate::state::EgressSort;
use crate::ui::text::truncate_end as truncate;
use crate::ui::widgets;
use ratatui::{
    prelude::*,
    widgets::{Block, Borders, Cell, Paragraph, Row, Table},
};
use std::time::SystemTime;

/// A destination paired with its display label and policy verdict.
type ScoredDest<'a> = (&'a str, &'a EgressDest, Verdict);
/// A process and its (filtered, sorted) destinations.
type Group<'a> = (&'a EgressProfile, Vec<ScoredDest<'a>>);

/// One line of the rendered tree.
pub enum EgressRow<'a> {
    /// A process, carrying the rollup of its destinations.
    Process {
        profile: &'a EgressProfile,
        dests: usize,
        bytes_out: u64,
        bytes_in: u64,
        activity: Vec<u64>,
        /// Worst verdict across the process's destinations — what the
        /// operator needs to see without expanding.
        worst: Verdict,
        collapsed: bool,
        /// In the list to review rather than the allowed one.
        review: bool,
    },
    /// A destination beneath the process above it.
    Dest {
        process: &'a str,
        label: &'a str,
        dest: &'a EgressDest,
        verdict: Verdict,
        /// Listed on its own, not under a process row.
        lone: bool,
    },
    /// The programs not heard from since netwatch started.
    Earlier { hidden: usize },
}

impl EgressRow<'_> {
    fn process(&self) -> Option<&str> {
        match self {
            EgressRow::Process { profile, .. } => Some(&profile.process),
            EgressRow::Dest { process, .. } => Some(process),
            EgressRow::Earlier { .. } => None,
        }
    }
}

/// What the policy does not cover, whatever the reason.
fn to_review(v: &Verdict) -> bool {
    matches!(
        v,
        Verdict::Blocked(_) | Verdict::Undeclared | Verdict::Drift | Verdict::NoRule | Verdict::Ech
    )
}

/// The sort modes offered by the shared sort picker, in `EgressSort::ALL`
/// order so a picked index maps straight back to a mode.
///
/// Egress sorts by mode rather than by column — "risk" and "active" are not
/// columns you could click — but it goes through the same picker as every
/// other tab, because `s` meaning "open the sort picker" on four tabs and
/// "silently cycle" on this one was a trap for anyone with muscle memory.
pub const COLUMNS: &[crate::sort::SortColumn] = &[
    crate::sort::SortColumn { name: "Volume" },
    crate::sort::SortColumn { name: "Active" },
    crate::sort::SortColumn { name: "Process" },
    crate::sort::SortColumn { name: "Last seen" },
    crate::sort::SortColumn { name: "Risk" },
];

/// Risk, so a destination the policy did not expect is at the top without
/// being asked for.
pub const DEFAULT_SORT: crate::sort::TabSortState = crate::sort::TabSortState {
    column: 4,
    ascending: false,
};

/// Attention ordering over verdicts — lower is more urgent. Drives both the
/// risk sort and the rollup verdict a collapsed process shows.
///
/// `Blocked` outranks everything: the operator named it explicitly.
/// `Undeclared` outranks `Drift`: drift is declared software reaching
/// somewhere new, whereas an undeclared process is a program the operator
/// never accounted for at all, under a policy that says they accounted for
/// everything. `NoRule` is the same absence without that claim, so it sits
/// below both — worth surfacing, not yet a finding.
fn verdict_rank(v: &Verdict) -> u8 {
    match v {
        Verdict::Blocked(_) => 0,
        Verdict::Undeclared => 1,
        Verdict::Drift => 2,
        Verdict::NoRule => 3,
        Verdict::Asn(_) => 4,
        Verdict::Ech => 5,
        _ => 6,
    }
}

/// When this netwatch run began, on the wall clock profiles are stamped with.
///
/// Profiles persist, so "seen since we started" is what separates the traffic
/// this session is watching from the baseline it inherited. A duration rather
/// than a stored timestamp, because the session's own start is already
/// recorded as an `Instant`.
fn session_start(app: &App) -> SystemTime {
    SystemTime::now()
        .checked_sub(app.session_started_at.elapsed())
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Whether a profile has been seen since this run started.
fn seen_this_session(profile: &EgressProfile, since: SystemTime) -> bool {
    profile.last_seen >= since
}

/// Profiles held back because nothing has been heard from them this session.
pub fn hidden_history_count(app: &App) -> usize {
    if app.ui.egress_show_history {
        return 0;
    }
    let since = session_start(app);
    app.egress_profiler
        .profiles_ref()
        .iter()
        .filter(|p| !seen_this_session(p, since))
        .count()
}

/// Every row the cursor can stand on: the list to review, then the allowed
/// one.
pub fn visible_rows(app: &App) -> Vec<EgressRow<'_>> {
    listed(app).0
}

/// [`visible_rows`], and how many of them are to review.
fn listed(app: &App) -> (Vec<EgressRow<'_>>, usize) {
    let profiles = app.egress_profiler.profiles_ref();
    // History is kept — drift is measured against it — but it is not what
    // this page opens on. `H` brings it back.
    let since = session_start(app);
    let profiles: Vec<&EgressProfile> = profiles
        .into_iter()
        .filter(|p| app.ui.egress_show_history || seen_this_session(p, since))
        .collect();
    let needle = app
        .ui
        .egress_filter_active
        .as_deref()
        .map(str::to_lowercase);

    let mut groups: Vec<Group<'_>> = Vec::new();
    for profile in profiles {
        let mut dests: Vec<ScoredDest<'_>> = profile
            .dests
            .iter()
            .map(|((label, _), d)| {
                (
                    label.as_str(),
                    d,
                    app.egress_profiler.verdict(&profile.process, d),
                )
            })
            .filter(|(label, d, _)| match needle.as_deref() {
                None => true,
                // Match the process or any of its destination identities, so
                // filtering by "google" finds both a process named that and
                // anything talking to it.
                Some(n) => {
                    profile.process.to_lowercase().contains(n)
                        || label.to_lowercase().contains(n)
                        || d.sni
                            .as_deref()
                            .is_some_and(|s| s.to_lowercase().contains(n))
                        || d.asn_org
                            .as_deref()
                            .is_some_and(|s| s.to_lowercase().contains(n))
                        || d.last_ip.contains(n)
                }
            })
            .collect();
        if dests.is_empty() {
            continue;
        }
        // Within one process the question is "what did it talk to most", so
        // volume then dwell. The risk order puts what the policy objects to
        // above that, or the row that raised the process is buried in it.
        let by_risk = app.ui.egress_sort == EgressSort::Risk;
        dests.sort_by(|a, b| {
            let rank = |d: &ScoredDest<'_>| if by_risk { verdict_rank(&d.2) } else { 0 };
            rank(a)
                .cmp(&rank(b))
                .then_with(|| b.1.bytes_out.cmp(&a.1.bytes_out))
                .then_with(|| b.1.count.cmp(&a.1.count))
                .then_with(|| (a.0, a.1.port).cmp(&(b.0, b.1.port)))
        });
        groups.push((profile, dests));
    }

    let key = |g: &Group<'_>| -> (u64, u64, u64) {
        let out: u64 = g.1.iter().map(|(_, d, _)| d.bytes_out).sum();
        let active: u64 = g.1.iter().map(|(_, d, _)| d.count).max().unwrap_or(0);
        let last: u64 =
            g.1.iter()
                .map(|(_, d, _)| {
                    d.last_seen
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|x| x.as_secs())
                        .unwrap_or(0)
                })
                .max()
                .unwrap_or(0);
        (out, active, last)
    };
    // The profiles come out of a map. With capture off every volume is zero,
    // and rows that tie would change places from one frame to the next.
    groups.sort_by(|a, b| a.0.process.cmp(&b.0.process));
    match app.ui.egress_sort {
        EgressSort::Volume => groups.sort_by_key(|g| std::cmp::Reverse(key(g).0)),
        EgressSort::Active => groups.sort_by_key(|g| std::cmp::Reverse(key(g).1)),
        EgressSort::LastSeen => groups.sort_by_key(|g| std::cmp::Reverse(key(g).2)),
        EgressSort::Process => groups.sort_by(|a, b| a.0.process.cmp(&b.0.process)),
        // Risk: anything unchecked or broadly admitted floats up. This is the
        // ordering that answers "what should I look at" rather than "what is
        // biggest", and it surfaces exactly the two findings the policy
        // analysis called critical.
        EgressSort::Risk => groups.sort_by(|a, b| {
            let rank = |g: &Group<'_>| {
                g.1.iter()
                    .map(|(_, _, v)| verdict_rank(v))
                    .min()
                    .unwrap_or(u8::MAX)
            };
            rank(a).cmp(&rank(b)).then_with(|| key(b).0.cmp(&key(a).0))
        }),
    }
    // Every mode above sorts "most interesting first". `S` reverses that, the
    // same way it reverses the sortable tabs, so the key is no longer a no-op
    // here.
    if app
        .ui
        .sort_states
        .get(&crate::app::Tab::Egress)
        .is_some_and(|st| st.ascending)
    {
        groups.reverse();
    }

    let mut review = Vec::new();
    let mut allowed = Vec::new();
    for (profile, dests) in groups {
        let (new, known): (Vec<_>, Vec<_>) = dests.into_iter().partition(|d| to_review(&d.2));
        // A program with no rule is one decision, however many places it goes.
        let ruled = app
            .egress_profiler
            .declared_rule(&profile.process)
            .is_some();
        if new.len() == 1 || ruled {
            review.extend(new.into_iter().map(|d| dest_row(profile, d, true)));
        } else if !new.is_empty() {
            let collapsed = app
                .ui
                .egress_review_collapsed
                .is_collapsed(&profile.process);
            review.push(process_row(profile, &new, collapsed, true));
            if !collapsed {
                review.extend(new.into_iter().map(|d| dest_row(profile, d, false)));
            }
        }
        if !known.is_empty() {
            let collapsed = app.ui.egress_collapsed.is_collapsed(&profile.process);
            allowed.push(process_row(profile, &known, collapsed, false));
            if !collapsed {
                allowed.extend(known.into_iter().map(|d| dest_row(profile, d, false)));
            }
        }
    }
    let hidden = hidden_history_count(app);
    if hidden > 0 && needle.is_none() {
        allowed.push(EgressRow::Earlier { hidden });
    }
    let split = review.len();
    review.extend(allowed);
    (review, split)
}

fn dest_row<'a>(profile: &'a EgressProfile, dest: ScoredDest<'a>, lone: bool) -> EgressRow<'a> {
    let (label, dest, verdict) = dest;
    EgressRow::Dest {
        process: &profile.process,
        label,
        dest,
        verdict,
        lone,
    }
}

fn process_row<'a>(
    profile: &'a EgressProfile,
    dests: &[ScoredDest<'a>],
    collapsed: bool,
    review: bool,
) -> EgressRow<'a> {
    EgressRow::Process {
        profile,
        dests: dests.len(),
        bytes_out: dests.iter().map(|(_, d, _)| d.bytes_out).sum(),
        bytes_in: dests.iter().map(|(_, d, _)| d.bytes_in).sum(),
        activity: merged_activity(dests),
        worst: dests
            .iter()
            .map(|(_, _, v)| v.clone())
            .min_by_key(verdict_rank)
            .unwrap_or(Verdict::NoPolicy),
        collapsed,
        review,
    }
}

/// Sum the per-tick activity of a process's destinations into one series.
fn merged_activity(dests: &[ScoredDest<'_>]) -> Vec<u64> {
    let n = dests
        .iter()
        .map(|(_, d, _)| d.activity.len())
        .max()
        .unwrap_or(0);
    (0..n)
        .map(|i| {
            dests
                .iter()
                .map(|(_, d, _)| {
                    // Align to the right: series are newest-last and may
                    // differ in length when a destination appeared later.
                    let off = n - d.activity.len();
                    if i >= off {
                        d.activity[i - off]
                    } else {
                        0
                    }
                })
                .sum()
        })
        .collect()
}

/// How long since a process or destination was last seen, and whether that is recent
/// enough to call it live.
///
/// Profiles are a learned baseline and persist across restarts, so the tab
/// lists every program that has ever been seen. Without this the row for
/// something that ran once last week looked exactly like the row for the
/// browser sending right now — same name, same destinations, same totals,
/// and an empty Active column on both.
fn last_seen_age(last_seen: SystemTime, now: SystemTime) -> (String, bool) {
    let Ok(age) = now.duration_since(last_seen) else {
        // Clock went backwards; "now" is the honest answer, not a negative age.
        return ("now".into(), true);
    };
    let secs = age.as_secs();
    let live = secs <= LIVE_WITHIN_SECS;
    let label = match secs {
        s if s < 10 => "now".to_string(),
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m", s / 60),
        s if s < 86_400 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    };
    (label, live)
}

/// Seen inside this window counts as live: two probe cycles plus slack, so a
/// process between bursts does not flicker between live and stale.
const LIVE_WITHIN_SECS: u64 = 120;

/// Compact byte formatting with a GB step — egress totals reach it.
fn human_bytes(b: u64) -> String {
    const K: f64 = 1024.0;
    let f = b as f64;
    if f < K {
        format!("{b} B")
    } else if f < K * K {
        format!("{:.0} KB", f / K)
    } else if f < K * K * K {
        format!("{:.1} MB", f / (K * K))
    } else {
        format!("{:.1} GB", f / (K * K * K))
    }
}

/// Process under the cursor — the promote target. Works whether the cursor
/// is on a process row or one of its destinations.
pub fn selected_process(app: &App) -> Option<String> {
    let rows = visible_rows(app);
    let sel = app
        .ui
        .scroll
        .egress_scroll
        .min(rows.len().saturating_sub(1));
    rows.get(sel)?.process().map(str::to_string)
}

/// What `↵` would write for the row under the cursor.
pub struct Proposal {
    pub process: String,
    /// The destination, when it is one and not a whole program.
    pub dest: Option<String>,
    pub rule: ProcessRule,
}

pub fn proposal(app: &App) -> Option<Proposal> {
    let rows = visible_rows(app);
    let at = app.ui.scroll.egress_scroll.min(rows.len().checked_sub(1)?);
    let profiler = &app.egress_profiler;
    Some(match &rows[at] {
        EgressRow::Process { profile, .. } => Proposal {
            process: profile.process.clone(),
            dest: None,
            rule: profiler.promote_one(&profile.process)?,
        },
        EgressRow::Dest {
            process,
            label,
            dest,
            ..
        } => Proposal {
            process: process.to_string(),
            dest: Some(label.to_string()),
            rule: profiler.promote_dest(process, dest),
        },
        EgressRow::Earlier { .. } => return None,
    })
}

/// Fold or unfold what is under the cursor. A close parks the cursor on the
/// row that is left.
pub fn toggle_fold(app: &mut App) {
    let rows = visible_rows(app);
    let at = app
        .ui
        .scroll
        .egress_scroll
        .min(rows.len().saturating_sub(1));
    let (process, review) = match rows.get(at) {
        Some(EgressRow::Process {
            profile, review, ..
        }) => (profile.process.clone(), *review),
        Some(EgressRow::Dest { lone: true, .. }) | None => return,
        Some(EgressRow::Dest {
            process, verdict, ..
        }) => (process.to_string(), to_review(verdict)),
        Some(EgressRow::Earlier { .. }) => {
            app.ui.egress_show_history = true;
            return;
        }
    };
    let fold = if review {
        &mut app.ui.egress_review_collapsed
    } else {
        &mut app.ui.egress_collapsed
    };
    if fold.toggle(&process) {
        let head = visible_rows(app).iter().position(|r| {
            matches!(r, EgressRow::Process { profile, review: r, .. }
                     if profile.process == process && *r == review)
        });
        if let Some(at) = head {
            app.ui.scroll.egress_scroll = at;
        }
    }
}

/// Bytes, or an em dash when capture isn't running and the figure would be a
/// confident-looking zero.
fn vol(b: u64) -> String {
    if b == 0 {
        "—".into()
    } else {
        human_bytes(b)
    }
}

/// Tabs, verdict, the policy's summary, attribution coverage, and the rule.
const HEADER_ROWS: u16 = 5;
/// Rows the two panels at the bottom take.
const DETAIL_ROWS: u16 = 14;

/// Where each part of the tab goes.
struct Areas {
    header: Rect,
    /// `None` with nothing to review.
    review: Option<Rect>,
    allowed: Rect,
    detail: Option<Rect>,
    footer: Rect,
}

fn areas(app: &App, area: Rect, review_rows: usize) -> Areas {
    let (header, rest) = widgets::take_top(area, HEADER_ROWS);
    let (body, footer) = widgets::take_top(rest, rest.height.saturating_sub(3));
    // The lists come first on a screen too short for both.
    let detail_h = if app.ui.egress_detail && body.height >= DETAIL_ROWS + 14 {
        DETAIL_ROWS
    } else {
        0
    };
    let (lists, detail) = widgets::take_top(body, body.height - detail_h);
    // Two borders, the column names and the rows, and a line on what to do.
    let hint = if lists.height >= 20 { 2 } else { 0 };
    let wanted = u16::try_from(review_rows).unwrap_or(u16::MAX);
    let review_h = if review_rows == 0 {
        0
    } else {
        wanted
            .saturating_add(3 + hint)
            .min(lists.height.saturating_sub(5).min(lists.height * 3 / 5))
            .max(4)
    };
    let (review, allowed) = widgets::take_top(lists, review_h);
    Areas {
        header,
        review: (review_h > 0).then_some(review),
        allowed,
        detail: (detail_h > 0).then_some(detail),
        footer,
    }
}

/// The rows of one list on screen: `from` is the first row drawn, `len` how
/// many fit.
struct Window {
    from: usize,
    len: usize,
}

/// `first..first + total` are the list's rows; the cursor may be in the other
/// list, which leaves this one at its top.
fn window(area: Rect, hint: bool, first: usize, total: usize, cursor: usize) -> Window {
    let len = usize::from(area.height.saturating_sub(3 + if hint { 2 } else { 0 }));
    let top = cursor
        .checked_sub(first)
        .filter(|at| *at < total)
        .map_or(0, |at| crate::ui::tree::window_top(at, total, len));
    Window {
        from: first + top,
        len: len.min(total - top),
    }
}

/// Whether the review panel has room for its line on what to do.
fn has_hint(area: Rect, rows: usize) -> bool {
    usize::from(area.height) >= rows + 5
}

/// A click on the tab.
pub struct Hit {
    pub index: usize,
    pub folds: bool,
}

/// The row drawn at screen row `y`, from the same windows the lists are drawn
/// with.
pub fn row_at(app: &App, area: Rect, y: u16) -> Option<Hit> {
    let (rows, split) = listed(app);
    let cursor = app.ui.scroll.egress_scroll.min(rows.len().checked_sub(1)?);
    let areas = areas(app, area, split);
    let lists = [
        areas.review.map(|r| (r, has_hint(r, split), 0, split)),
        Some((areas.allowed, false, split, rows.len() - split)),
    ];
    lists.into_iter().flatten().find_map(|(r, hint, first, n)| {
        // The border and the column names.
        let line = usize::from(y.checked_sub(r.y + 2)?);
        let w = window(r, hint, first, n, cursor);
        (line < w.len).then(|| Hit {
            index: w.from + line,
            folds: matches!(
                rows[w.from + line],
                EgressRow::Process { .. } | EgressRow::Earlier { .. }
            ),
        })
    })
}

pub fn render(f: &mut Frame, app: &App, area: Rect) {
    let (rows, split) = listed(app);
    let areas = areas(app, area, split);
    let cursor = app
        .ui
        .scroll
        .egress_scroll
        .min(rows.len().saturating_sub(1));
    render_header(f, app, areas.header, &rows);
    if let Some(area) = areas.review {
        render_review(f, app, area, &rows[..split], cursor);
    }
    render_allowed(f, app, areas.allowed, &rows, split, cursor);
    if let Some(area) = areas.detail {
        let cols =
            Layout::horizontal([Constraint::Percentage(42), Constraint::Min(40)]).split(area);
        render_detail(f, app, cols[0], rows.get(cursor));
        render_change(f, app, cols[1], rows.get(cursor));
    }
    render_footer(f, app, areas.footer);
}

fn render_header(f: &mut Frame, app: &App, area: Rect, rows: &[EgressRow<'_>]) {
    let t = &app.theme;
    // The shared header draws its rule on its third row and the coverage under
    // it. The summary goes between the two.
    widgets::render_attribution_header(f, app, area, vec![]);
    if area.height < HEADER_ROWS {
        return;
    }
    let row = |y| Rect::new(area.x, area.y + y, area.width, 1);
    let buf = f.buffer_mut();
    for x in area.x..area.right() {
        let cell = buf[(x, area.y + 3)].clone();
        buf[(x, area.y + 4)] = cell;
        buf[(x, area.y + 3)].reset();
    }
    let summary = summary_line(app, rows);
    let used = summary.width();
    f.render_widget(Paragraph::new(summary), row(3));
    if app.egress_profiler.has_policy() {
        let right = format!(
            "egress-policy.toml · {} ",
            widgets::plural(app.egress_profiler.rule_count(), "rule")
        );
        let w = crate::ui::text::width(&right);
        if used + w + 2 <= usize::from(area.width) {
            // Only its own columns: a paragraph's style covers its whole area.
            f.render_widget(
                Paragraph::new(right).style(Style::default().fg(t.text_muted)),
                Rect::new(area.right() - w as u16, area.y + 3, w as u16, 1),
            );
        }
    }
}

/// What the policy makes of one program, in a phrase.
pub(super) fn standing(app: &App, process: &str) -> String {
    let profiler = &app.egress_profiler;
    if !profiler.has_policy() {
        return "no policy".into();
    }
    if profiler.declared_rule(process).is_none() {
        return "no rule covers it".into();
    }
    let new = profiler
        .profiles_ref()
        .iter()
        .find(|p| p.process == process)
        .map_or(0, |p| {
            p.dests
                .values()
                .filter(|d| to_review(&profiler.verdict(process, d)))
                .count()
        });
    match new {
        0 => "within its rule".into(),
        n => format!("{} to review", widgets::plural(n, "destination")),
    }
}

/// How many keys the policy file sets that it does not read, when there are any.
/// This outranks "nothing to review": `allow_snis` for `allow_sni` is a rule that
/// restricts no name, so a policy with a typo in it has not earned that claim.
fn unknown_policy_keys(app: &App) -> Option<String> {
    let count = app
        .egress_profiler
        .policy_warnings()
        .iter()
        .filter(|w| matches!(w.kind, crate::config::ConfigWarningKind::UnknownKey(_)))
        .count();
    (count > 0).then(|| widgets::plural(count, "unknown key"))
}

/// What there is to decide, in a sentence.
fn summary_line(app: &App, rows: &[EgressRow<'_>]) -> Line<'static> {
    let t = &app.theme;
    let muted = Style::default().fg(t.text_muted);
    let mut spans = Vec::new();
    if !app.egress_profiler.has_policy() {
        spans.push(Span::styled(
            " ○ no policy",
            Style::default().fg(t.text_primary),
        ));
        spans.push(Span::styled(
            "  Nothing is checked yet. ↵ allows what a program does now; anything after that is new.",
            muted,
        ));
        return Line::from(spans);
    }
    let (mut programs, mut blocked, mut new, mut unread, mut network) = (0, 0, 0, 0, 0);
    let mut undeclared = false;
    for row in rows {
        match row {
            EgressRow::Process {
                review: true,
                worst,
                ..
            } => {
                programs += 1;
                undeclared |= *worst == Verdict::Undeclared;
            }
            EgressRow::Dest { verdict, lone, .. } => match verdict {
                Verdict::Blocked(_) => blocked += 1,
                Verdict::Drift => new += 1,
                Verdict::Ech => unread += 1,
                Verdict::Asn(_) => network += 1,
                Verdict::NoRule | Verdict::Undeclared if *lone => {
                    programs += 1;
                    undeclared |= *verdict == Verdict::Undeclared;
                }
                _ => {}
            },
            _ => {}
        }
    }
    let review = programs + blocked + new + unread;
    let unknown = unknown_policy_keys(app);
    if review > 0 {
        let color = if blocked + new > 0 || undeclared {
            t.status_error
        } else {
            t.status_warn
        };
        spans.push(Span::styled(
            format!(" ▌{review} to review"),
            Style::default().fg(color).bold(),
        ));
        let mut parts = Vec::new();
        if blocked > 0 {
            parts.push(format!("{blocked} on the block list"));
        }
        if new > 0 {
            parts.push(widgets::plural(new, "new destination"));
        }
        if programs > 0 {
            parts.push(format!(
                "{} with no rule",
                widgets::plural(programs, "program")
            ));
        }
        if unread > 0 {
            parts.push(format!("{unread} with a hidden name"));
        }
        spans.push(Span::styled(
            format!("  {}. Nothing is blocked.", parts.join(", ")),
            Style::default().fg(t.text_secondary),
        ));
    } else if unknown.is_none() {
        spans.push(Span::styled(
            " ● nothing to review",
            Style::default().fg(t.status_good),
        ));
        spans.push(Span::styled("  Everything seen is in the policy.", muted));
    } else {
        spans.push(Span::styled(" nothing to review", muted));
    }
    if let Some(unknown) = unknown {
        spans.push(Span::styled(
            format!("  {unknown} in the policy"),
            Style::default().fg(t.status_warn).bold(),
        ));
    }
    if network > 0 {
        // Allowing a network admits everyone hosted on it.
        spans.push(Span::styled(
            format!("  {network} allowed by network, not by name"),
            Style::default().fg(t.status_warn),
        ));
    }
    Line::from(spans)
}

/// Whose address it is: the network's organisation, or that it is a private
/// one.
fn owner(dest: &EgressDest) -> String {
    if let Some(org) = dest.asn_org.as_deref().filter(|o| !o.is_empty()) {
        return org.to_string();
    }
    let private = match dest.last_ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip.is_private() || ip.is_link_local(),
        Ok(std::net::IpAddr::V6(ip)) => (ip.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => false,
    };
    if private {
        "private network".into()
    } else {
        widgets::NO_VALUE.into()
    }
}

/// Why a row is there to be reviewed.
fn why(
    process: &str,
    dest: Option<&EgressDest>,
    v: &Verdict,
    rule: Option<&ProcessRule>,
) -> String {
    match v {
        Verdict::Blocked(entry) => format!("on the block list: {entry}"),
        Verdict::Undeclared | Verdict::NoRule => format!("no rule for {process}"),
        Verdict::Ech => "name is encrypted, cannot check".into(),
        Verdict::Drift => match (dest, rule) {
            (Some(d), Some(r)) if !r.allow_ports.is_empty() && !r.allow_ports.contains(&d.port) => {
                format!("port {} is not in its rule", d.port)
            }
            _ => "new, not in its rule".into(),
        },
        _ => String::new(),
    }
}

/// How the policy came to allow it.
fn matched(v: &Verdict) -> &'static str {
    match v {
        Verdict::Sni => "name",
        Verdict::Ip => "address",
        Verdict::Asn(_) => "network only",
        _ => widgets::NO_VALUE,
    }
}

/// When something was first seen, in the words a reader would use.
pub(super) fn since(at: SystemTime, now: SystemTime) -> String {
    let secs = now.duration_since(at).map_or(0, |d| d.as_secs());
    match secs {
        0..=59 => "just now".into(),
        60..=3599 => format!("{}m ago", secs / 60),
        _ => {
            let zoned = |t| {
                jiff::Timestamp::try_from(t)
                    .map(|t| t.to_zoned_datetime(jiff::tz::TimeZone::system()))
            };
            match (zoned(at), zoned(now)) {
                (Ok(a), Ok(n)) if a.date() == n.date() => a.strftime("today %H:%M").to_string(),
                (Ok(a), Ok(n)) if a.year() == n.year() => a.strftime("%-d %b %H:%M").to_string(),
                (Ok(a), _) => a.strftime("%-d %b %Y").to_string(),
                _ => widgets::NO_VALUE.into(),
            }
        }
    }
}

fn row_style(t: &crate::theme::Theme, selected: bool) -> Style {
    if selected {
        Style::default().bg(t.selection_bg)
    } else {
        Style::default()
    }
}

fn right(text: String, color: Color) -> Cell<'static> {
    Cell::from(Line::from(text).alignment(Alignment::Right)).style(Style::default().fg(color))
}

/// Columns by name, with the ones a narrow panel can do without dropped from
/// the end of `spare`.
struct Columns {
    keep: Vec<bool>,
    widths: Vec<Constraint>,
    /// Columns the flexible one gets.
    flex: usize,
}

fn columns(width: u16, fixed: &[u16], spare: &[usize], min_flex: u16) -> Columns {
    let mut keep = vec![true; fixed.len()];
    let used = |keep: &[bool]| -> u16 {
        fixed
            .iter()
            .zip(keep)
            .filter(|(_, k)| **k)
            .map(|(w, _)| w + 1)
            .sum()
    };
    for &i in spare {
        if used(&keep) + min_flex <= width {
            break;
        }
        keep[i] = false;
    }
    let flex = width.saturating_sub(used(&keep));
    // The flexible column is the one with no width of its own.
    let widths = fixed
        .iter()
        .zip(&keep)
        .filter(|(_, k)| **k)
        .map(|(w, _)| Constraint::Length(if *w == 0 { flex } else { *w }))
        .collect();
    Columns {
        keep,
        widths,
        flex: usize::from(flex),
    }
}

impl Columns {
    fn row<'a>(&self, cells: Vec<Cell<'a>>) -> Row<'a> {
        Row::new(
            cells
                .into_iter()
                .zip(&self.keep)
                .filter(|(_, k)| **k)
                .map(|(c, _)| c),
        )
    }

    fn header(&self, t: &crate::theme::Theme, names: &[&str]) -> Row<'static> {
        self.row(
            names
                .iter()
                .map(|n| {
                    if matches!(*n, "sent" | "received") {
                        right((*n).to_string(), t.text_muted)
                    } else {
                        Cell::from((*n).to_string()).style(Style::default().fg(t.text_muted))
                    }
                })
                .collect(),
        )
    }
}

fn render_review(f: &mut Frame, app: &App, area: Rect, rows: &[EgressRow<'_>], cursor: usize) {
    let t = &app.theme;
    let inner = widgets::Panel::new("to review")
        .meta(match app.ui.egress_sort {
            EgressSort::Risk => "most serious first".to_string(),
            sort => format!("sort: {}", sort.label()),
        })
        .fit(area.width)
        .render(f, t, area);
    let table = inner.inner(Margin::new(1, 0));
    // process, destination, owner, sent, received, first seen, why
    let cols = columns(table.width, &[20, 0, 24, 9, 9, 14, 32], &[2, 5, 4, 6], 24);
    let hint = has_hint(area, rows.len());
    let w = window(area, hint, 0, rows.len(), cursor);
    let now = SystemTime::now();
    let body = (w.from..w.from + w.len).map(|i| {
        let row = &rows[i];
        let selected = i == cursor;
        let (process, dest, own, out, received, first, why, verdict) = match row {
            EgressRow::Process {
                profile,
                dests,
                bytes_out,
                bytes_in,
                worst,
                collapsed,
                ..
            } => {
                let new: Vec<&EgressDest> = profile.dests.values().collect();
                let owners: std::collections::BTreeSet<String> =
                    new.iter().map(|d| owner(d)).collect();
                (
                    format!("{} {}", if *collapsed { "▶" } else { "▼" }, profile.process),
                    format!("{dests} destinations"),
                    match owners.len() {
                        1 => owners.into_iter().next().unwrap_or_default(),
                        n => format!("{n} networks"),
                    },
                    *bytes_out,
                    *bytes_in,
                    new.iter()
                        .map(|d| d.first_seen)
                        .min()
                        .map_or_else(String::new, |at| since(at, now)),
                    why(&profile.process, None, worst, None),
                    worst,
                )
            }
            EgressRow::Dest {
                process,
                label,
                dest,
                verdict,
                lone,
            } => (
                if *lone {
                    format!("  {process}")
                } else {
                    String::new()
                },
                format!("{label}:{}", dest.port),
                owner(dest),
                dest.bytes_out,
                dest.bytes_in,
                since(dest.first_seen, now),
                if *lone {
                    why(
                        process,
                        Some(dest),
                        verdict,
                        app.egress_profiler.declared_rule(process),
                    )
                } else {
                    String::new()
                },
                verdict,
            ),
            // Only ever in the other list.
            EgressRow::Earlier { .. } => return Row::default(),
        };
        let serious = matches!(
            verdict,
            Verdict::Blocked(_) | Verdict::Drift | Verdict::Undeclared
        );
        cols.row(vec![
            Cell::from(truncate(&process, 20).to_string())
                .style(Style::default().fg(t.text_primary).bold()),
            Cell::from(truncate(&dest, cols.flex).to_string())
                .style(Style::default().fg(t.text_primary)),
            Cell::from(truncate(&own, 24).to_string()).style(Style::default().fg(t.text_muted)),
            right(vol(out), t.tx_rate),
            right(vol(received), t.rx_rate),
            Cell::from(format!(" {first}")).style(Style::default().fg(t.text_muted)),
            Cell::from(truncate(&why, 32).to_string()).style(Style::default().fg(if serious {
                t.status_error
            } else {
                t.status_warn
            })),
        ])
        .style(row_style(t, selected))
    });
    f.render_widget(
        Table::new(body, cols.widths.clone()).header(cols.header(
            t,
            &[
                "  process",
                "destination",
                "owner",
                "sent",
                "received",
                " first seen",
                "why",
            ],
        )),
        table,
    );
    if hint {
        f.render_widget(
            Paragraph::new(
                "  Allow the ones you expect with ↵. Anything after that shows up here as new.",
            )
            .style(Style::default().fg(t.text_muted)),
            Rect::new(table.x, inner.bottom() - 1, table.width, 1),
        );
    }
}

fn render_allowed(
    f: &mut Frame,
    app: &App,
    area: Rect,
    all: &[EgressRow<'_>],
    split: usize,
    cursor: usize,
) {
    let t = &app.theme;
    let rows = &all[split..];
    let policy = app.egress_profiler.has_policy();
    let programs = rows
        .iter()
        .filter(|r| matches!(r, EgressRow::Process { .. }))
        .count();
    let dests: usize = rows
        .iter()
        .map(|r| match r {
            EgressRow::Process { dests, .. } => *dests,
            _ => 0,
        })
        .sum();
    let mut meta = format!(
        "{} · {}",
        widgets::plural(programs, "program"),
        widgets::plural(dests, "destination")
    );
    if let Some(filter) = app.ui.egress_filter_active.as_deref() {
        meta.push_str(&format!(" · filter \"{filter}\""));
    }
    let inner = widgets::Panel::new(if policy { "allowed" } else { "seen" })
        .meta(meta)
        .fit(area.width)
        .render(f, t, area);
    let table = inner.inner(Margin::new(1, 0));
    let activity_span =
        app.graph_span(app.refresh_interval() * crate::collectors::egress::ACTIVITY_SAMPLES as u32);
    let recent = format!("{} sent", widgets::last(activity_span.at(app.graph_now())));
    // The graph takes a third of what a wide terminal leaves over.
    let activity_w = 20 + table.width.saturating_sub(130) / 3;
    // process, destination, matched by, sent, received, last seen, activity
    let cols = columns(
        table.width,
        &[20, 0, 13, 9, 9, 12, activity_w],
        &[6, 4, 5, 2],
        24,
    );
    let w = window(area, false, split, rows.len(), cursor);
    let now = SystemTime::now();
    let mut graphs: Vec<(u16, Vec<u64>)> = Vec::new();
    let body: Vec<Row> = (w.from..w.from + w.len)
        .enumerate()
        .map(|(line, i)| {
            let selected = i == cursor;
            let (process, dest, by, out, received, seen, activity, verdict) = match &all[i] {
                EgressRow::Process {
                    profile,
                    dests,
                    bytes_out,
                    bytes_in,
                    activity,
                    collapsed,
                    ..
                } => (
                    format!("{} {}", if *collapsed { "▶" } else { "▼" }, profile.process),
                    if *collapsed {
                        widgets::plural(*dests, "destination")
                    } else {
                        String::new()
                    },
                    "",
                    *bytes_out,
                    *bytes_in,
                    last_seen_age(profile.last_seen, now),
                    if *collapsed {
                        activity.clone()
                    } else {
                        Vec::new()
                    },
                    None,
                ),
                EgressRow::Dest {
                    label,
                    dest,
                    verdict,
                    ..
                } => (
                    String::new(),
                    format!("{label}:{}", dest.port),
                    matched(verdict),
                    dest.bytes_out,
                    dest.bytes_in,
                    last_seen_age(dest.last_seen, now),
                    dest.activity.iter().copied().collect(),
                    Some(verdict),
                ),
                EgressRow::Earlier { hidden } => {
                    // Written across the columns once the table is down.
                    graphs.push((line as u16, Vec::new()));
                    let _ = hidden;
                    return Row::new([Cell::default()]).style(row_style(t, selected));
                }
            };
            let (age, live) = seen;
            if !activity.is_empty() {
                graphs.push((line as u16, activity));
            }
            let quiet = if live { t.text_primary } else { t.text_muted };
            cols.row(vec![
                Cell::from(truncate(&process, 20).to_string())
                    .style(Style::default().fg(quiet).bold()),
                Cell::from(truncate(&dest, cols.flex).to_string())
                    .style(Style::default().fg(quiet)),
                Cell::from(by).style(Style::default().fg(match verdict {
                    Some(Verdict::Asn(_)) => t.status_warn,
                    _ => t.text_muted,
                })),
                right(vol(out), t.tx_rate),
                right(vol(received), t.rx_rate),
                Cell::from(format!(" {age}{}", if age == "now" { "" } else { " ago" }))
                    .style(Style::default().fg(t.text_muted)),
                Cell::default(),
            ])
            .style(row_style(t, selected))
        })
        .collect();
    let names = [
        "  process",
        "destination",
        if policy { "matched by" } else { "" },
        "sent",
        "received",
        " last seen",
        &recent,
    ];
    f.render_widget(
        Table::new(body, cols.widths.clone()).header(cols.header(t, &names)),
        table,
    );
    let first_row = table.y + 1;
    for (line, activity) in graphs {
        let y = first_row + line;
        if activity.is_empty() {
            let hidden = hidden_history_count(app);
            f.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled("▶ earlier sessions", Style::default().fg(t.text_secondary)),
                    Span::styled(
                        format!(
                            "  {} not seen since netwatch started",
                            widgets::plural(hidden, "program")
                        ),
                        Style::default().fg(t.text_muted),
                    ),
                ])),
                Rect::new(table.x, y, table.width, 1),
            );
        } else if cols.keep[6] {
            let trace = crate::graph::Trace::single(
                app.graph_now(),
                activity_span,
                usize::from(activity_w) * crate::graph::samples_per_column(app.graph_style),
                app.tick_signal(activity),
                |v| v.iter().copied().max().unwrap_or(0),
            );
            crate::graph::show_trace(
                f.buffer_mut(),
                Rect::new(table.right() - activity_w, y, activity_w, 1),
                &trace,
                0,
                app.graph_style,
                t.tx_rate,
                app.graph_opts(),
            );
        }
    }
    if rows.is_empty() {
        let text = if app.ui.egress_filter_active.is_some() {
            "No destination matches the filter. / edits it, Esc clears it."
        } else if split > 0 {
            "Nothing seen this session is in the policy yet."
        } else {
            "Nothing has left this machine yet. Programs appear here with where they connect, \
             named from the TLS or QUIC hello without decrypting anything."
        };
        f.render_widget(
            Paragraph::new(text)
                .style(Style::default().fg(t.text_muted))
                .wrap(ratatui::widgets::Wrap { trim: true }),
            Rect::new(
                table.x + 2,
                table.y + 1,
                table.width.saturating_sub(2),
                table.height.saturating_sub(1),
            ),
        );
    }
}

/// The selected destination, or program, whole: the lists cut long names.
fn render_detail(f: &mut Frame, app: &App, area: Rect, row: Option<&EgressRow<'_>>) {
    let t = &app.theme;
    let now = SystemTime::now();
    let (title, meta, lines) = match row {
        Some(EgressRow::Process {
            profile,
            dests,
            bytes_out,
            bytes_in,
            review,
            ..
        }) => {
            // The ones the row counts, not the program's others in the list above.
            let mut biggest: Vec<&EgressDest> = profile
                .dests
                .values()
                .filter(|d| to_review(&app.egress_profiler.verdict(&profile.process, d)) == *review)
                .collect();
            biggest.sort_by_key(|d| std::cmp::Reverse((d.bytes_out + d.bytes_in, d.count)));
            let mut lines = vec![
                kv(t, "destinations", dests.to_string()),
                kv(t, "sent", vol(*bytes_out)),
                kv(t, "received", vol(*bytes_in)),
                kv(t, "last seen", since(profile.last_seen, now)),
                Line::default(),
            ];
            lines.extend(biggest.iter().map(|d| {
                let name = d.sni.as_deref().unwrap_or(&d.last_ip);
                Line::from(vec![
                    Span::styled(
                        format!("{name}:{}", d.port),
                        Style::default().fg(t.text_secondary),
                    ),
                    Span::styled(
                        match owner(d) {
                            who if who == widgets::NO_VALUE => String::new(),
                            who => format!("  {who}"),
                        },
                        Style::default().fg(t.text_muted),
                    ),
                ])
            }));
            (profile.process.clone(), String::new(), lines)
        }
        Some(EgressRow::Dest {
            process,
            label,
            dest,
            verdict,
            ..
        }) => {
            let open = app
                .connection_collector
                .connections()
                .iter()
                .filter(|c| {
                    c.process_name.as_deref() == Some(*process)
                        && crate::app::addr_parts(&c.remote_addr)
                            == (
                                Some(dest.last_ip.as_str()),
                                Some(dest.port.to_string().as_str()),
                            )
                })
                .count();
            let name_from = match (&dest.sni, dest.http_host, dest.ech) {
                (Some(_), true, _) => "http host header",
                (Some(_), false, _) => "tls or quic hello",
                (None, _, true) => "hidden: the hello is encrypted",
                (None, _, false) => "no name seen",
            };
            let mut lines = vec![
                kv(
                    t,
                    "address",
                    if dest.last_ip.is_empty() {
                        widgets::NO_VALUE.into()
                    } else {
                        format!("{} port {}", dest.last_ip, dest.port)
                    },
                ),
                kv(t, "name from", name_from.into()),
                kv(t, "owner", owner(dest)),
                kv(t, "first seen", since(dest.first_seen, now)),
                kv(t, "last seen", since(dest.last_seen, now)),
                kv(t, "open now", widgets::plural(open, "connection")),
                kv(t, "sent", vol(dest.bytes_out)),
                kv(t, "received", vol(dest.bytes_in)),
            ];
            lines.push(Line::default());
            let rule = app.egress_profiler.declared_rule(process);
            lines.push(match verdict {
                Verdict::Asn(org) => Line::styled(
                    format!("Allowed because {org} runs it. So is everything else there."),
                    Style::default().fg(t.status_warn),
                ),
                Verdict::Sni | Verdict::Ip => Line::styled(
                    format!("Allowed by {} in the rule for {process}.", matched(verdict)),
                    Style::default().fg(t.text_muted),
                ),
                Verdict::NoPolicy => Line::default(),
                v => Line::styled(
                    why(process, Some(dest), v, rule),
                    Style::default().fg(t.text_primary),
                ),
            });
            (label.to_string(), process.to_string(), lines)
        }
        Some(EgressRow::Earlier { hidden }) => (
            "earlier sessions".to_string(),
            String::new(),
            vec![
                Line::raw(format!(
                    "{} seen before, not since netwatch started.",
                    widgets::plural(*hidden, "program")
                )),
                Line::styled(
                    "They stay in the record that new traffic is compared with.",
                    Style::default().fg(t.text_muted),
                ),
                Line::default(),
                Line::from(widgets::hint_spans(
                    t,
                    &[widgets::hint("space", "show them")],
                )),
            ],
        ),
        None => ("detail".to_string(), String::new(), Vec::new()),
    };
    let room = usize::from(area.width.saturating_sub(8)).saturating_sub(meta.len());
    let mut panel = widgets::Panel::new(truncate(&title, room).to_string());
    if !meta.is_empty() {
        panel = panel.meta(meta);
    }
    let inner = panel.fit(area.width).render(f, t, area);
    f.render_widget(Paragraph::new(lines), inner.inner(Margin::new(1, 0)));
}

fn kv(t: &crate::theme::Theme, k: &str, v: String) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{k:<14}"), Style::default().fg(t.text_muted)),
        Span::styled(v, Style::default().fg(t.text_primary)),
    ])
}

/// The program's rule as `↵` would leave it, new lines marked `+`.
fn render_change(f: &mut Frame, app: &App, area: Rect, row: Option<&EgressRow<'_>>) {
    let t = &app.theme;
    let path = crate::collectors::egress::default_policy_path()
        .map(|p| {
            match dirs::home_dir().and_then(|h| p.strip_prefix(h).ok().map(|r| r.to_path_buf())) {
                Some(rest) => format!("~/{}", rest.display()),
                None => p.display().to_string(),
            }
        })
        .unwrap_or_default();
    let inner = widgets::Panel::new("what allowing it changes")
        .meta(path)
        .fit(area.width)
        .render(f, t, area)
        .inner(Margin::new(1, 0));
    let Some(proposal) = proposal(app) else {
        return;
    };
    let muted = Style::default().fg(t.text_muted);
    let declared = app.egress_profiler.declared_rule(&proposal.process);
    let (lines, added) = change_lines(t, &proposal, declared, usize::from(inner.height));
    let mut lines = lines;
    lines.push(Line::default());
    let blocked = matches!(
        row,
        Some(EgressRow::Dest {
            verdict: Verdict::Blocked(_),
            ..
        })
    );
    if blocked {
        lines.push(Line::styled(
            "A block entry covers it. Allowing it does not lift that: edit the file.",
            Style::default().fg(t.status_warn),
        ));
    } else if added == 0 {
        lines.push(Line::styled(
            "Nothing to add: the rule has all of it.",
            muted,
        ));
    } else {
        let what = match &proposal.dest {
            Some(_) => "allow this destination".to_string(),
            None => format!("allow all {} has done", proposal.process),
        };
        lines.push(Line::from(widgets::hint_spans(t, &[("↵".into(), what)])));
        let others = match row {
            Some(EgressRow::Dest { .. }) if declared.is_none() => app
                .egress_profiler
                .profiles_ref()
                .iter()
                .find(|p| p.process == proposal.process)
                .map_or(0, |p| p.dests.len().saturating_sub(1)),
            _ => 0,
        };
        if others > 0 {
            lines.push(Line::styled(
                format!(
                    "This is its first rule, so {} will show as new.",
                    widgets::plural(others, "other destination")
                ),
                muted,
            ));
        }
    }
    f.render_widget(Paragraph::new(lines), inner);
}

/// The rule as TOML and how many entries are new. Entries already there give
/// way first when it is longer than `height`.
fn change_lines(
    t: &crate::theme::Theme,
    proposal: &Proposal,
    declared: Option<&ProcessRule>,
    height: usize,
) -> (Vec<Line<'static>>, usize) {
    const PORTS: &str = "allow_ports";
    let old = declared.cloned().unwrap_or_default();
    let quoted = |v: &[String]| v.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>();
    let ports = |v: &[u16]| v.iter().map(u16::to_string).collect::<Vec<_>>();
    let new = &proposal.rule;
    let lists = [
        ("allow_sni", quoted(&old.allow_sni), quoted(&new.allow_sni)),
        ("allow_ip", quoted(&old.allow_ip), quoted(&new.allow_ip)),
        ("allow_asn", quoted(&old.allow_asn), quoted(&new.allow_asn)),
        (PORTS, ports(&old.allow_ports), ports(&new.allow_ports)),
    ]
    .map(|(key, had, wants)| {
        let add: Vec<String> = wants.into_iter().filter(|w| !had.contains(w)).collect();
        (key, had, add)
    });
    let added: usize = lists.iter().map(|(_, _, add)| add.len()).sum();
    let muted = Style::default().fg(t.text_muted);
    let plus = Style::default().fg(t.brand).bold();
    let name = &proposal.process;
    let bare = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    let head = if bare {
        format!("[process.{name}]")
    } else {
        format!("[process.{name:?}]")
    };
    let mark = |new: bool| {
        if new {
            Span::styled("+ ", plus)
        } else {
            Span::raw("  ")
        }
    };
    let mut lines = vec![Line::from(vec![
        mark(declared.is_none()),
        Span::styled(head, Style::default().fg(t.text_secondary)),
    ])];
    let shown: Vec<_> = lists
        .iter()
        .filter(|(_, had, add)| !had.is_empty() || !add.is_empty())
        .collect();
    // The heading, two lines a list with additions, one without, and the four
    // under the rule.
    let frame: usize = 5 + shown
        .iter()
        .map(|(key, _, add)| {
            if add.is_empty() || *key == PORTS {
                1
            } else {
                2
            }
        })
        .sum::<usize>();
    let mut room = height.saturating_sub(frame);
    for (key, had, add) in shown {
        if add.is_empty() {
            // Unchanged: one line is enough.
            lines.push(Line::from(vec![
                mark(false),
                Span::styled(format!("{key} = [ {} already ]", had.len()), muted),
            ]));
            continue;
        }
        if *key == PORTS {
            // Numbers fit on the one line.
            let had: String = had.iter().map(|p| format!("{p}, ")).collect();
            lines.push(Line::from(vec![
                mark(true),
                Span::raw(format!("{key} = [ ")),
                Span::styled(had, muted),
                Span::styled(add.join(", "), Style::default().fg(t.text_primary)),
                Span::raw(" ]"),
            ]));
            continue;
        }
        lines.push(Line::from(vec![
            mark(false),
            Span::raw(format!("{key} = [")),
        ]));
        let news = add.len().min(room.max(1));
        room = room.saturating_sub(news);
        let olds = if had.len() <= room {
            had.len()
        } else {
            room.saturating_sub(1)
        };
        room = room.saturating_sub(olds);
        for entry in had.iter().take(olds) {
            lines.push(Line::from(vec![
                mark(false),
                Span::styled(format!("  {entry},"), muted),
            ]));
        }
        if olds < had.len() && room > 0 {
            room -= 1;
            lines.push(Line::from(vec![
                mark(false),
                Span::styled(
                    format!("  … {} more already there", had.len() - olds),
                    muted,
                ),
            ]));
        }
        for (i, entry) in add.iter().take(news).enumerate() {
            let cut = i + 1 == news && news < add.len();
            lines.push(Line::from(if cut {
                vec![
                    mark(true),
                    Span::styled(
                        match i {
                            0 => format!("  {} new", add.len()),
                            _ => format!("  … and {} more", add.len() - i),
                        },
                        plus,
                    ),
                ]
            } else {
                vec![
                    mark(true),
                    Span::styled(format!("  {entry},"), Style::default().fg(t.text_primary)),
                ]
            }));
        }
        lines.push(Line::from(vec![mark(false), Span::raw("]")]));
    }
    (lines, added)
}

fn render_footer(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    if app.ui.egress_filter_input {
        widgets::render_filter_bar(f, t, area, &app.ui.egress_filter_text);
        return;
    }
    // A destructive edit takes the whole footer and names the part that
    // cannot be undone, rather than a bare "are you sure".
    if let Some(process) = &app.ui.egress_pending_removal {
        let lines = vec![
            Line::from(vec![
                Span::styled(" Remove ", Style::default().fg(t.status_error).bold()),
                Span::styled(process.clone(), Style::default().fg(t.text_primary).bold()),
                Span::styled(
                    " from the egress policy?",
                    Style::default().fg(t.text_primary),
                ),
            ]),
            Line::from(vec![Span::styled(
                " Hand-written entries are discarded — re-adding only restores what was observed.",
                Style::default().fg(t.text_muted),
            )]),
            Line::from(vec![
                Span::styled(" y", Style::default().fg(t.key_hint).bold()),
                Span::raw(" remove   "),
                Span::styled("any other key", Style::default().fg(t.key_hint).bold()),
                Span::raw(" cancel"),
            ]),
        ];
        f.render_widget(Paragraph::new(lines).style(Style::default().bg(t.bg)), area);
        return;
    }
    // Navigation on the first line, the actions that write to the policy file
    // on the second. Two lines because the policy actions deserve their real
    // names — "promote" is jargon for "add to policy", and a destructive
    // action should not be a bare letter buried in a run of six.
    //
    // Drawn with the shared hint rendering under the same rule every other
    // tab's footer has. This one had its own: primary-colour labels three
    // spaces apart, no rule, and no `? help`.
    use crate::ui::text::width as cells;
    let avail = usize::from(area.width);
    let line_width = |spans: &[Span]| -> usize { spans.iter().map(|s| cells(&s.content)).sum() };

    let mut nav_hints = vec![
        widgets::hint("s", "sort"),
        widgets::hint("/", "filter"),
        widgets::hint("space", "fold"),
        widgets::hint(
            "z",
            if app.ui.egress_collapsed.all_collapsed() {
                "expand all"
            } else {
                "fold all"
            },
        ),
        widgets::hint("d", "detail"),
        widgets::hint(
            "H",
            if app.ui.egress_show_history {
                "hide history"
            } else {
                "show history"
            },
        ),
        widgets::hint(":", "command"),
        widgets::hint("?", "help"),
        widgets::hint("q", "quit"),
    ];
    // `q` goes first, then the tab's keys from the right; `? help` stays.
    let hints_width = |hints: &[widgets::Hint]| -> usize {
        hints
            .iter()
            .map(|(k, l)| cells(k) + 1 + cells(l))
            .sum::<usize>()
            + hints.len().saturating_sub(1) * 2
    };
    while 1 + hints_width(&nav_hints) > avail && nav_hints.len() > 2 {
        let last = nav_hints.len() - 1;
        let drop = if nav_hints[last].0 == "q" {
            last
        } else {
            last - 1
        };
        nav_hints.remove(drop);
    }
    let mut nav = vec![Span::raw(" ")];
    nav.extend(widgets::hint_spans(t, &nav_hints));

    let mut actions = vec![Span::raw(" ")];
    actions.extend(widgets::hint_spans(
        t,
        &[
            widgets::hint("↵", "allow"),
            widgets::hint("x", "remove from policy"),
            widgets::hint("P", "allow all"),
            widgets::hint("e", "export"),
        ],
    ));

    // The outcome of a policy edit, right-aligned on the actions row: a key
    // that declines to act must not look like a key that does nothing. With
    // nothing to report, the row's spare width teaches the two glyphs that
    // are not self-evident — whole, or not at all.
    let used = line_width(&actions);
    if let Some(status) = &app.ui.export_status {
        let lower = status.to_lowercase();
        let (glyph, color) = if lower.contains("failed") || lower.contains("error") {
            ("✕ ", t.status_error)
        } else if lower.contains("cancel") {
            // Nothing happened, by request. Not a success and not a failure.
            ("· ", t.text_muted)
        } else {
            ("✓ ", t.status_good)
        };
        let room = avail.saturating_sub(used + 5);
        if room >= 12 {
            let text = widgets::ellipsise(status, room);
            let pad = avail.saturating_sub(used + 3 + cells(&text));
            actions.push(Span::raw(" ".repeat(pad)));
            actions.push(Span::styled(glyph, Style::default().fg(color).bold()));
            actions.push(Span::styled(text, Style::default().fg(color)));
        }
    } else {
        let legend = vec![Span::styled(
            "netwatch only warns, it never blocks",
            Style::default().fg(t.text_muted),
        )];
        let legend_w = line_width(&legend);
        if avail > used + legend_w + 4 {
            actions.push(Span::raw(" ".repeat(avail - used - legend_w - 1)));
            actions.extend(legend);
        }
    }

    f.render_widget(
        Paragraph::new(vec![Line::from(nav), Line::from(actions)])
            .style(Style::default().bg(t.bg))
            .block(
                Block::default()
                    .borders(Borders::TOP)
                    .border_style(Style::default().fg(t.border)),
            ),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::{last_seen_age, seen_this_session, LIVE_WITHIN_SECS};
    use crate::collectors::egress::EgressProfile;
    use std::time::SystemTime;

    fn profile_last_seen(secs_ago: u64) -> EgressProfile {
        EgressProfile {
            process: "curl".into(),
            dests: Default::default(),
            last_seen: SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(1_000_000 - secs_ago),
        }
    }

    #[test]
    fn history_is_hidden_until_it_is_asked_for() {
        // A profile last seen before this run started is baseline, not
        // traffic, and the page opens on traffic.
        let since = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        let this_session = EgressProfile {
            process: "firefox".into(),
            dests: Default::default(),
            last_seen: since + std::time::Duration::from_secs(5),
        };
        let earlier = EgressProfile {
            process: "curl".into(),
            dests: Default::default(),
            last_seen: since - std::time::Duration::from_secs(86_400),
        };
        assert!(seen_this_session(&this_session, since));
        assert!(!seen_this_session(&earlier, since));
        // A profile stamped exactly at the boundary belongs to this session:
        // the first observation of a run lands on it.
        let boundary = EgressProfile {
            process: "ssh".into(),
            dests: Default::default(),
            last_seen: since,
        };
        assert!(seen_this_session(&boundary, since));
    }

    #[test]
    fn a_process_row_says_when_it_was_last_heard_from() {
        // Profiles persist across restarts, so this page lists every program
        // ever seen. Something that ran once last week used to render exactly
        // like the browser sending right now.
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        assert_eq!(
            last_seen_age(profile_last_seen(0).last_seen, now),
            ("now".into(), true)
        );
        assert_eq!(
            last_seen_age(profile_last_seen(30).last_seen, now),
            ("30s".into(), true)
        );
        assert_eq!(
            last_seen_age(profile_last_seen(LIVE_WITHIN_SECS).last_seen, now),
            ("2m".into(), true),
            "a process between bursts is still live"
        );
        let (label, live) = last_seen_age(profile_last_seen(3600).last_seen, now);
        assert_eq!(label, "1h");
        assert!(!live, "an hour of silence is not live");
        let (label, live) = last_seen_age(profile_last_seen(86_400 * 3).last_seen, now);
        assert_eq!(label, "3d");
        assert!(!live);
    }

    #[test]
    fn a_clock_that_went_backwards_does_not_report_a_negative_age() {
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(10);
        let future = EgressProfile {
            process: "curl".into(),
            dests: Default::default(),
            last_seen: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000),
        };
        assert_eq!(last_seen_age(future.last_seen, now), ("now".into(), true));
    }

    /// The picker marks `DEFAULT_SORT` as the current order and the table is
    /// drawn in `EgressSort::default()`, so they have to be the same one.
    #[test]
    fn the_default_order_is_the_one_the_picker_marks() {
        assert_eq!(EgressSort::ALL[DEFAULT_SORT.column], EgressSort::default());
    }

    /// The sort picker hands back an index into `COLUMNS`; `app.rs` turns that
    /// index into an `EgressSort` by indexing `EgressSort::ALL`. If the two
    /// lists ever differ in length or order, picking "Risk" silently sorts by
    /// something else — a bug with no error and no panic.
    #[test]
    fn sort_columns_line_up_with_sort_modes() {
        assert_eq!(
            COLUMNS.len(),
            EgressSort::ALL.len(),
            "COLUMNS and EgressSort::ALL must stay the same length"
        );
        for (col, mode) in COLUMNS.iter().zip(EgressSort::ALL) {
            assert_eq!(
                col.name.to_ascii_lowercase(),
                mode.label().to_ascii_lowercase(),
                "column {:?} does not name the mode it selects ({:?})",
                col.name,
                mode.label()
            );
        }
    }
    use super::*;

    fn policy(rules: &[(&str, ProcessRule)]) -> crate::collectors::egress::EgressPolicy {
        let mut policy = crate::collectors::egress::EgressPolicy::default();
        for (name, rule) in rules {
            policy.process.insert(name.to_string(), rule.clone());
        }
        policy
    }

    /// claude has a rule for one of its two names, curl one destination and no
    /// rule, firefox two and no rule.
    fn app_with_traffic() -> App {
        let mut app = App::prepare_with_config(crate::config::NetwatchConfig::default());
        let mut p = crate::collectors::egress::EgressProfiler::new();
        let now = SystemTime::now() + std::time::Duration::from_secs(1);
        for (process, name, ip) in [
            ("claude", "api.example.net", "192.0.2.1"),
            ("claude", "telemetry.example.net", "192.0.2.2"),
            ("curl", "mirror.example.net", "192.0.2.3"),
            ("firefox", "a.example.org", "192.0.2.4"),
            ("firefox", "b.example.org", "192.0.2.5"),
        ] {
            p.record_for_test(process, ip, 443, Some(name.into()), now);
        }
        p.set_policy(Some(policy(&[(
            "claude",
            ProcessRule {
                allow_sni: vec!["api.example.net".into()],
                ..Default::default()
            },
        )])));
        app.egress_profiler = p;
        app.ui.egress_collapsed.expand_all();
        app
    }

    fn names(app: &App) -> (Vec<String>, usize) {
        let (rows, split) = listed(app);
        let names = rows
            .iter()
            .map(|r| match r {
                EgressRow::Process { profile, .. } => profile.process.clone(),
                EgressRow::Dest { process, label, .. } => format!("{process} {label}"),
                EgressRow::Earlier { .. } => "earlier".into(),
            })
            .collect();
        (names, split)
    }

    /// What the policy does not cover is first, a program with no rule as one
    /// row, and `↵` offers what the row says.
    #[test]
    fn what_the_policy_does_not_cover_is_listed_to_review() {
        let mut app = app_with_traffic();
        let (rows, split) = names(&app);
        assert_eq!(
            rows[..split],
            [
                "claude telemetry.example.net",
                "curl mirror.example.net",
                "firefox"
            ]
            .map(String::from)
        );
        assert_eq!(rows[split..], ["claude", "claude api.example.net"]);
        let summary: String = summary_line(&app, &visible_rows(&app))
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect();
        assert!(
            summary.contains("3 to review")
                && summary.contains("1 new destination, 2 programs with no rule"),
            "{summary}"
        );

        // One destination is offered alone, a program whole.
        let one = proposal(&app).unwrap();
        assert_eq!(one.rule.allow_sni, ["telemetry.example.net"]);
        app.ui.scroll.egress_scroll = 2;
        let all = proposal(&app).unwrap();
        assert_eq!(all.rule.allow_sni, ["a.example.org", "b.example.org"]);

        toggle_fold(&mut app);
        assert_eq!(names(&app).1, 5, "firefox opened to its two destinations");
        app.ui.scroll.egress_scroll = 4;
        toggle_fold(&mut app);
        assert_eq!(app.ui.scroll.egress_scroll, 2, "back on firefox");
        assert_eq!(names(&app).1, 3);
    }

    /// Without a policy nothing is to review: the one list says what was seen.
    #[test]
    fn without_a_policy_there_is_nothing_to_review() {
        let mut app = app_with_traffic();
        app.egress_profiler.set_policy(None);
        assert_eq!(names(&app).1, 0);
        assert!(names(&app).0.len() >= 8);
    }

    /// A click lands on the row drawn under it, in both lists.
    #[test]
    fn a_click_finds_the_row_that_was_drawn() {
        use ratatui::{backend::TestBackend, Terminal};
        let app = app_with_traffic();
        let area = Rect::new(0, 0, 145, 42);
        let mut terminal = Terminal::new(TestBackend::new(145, 42)).unwrap();
        terminal.draw(|f| render(f, &app, area)).unwrap();
        let buf = terminal.backend().buffer();
        let rows = names(&app).0;
        let mut hit = Vec::new();
        for y in 0..42 {
            let Some(at) = row_at(&app, area, y) else {
                continue;
            };
            let line: String = (0..145).map(|x| buf[(x, y)].symbol()).collect();
            let last = rows[at.index].rsplit(' ').next().unwrap();
            assert!(line.contains(last), "row {y} is not {last}: {line}");
            hit.push(at.index);
        }
        assert_eq!(hit, (0..rows.len()).collect::<Vec<_>>());
    }

    /// The preview is the rule as it will be: old entries, new ones marked, and
    /// nothing longer than its panel.
    #[test]
    fn the_preview_marks_what_is_new() {
        let t = crate::theme::by_name("default");
        let old = ProcessRule {
            allow_sni: (0..30).map(|i| format!("h{i}.example")).collect(),
            allow_ports: vec![443],
            ..Default::default()
        };
        let proposal = Proposal {
            process: "my tool".into(),
            dest: Some("new.example".into()),
            rule: ProcessRule {
                allow_sni: vec!["new.example".into()],
                allow_ports: vec![443],
                ..Default::default()
            },
        };
        for height in 1..40 {
            let (lines, added) = change_lines(&t, &proposal, Some(&old), height);
            assert_eq!(added, 1);
            let text: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
            assert_eq!(text[0], "  [process.\"my tool\"]");
            assert_eq!(
                text.iter()
                    .filter(|l| l.starts_with('+'))
                    .collect::<Vec<_>>(),
                ["+   \"new.example\","],
                "{height}"
            );
            // Three more go under it.
            assert!(
                height < 11 || lines.len() + 3 <= height,
                "{height}: {text:?}"
            );
        }
    }

    /// The tab counts what the policy ignored, and does not call the policy
    /// clean: a rule with a typo in it can admit traffic.
    #[test]
    fn a_policy_with_unknown_keys_is_counted_and_not_called_clean() {
        use crate::collectors::egress::EgressPolicy;
        use crate::config::{ConfigWarning, ConfigWarningKind, NetwatchConfig};
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        let shown = |app: &App| summary_line(app, &[]).to_string();

        app.egress_profiler.set_policy(Some(Default::default()));
        assert!(shown(&app).contains("● nothing to review"));

        let warning = ConfigWarning {
            file: "egress-policy.toml".into(),
            kind: ConfigWarningKind::UnknownKey("stirct".into()),
        };
        app.egress_profiler.set_policy(Some(EgressPolicy {
            load_warnings: vec![warning.clone()],
            ..Default::default()
        }));
        let title = shown(&app);
        assert!(title.contains("1 unknown key in"), "{title}");
        assert!(!title.contains('●'), "{title}");

        app.egress_profiler.set_policy(Some(EgressPolicy {
            load_warnings: vec![warning.clone(), warning],
            ..Default::default()
        }));
        assert!(shown(&app).contains("2 unknown keys"));
    }

    /// No capture means no rates, which means no bytes. Showing "0 B" would
    /// assert that nothing was sent; "—" says we don't know.
    #[test]
    fn zero_volume_renders_as_unknown_not_zero() {
        assert_eq!(vol(0), "—");
        assert_eq!(vol(1536), "2 KB");
    }

    #[test]
    fn human_bytes_reaches_gigabytes() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2 * 1024 * 1024), "2.0 MB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GB");
    }

    #[test]
    fn truncate_marks_elision() {
        assert_eq!(truncate("short", 9), "short");
        assert_eq!(truncate("Microsoft Corporation", 9), "Microsof…");
    }

    /// Process rows said "last seen" and destination rows said "seconds
    /// connected" in one column, so `now` sat above `11.2d` for one program.
    #[test]
    fn a_destination_and_its_process_age_the_same_way() {
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        let seen = now - std::time::Duration::from_secs(300);
        assert_eq!(last_seen_age(seen, now), ("5m".into(), false));
        assert_eq!(last_seen_age(now, now), ("now".into(), true));
    }
}
