//! Egress tab — per-process egress profiles and policy drift.
//!
//! Shows what each process talks to (SNI / ASN / port) as learned by the
//! `EgressProfiler`, and — when an `egress-policy.toml` is loaded — whether
//! each destination is within the declared allowlist. Read-only: the linter
//! warns, it never blocks.
//!
//! The data is a tree (process → destinations) and is rendered as one. The
//! flat table this replaced repeated the process name on every row, spent a
//! whole column restating the destination as an IP, and showed a raw
//! observation count that was really a dwell time in seconds.

use crate::app::App;
use crate::collectors::egress::{EgressDest, EgressProfile, Verdict};
use crate::state::EgressSort;
use crate::ui::text::truncate_end as truncate;
use crate::ui::widgets;
use ratatui::{
    prelude::*,
    widgets::{Block, Borders, Cell, Paragraph, Row, Table},
};
use std::time::SystemTime;

const SPARK: &[char] = &['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
/// Rows of chrome above the table body: tab bar (3) + table border + header.
const HEADER_ROWS: u16 = widgets::ATTRIBUTION_HEADER_ROWS;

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
    },
    /// A destination beneath the process above it.
    Dest {
        process: &'a str,
        label: &'a str,
        dest: &'a EgressDest,
        verdict: Verdict,
    },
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

/// Flatten the profiles into the visible row list, honouring filter,
/// collapse state and sort. Public so the mouse handler maps clicks against
/// exactly the rows the renderer drew.
pub fn visible_rows(app: &App) -> Vec<EgressRow<'_>> {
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

    let mut rows = Vec::new();
    for (profile, dests) in groups {
        let collapsed = app.ui.egress_collapsed.is_collapsed(&profile.process);
        let bytes_out = dests.iter().map(|(_, d, _)| d.bytes_out).sum();
        let bytes_in = dests.iter().map(|(_, d, _)| d.bytes_in).sum();
        let worst = dests
            .iter()
            .map(|(_, _, v)| v.clone())
            .min_by_key(verdict_rank)
            .unwrap_or(Verdict::NoPolicy);
        rows.push(EgressRow::Process {
            profile,
            dests: dests.len(),
            bytes_out,
            bytes_in,
            activity: merged_activity(&dests),
            worst,
            collapsed,
        });
        if !collapsed {
            for (label, dest, verdict) in dests {
                rows.push(EgressRow::Dest {
                    process: &profile.process,
                    label,
                    dest,
                    verdict,
                });
            }
        }
    }
    rows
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

/// Block sparkline over a byte series, scaled to its own max.
fn spark(samples: &[u64], width: usize) -> String {
    if samples.is_empty() || width == 0 {
        return String::new();
    }
    let tail = &samples[samples.len().saturating_sub(width)..];
    let max = *tail.iter().max().unwrap_or(&0);
    if max == 0 {
        // All-zero is a real answer — a flat floor, not an empty cell.
        return SPARK[0].to_string().repeat(tail.len());
    }
    tail.iter()
        .map(|v| {
            let idx = ((*v as f64 / max as f64) * (SPARK.len() - 1) as f64).round() as usize;
            SPARK[idx.min(SPARK.len() - 1)]
        })
        .collect()
}

/// Dwell rendered as a duration. `count` adds one per connection per ~1 s
/// tick, so it is seconds for one connection at a time and runs fast for
/// several — showing it as a bare number reads as a request count, which it
/// is not.
fn dwell(count: u64) -> String {
    match count {
        0 => "—".into(),
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m", s / 60),
        s if s < 86_400 => format!("{:.1}h", s as f64 / 3600.0),
        s => format!("{:.1}d", s as f64 / 86_400.0),
    }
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
    match rows.get(sel)? {
        EgressRow::Process { profile, .. } => Some(profile.process.clone()),
        EgressRow::Dest { process, .. } => Some(process.to_string()),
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

/// Rows the panels under the tree take: the detail pane and the warnings.
fn below_tree(app: &App) -> (u16, u16) {
    let warn_h = if app.egress_profiler.recent_violation_count() > 0 {
        6
    } else {
        0
    };
    let detail_h = if app.ui.egress_detail { 7 } else { 0 };
    (detail_h, warn_h)
}

/// Height of the tree panel: every row the detail pane and the warnings
/// leave, so the page's boxes reach the footer.
fn tree_height(area: Rect, below: u16) -> u16 {
    area.height.saturating_sub(HEADER_ROWS + below + 3).max(5)
}

pub fn render(f: &mut Frame, app: &App, area: Rect) {
    let (detail_h, warn_h) = below_tree(app);
    let has_warnings = warn_h > 0;
    let tree_h = tree_height(area, detail_h + warn_h);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(HEADER_ROWS), // header and attribution coverage
            Constraint::Length(tree_h),      // tree
            Constraint::Length(detail_h),    // detail pane (d)
            Constraint::Length(warn_h),      // warnings
            Constraint::Length(3),           // footer
        ])
        .split(area);

    render_header(f, app, chunks[0]);
    render_tree(f, app, chunks[1]);
    if app.ui.egress_detail {
        render_detail(f, app, chunks[2]);
    }
    if has_warnings {
        render_warnings(f, app, chunks[3]);
    }
    render_footer(f, app, chunks[4]);
}

fn render_header(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let rows = visible_rows(app);
    let procs = rows
        .iter()
        .filter(|r| matches!(r, EgressRow::Process { .. }))
        .count();
    let dests: usize = rows
        .iter()
        .filter_map(|r| match r {
            EgressRow::Process { dests, .. } => Some(*dests),
            _ => None,
        })
        .sum();
    let out: u64 = rows
        .iter()
        .filter_map(|r| match r {
            EgressRow::Process { bytes_out, .. } => Some(*bytes_out),
            _ => None,
        })
        .sum();
    // The counts the policy analysis called critical, on the default screen:
    // what was never checked, what a complete policy failed to declare, and
    // what is admitted ASN-wide.
    let Tally {
        undeclared,
        no_rule,
        asn_wide,
        drift,
    } = tally(&rows);

    let mut extra = vec![
        Span::raw("  "),
        Span::styled("egress", Style::default().fg(t.title()).bold()),
        Span::raw(format!("  {procs} processes · {dests} destinations")),
    ];
    // Note: on a narrow terminal the tab bar consumes this row entirely, so
    // the same figures are repeated in the panel title, which always has
    // room. This line is the bonus on a wide terminal, not the only copy.
    if out > 0 {
        extra.push(Span::raw("  ·  "));
        extra.push(Span::styled(
            format!("{} out", human_bytes(out)),
            Style::default().fg(t.text_primary),
        ));
    }
    if app.egress_profiler.has_policy() {
        if drift > 0 {
            extra.push(Span::styled(
                format!("  ·  {drift} drift"),
                Style::default().fg(t.status_error).bold(),
            ));
        }
        if undeclared > 0 {
            extra.push(Span::styled(
                format!("  ·  {undeclared} undeclared"),
                Style::default().fg(t.status_error).bold(),
            ));
        }
        if no_rule > 0 {
            extra.push(Span::styled(
                format!("  ·  {no_rule} unchecked"),
                Style::default().fg(t.status_warn).bold(),
            ));
        }
        if asn_wide > 0 {
            extra.push(Span::styled(
                format!("  ·  {asn_wide} ASN-wide"),
                Style::default().fg(t.status_warn).bold(),
            ));
        }
        if let Some(unknown) = unknown_policy_keys(app) {
            extra.push(Span::styled(
                format!("  ·  policy: {unknown}"),
                Style::default().fg(t.status_warn).bold(),
            ));
        } else if drift == 0 && undeclared == 0 && no_rule == 0 && asn_wide == 0 {
            extra.push(Span::styled(
                "  ·  policy: all precise",
                Style::default().fg(t.status_good),
            ));
        }
    } else {
        extra.push(Span::styled(
            "  ·  observe only (no policy)",
            Style::default().fg(t.text_muted),
        ));
    }
    widgets::render_attribution_header(f, app, area, extra);
}

/// How many keys the policy file sets that it does not read, when there are any.
/// This outranks "all precise": `allow_snis` for `allow_sni` is a rule that
/// restricts no name, so a policy with a typo in it has not earned that claim.
fn unknown_policy_keys(app: &App) -> Option<String> {
    let count = app
        .egress_profiler
        .policy_warnings()
        .iter()
        .filter(|w| matches!(w.kind, crate::config::ConfigWarningKind::UnknownKey(_)))
        .count();
    (count > 0).then(|| {
        let keys = if count == 1 { "key" } else { "keys" };
        format!("{count} unknown {keys}")
    })
}

/// The attention counts, shared by the header line and the panel title so
/// the two can never disagree.
///
/// `undeclared` and `no_rule` are the same underlying absence read under
/// different policies, and they are counted separately on purpose: one is a
/// finding the operator asked for, the other is coverage they haven't
/// claimed yet. Both are per *process*; `asn_wide` is per destination,
/// because breadth is a property of the individual match.
struct Tally {
    undeclared: usize,
    no_rule: usize,
    asn_wide: usize,
    /// Destinations outside the allowlist. Counted here because the summary
    /// used to omit it entirely, and a screen whose only finding was drift
    /// rendered "all precise" in the good colour directly above a red
    /// `✗ drift` row. A reassuring summary contradicting the alarming detail
    /// is the one failure a policy linter cannot afford.
    drift: usize,
}

fn tally(rows: &[EgressRow<'_>]) -> Tally {
    let mut out = Tally {
        undeclared: 0,
        no_rule: 0,
        asn_wide: 0,
        drift: 0,
    };
    for r in rows {
        match r {
            EgressRow::Process {
                worst: Verdict::Undeclared,
                ..
            } => out.undeclared += 1,
            EgressRow::Process {
                worst: Verdict::NoRule,
                ..
            } => out.no_rule += 1,
            EgressRow::Dest {
                verdict: Verdict::Asn(_),
                ..
            } => out.asn_wide += 1,
            EgressRow::Dest {
                verdict: Verdict::Drift,
                ..
            } => out.drift += 1,
            _ => {}
        }
    }
    out
}

/// The counts that decide whether the operator needs to care, rendered for
/// the panel title. Kept separate from the header so a narrow terminal —
/// where the tab bar eats the header row — still shows them.
fn summary_line(app: &App, rows: &[EgressRow<'_>]) -> Line<'static> {
    let t = &app.theme;
    let procs = rows
        .iter()
        .filter(|r| matches!(r, EgressRow::Process { .. }))
        .count();
    let dests: usize = rows
        .iter()
        .filter_map(|r| match r {
            EgressRow::Process { dests, .. } => Some(*dests),
            _ => None,
        })
        .sum();
    let out: u64 = rows
        .iter()
        .filter_map(|r| match r {
            EgressRow::Process { bytes_out, .. } => Some(*bytes_out),
            _ => None,
        })
        .sum();
    let Tally {
        undeclared,
        no_rule,
        asn_wide,
        drift,
    } = tally(rows);

    let mut spans = vec![
        Span::styled(" egress ", Style::default().fg(t.title()).bold()),
        Span::styled(
            format!("· {procs} processes · {dests} destinations"),
            Style::default().fg(t.text_muted),
        ),
    ];
    // Say what is not on screen. A filtered list that does not admit it is
    // filtered is how someone concludes a program never phoned home.
    let hidden = hidden_history_count(app);
    if hidden > 0 {
        spans.push(Span::styled(
            format!(" · {hidden} from earlier sessions hidden"),
            Style::default().fg(t.text_muted),
        ));
    }
    if out > 0 {
        spans.push(Span::styled(
            format!(" · {} out", human_bytes(out)),
            Style::default().fg(t.text_primary),
        ));
    }
    if app.egress_profiler.has_policy() {
        if drift > 0 {
            spans.push(Span::styled(
                format!(" · {drift} drift"),
                Style::default().fg(t.status_error).bold(),
            ));
        }
        if undeclared > 0 {
            spans.push(Span::styled(
                format!(" · {undeclared} undeclared"),
                Style::default().fg(t.status_error).bold(),
            ));
        }
        if no_rule > 0 {
            spans.push(Span::styled(
                format!(" · {no_rule} unchecked"),
                Style::default().fg(t.status_warn).bold(),
            ));
        }
        if asn_wide > 0 {
            spans.push(Span::styled(
                format!(" · {asn_wide} ASN-wide"),
                Style::default().fg(t.status_warn).bold(),
            ));
        }
        if let Some(unknown) = unknown_policy_keys(app) {
            spans.push(Span::styled(
                format!(" · {unknown}"),
                Style::default().fg(t.status_warn).bold(),
            ));
        } else if drift == 0 && undeclared == 0 && no_rule == 0 && asn_wide == 0 {
            spans.push(Span::styled(
                " · all precise",
                Style::default().fg(t.status_good),
            ));
        }
    } else {
        spans.push(Span::styled(
            " · observe only",
            Style::default().fg(t.text_muted),
        ));
    }
    spans.push(Span::raw(" "));
    Line::from(spans)
}

/// The table's inner rect — shared with the mouse handler so a click maps to
/// the row the user actually sees (the lesson from issue #28).
pub fn table_inner_area(app: &App, area: Rect) -> Rect {
    let (detail_h, warn_h) = below_tree(app);
    let tree_h = tree_height(area, detail_h + warn_h);
    Rect {
        x: area.x + 1,
        y: area.y + HEADER_ROWS + 1,
        width: area.width.saturating_sub(2),
        height: tree_h.saturating_sub(2),
    }
}

fn render_tree(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let rows = visible_rows(app);

    if rows.is_empty() {
        let msg = if app.ui.egress_filter_active.is_some() {
            "No destinations match the filter.\n\nPress / to edit it, Esc to clear."
        } else {
            "No egress observed yet.\n\nTraffic to external hosts will appear here, grouped by \
             process. SNI is read from the cleartext TLS/QUIC ClientHello — no decryption needed."
        };
        f.render_widget(
            Paragraph::new(msg)
                .style(Style::default().fg(t.text_muted))
                .block(widgets::panel_block(t)),
            area,
        );
        return;
    }

    let body = area.height.saturating_sub(3) as usize;
    let selected = app
        .ui
        .scroll
        .egress_scroll
        .min(rows.len().saturating_sub(1));
    let start = (selected + 1).saturating_sub(body.max(1));
    let spark_w = 7usize;
    let now = SystemTime::now();

    let mut lines: Vec<Row> = Vec::new();
    for (i, row) in rows.iter().enumerate().skip(start).take(body) {
        let is_sel = i == selected;
        let bg = if is_sel { t.selection_bg } else { t.bg };
        lines.push(match row {
            EgressRow::Process {
                profile,
                dests,
                bytes_out,
                bytes_in,
                activity,
                worst,
                collapsed,
            } => {
                let chevron = if *collapsed { "▶" } else { "▼" };
                let (vcol, vtext) = verdict_style(t, worst, true);
                let (age, live) = last_seen_age(profile.last_seen, now);
                // A process nobody has heard from is still worth listing —
                // its baseline is what drift is measured against — but it is
                // not what someone scanning this page is looking for.
                let name_style = Style::default()
                    .fg(if live { t.text_primary } else { t.text_muted })
                    .bg(bg)
                    .add_modifier(if live {
                        Modifier::BOLD
                    } else {
                        Modifier::empty()
                    });
                Row::new(vec![
                    Cell::from(format!("{chevron} {}", profile.process)).style(name_style),
                    Cell::from(format!(
                        "{dests} dest{}",
                        if *dests == 1 { "" } else { "s" }
                    ))
                    .style(Style::default().fg(t.text_muted).bg(bg)),
                    Cell::from(vol(*bytes_out)).style(Style::default().fg(t.tx_rate).bg(bg)),
                    Cell::from(vol(*bytes_in)).style(Style::default().fg(t.rx_rate).bg(bg)),
                    Cell::from(spark(activity, spark_w))
                        .style(Style::default().fg(t.text_secondary).bg(bg)),
                    Cell::from(age).style(
                        Style::default()
                            .fg(if live { t.neutral() } else { t.text_muted })
                            .bg(bg),
                    ),
                    Cell::from(vtext).style(Style::default().fg(vcol).bg(bg)),
                ])
            }
            EgressRow::Dest {
                label,
                dest,
                verdict,
                ..
            } => {
                // host:port in one cell — the form everyone reads. The IP is
                // only shown when it adds something, i.e. when the label is
                // a name rather than the address itself.
                let endpoint = format!("    {}:{}", label, dest.port);
                let (vcol, vtext) = verdict_style(t, verdict, false);
                let (age, live) = last_seen_age(dest.last_seen, now);
                Row::new(vec![
                    Cell::from(endpoint).style(Style::default().fg(t.text_primary).bg(bg)),
                    Cell::from(if dest.last_ip == *label {
                        String::new()
                    } else {
                        dest.last_ip.clone()
                    })
                    .style(Style::default().fg(t.text_muted).bg(bg)),
                    Cell::from(vol(dest.bytes_out)).style(Style::default().fg(t.tx_rate).bg(bg)),
                    Cell::from(vol(dest.bytes_in)).style(Style::default().fg(t.rx_rate).bg(bg)),
                    Cell::from(spark(
                        &dest.activity.iter().copied().collect::<Vec<_>>(),
                        spark_w,
                    ))
                    .style(Style::default().fg(t.text_secondary).bg(bg)),
                    Cell::from(age).style(
                        Style::default()
                            .fg(if live { t.neutral() } else { t.text_muted })
                            .bg(bg),
                    ),
                    Cell::from(vtext).style(Style::default().fg(vcol).bg(bg)),
                ])
            }
        });
    }

    let header = Row::new(vec![
        "process / destination",
        "ip",
        "out",
        "in",
        "activity",
        "seen",
        "policy",
    ])
    .style(Style::default().fg(t.text_muted));

    let shown = lines.len();
    let right = format!(
        " {}–{} of {}  sort: {}{} ",
        (start + 1).min(rows.len()),
        start + shown,
        rows.len(),
        app.ui.egress_sort.label(),
        app.ui
            .egress_filter_active
            .as_deref()
            .map(|x| format!("  filter:\"{x}\""))
            .unwrap_or_default()
    );

    f.render_widget(
        Table::new(
            lines,
            [
                Constraint::Min(34),    // process / destination
                Constraint::Length(16), // IP
                Constraint::Length(9),  // out
                Constraint::Length(9),  // in
                Constraint::Length(8),  // activity
                Constraint::Length(7),  // active
                // 12 fits the longest verdict, `✗ undeclared` — at 11 it
                // rendered as "✗ undeclare", which reads as a rendering bug
                // on the column whose whole job is to be believed.
                Constraint::Length(12), // policy
            ],
        )
        .header(header)
        .block(
            widgets::panel_block(t)
                .title_top(summary_line(app, &rows))
                .title_top(
                    Line::from(Span::styled(right, Style::default().fg(t.text_muted)))
                        .right_aligned(),
                ),
        ),
        area,
    );
}

/// Colour + text for a verdict. `~ asn` and `— no rule` are deliberately
/// styled as warnings rather than neutral: both mean "admitted without
/// really being checked", which a tick would hide.
fn verdict_style(t: &crate::theme::Theme, v: &Verdict, rollup: bool) -> (Color, String) {
    match v {
        Verdict::Sni | Verdict::Ip => (t.status_good, v.label().to_string()),
        Verdict::Asn(org) => (
            t.status_warn,
            if rollup {
                "⚠ asn-wide".to_string()
            } else {
                format!("~ {}", truncate(org, 9))
            },
        ),
        Verdict::Ech => (t.status_warn, v.label().to_string()),
        Verdict::Blocked(_) => (t.status_error, v.label().to_string()),
        Verdict::Drift => (t.status_error, v.label().to_string()),
        Verdict::NoRule => (t.status_warn, v.label().to_string()),
        // A finding, not a gap — the policy said it was complete.
        Verdict::Undeclared => (t.status_error, v.label().to_string()),
        Verdict::NoPolicy => (t.text_muted, v.label().to_string()),
    }
}

fn render_detail(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let rows = visible_rows(app);
    let sel = app
        .ui
        .scroll
        .egress_scroll
        .min(rows.len().saturating_sub(1));
    let block = widgets::panel_block(t).title(" detail ");
    let inner = block.inner(area);
    f.render_widget(block, area);

    let Some(row) = rows.get(sel) else { return };
    let lines: Vec<Line> = match row {
        EgressRow::Process {
            profile,
            dests,
            bytes_out,
            bytes_in,
            worst,
            ..
        } => vec![
            kv(t, "process", profile.process.clone()),
            kv(t, "destinations", format!("{dests}")),
            kv(
                t,
                "volume",
                format!("{} out · {} in", vol(*bytes_out), vol(*bytes_in)),
            ),
            kv(t, "worst verdict", worst.label().to_string()),
        ],
        EgressRow::Dest {
            label,
            dest,
            verdict,
            ..
        } => {
            // The whole point of the pane: the untruncated name.
            let mut v = vec![
                kv(t, "destination", format!("{}:{}", label, dest.port)),
                kv(
                    t,
                    "address",
                    format!(
                        "{}{}",
                        if dest.last_ip.is_empty() {
                            "—"
                        } else {
                            &dest.last_ip
                        },
                        dest.asn_org
                            .as_deref()
                            .map(|a| format!("   ASN  {a}"))
                            .unwrap_or_default()
                    ),
                ),
                kv(
                    t,
                    "volume",
                    format!("{} out · {} in", vol(dest.bytes_out), vol(dest.bytes_in)),
                ),
                kv(
                    t,
                    "active",
                    format!(
                        "{}   ECH  {}",
                        dwell(dest.count),
                        if dest.ech { "yes" } else { "no" }
                    ),
                ),
            ];
            v.push(match verdict {
                Verdict::Asn(org) => Line::from(vec![
                    Span::styled(
                        format!("{:<14}", "verdict"),
                        Style::default().fg(t.text_muted),
                    ),
                    Span::styled(
                        format!("~ asn — admitted by autonomous system \"{org}\", not by name."),
                        Style::default().fg(t.status_warn),
                    ),
                ]),
                other => kv(t, "verdict", other.label().to_string()),
            });
            v
        }
    };
    f.render_widget(
        Paragraph::new(lines).style(Style::default().bg(t.bg)),
        inner,
    );
}

fn kv(t: &crate::theme::Theme, k: &str, v: String) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{k:<14}"), Style::default().fg(t.text_muted)),
        Span::styled(v, Style::default().fg(t.text_primary)),
    ])
}

fn render_warnings(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let block = widgets::panel_block(t)
        .border_style(Style::default().fg(t.status_error))
        .title(" Recent drift ");
    let inner = block.inner(area);
    f.render_widget(block, area);
    let lines: Vec<Line> = app
        .egress_profiler
        .recent_violations()
        .take(inner.height as usize)
        .map(|v| {
            Line::from(vec![
                Span::styled(
                    format!("{:<20}", truncate(&v.process, 20)),
                    Style::default().fg(t.text_primary),
                ),
                Span::styled(
                    format!("{}:{}  ", truncate(&v.dest, 34), v.port),
                    Style::default().fg(t.status_error),
                ),
                Span::styled(v.reason.clone(), Style::default().fg(t.text_muted)),
            ])
        })
        .collect();
    f.render_widget(
        Paragraph::new(lines).style(Style::default().bg(t.bg)),
        inner,
    );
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
            widgets::hint("↵", "add to policy"),
            widgets::hint("x", "remove from policy"),
            widgets::hint("P", "add all"),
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
        let legend = vec![
            Span::styled("~ asn", Style::default().fg(t.status_warn)),
            Span::styled(
                " allowed by network, not by name   ",
                Style::default().fg(t.text_muted),
            ),
            Span::styled("—", Style::default().fg(t.status_warn)),
            Span::styled(
                " no policy rule covers it",
                Style::default().fg(t.text_muted),
            ),
        ];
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
    use super::{last_seen_age, seen_this_session, tally, EgressRow, Tally, LIVE_WITHIN_SECS};
    use crate::collectors::egress::{EgressDest, EgressProfile, Verdict};
    use std::collections::VecDeque;
    use std::time::SystemTime;

    fn dest(sni: &str) -> EgressDest {
        EgressDest {
            sni: Some(sni.to_string()),
            asn_org: None,
            port: 443,
            last_ip: "203.0.113.5".into(),
            ech: false,
            http_host: false,
            first_seen: SystemTime::UNIX_EPOCH,
            last_seen: SystemTime::UNIX_EPOCH,
            count: 1,
            bytes_out: 0,
            bytes_in: 0,
            activity: VecDeque::new(),
        }
    }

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

    /// A drift row must be counted by the summary.
    ///
    /// It was not. `Tally` counted undeclared, unchecked and ASN-wide but not
    /// drift, so a screen whose only finding was drift rendered a green
    /// "all precise" directly above a red `✗ drift` row — the summary
    /// contradicting the detail it summarises. Caught while recording the
    /// README demo, which is a poor substitute for a test, hence this one.
    #[test]
    fn tally_counts_drift_and_withholds_all_precise() {
        let ok = dest("ok.example.com");
        let bad = dest("new.example.com");
        let rows = vec![
            EgressRow::Dest {
                process: "curl",
                label: "ok.example.com",
                dest: &ok,
                verdict: Verdict::Sni,
            },
            EgressRow::Dest {
                process: "curl",
                label: "new.example.com",
                dest: &bad,
                verdict: Verdict::Drift,
            },
        ];
        let t: Tally = tally(&rows);
        assert_eq!(t.drift, 1, "drift row was not counted");
        assert_eq!(t.undeclared, 0);
        assert_eq!(t.no_rule, 0);
        assert_eq!(t.asn_wide, 0);
        // "all precise" renders only when every counter is zero, so a
        // non-zero drift count is exactly what suppresses it.
        assert!(t.drift > 0);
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

    /// The tab counts what the policy ignored, in the panel title as well because
    /// the header row is cut off in most terminals, and neither calls the policy
    /// precise: a rule with a typo in it can admit traffic.
    #[test]
    fn a_policy_with_unknown_keys_is_counted_and_not_called_precise() {
        use crate::collectors::egress::EgressPolicy;
        use crate::config::{ConfigWarning, ConfigWarningKind, NetwatchConfig};
        use ratatui::{backend::TestBackend, Terminal};
        let mut app = App::prepare_with_config(NetwatchConfig::default());
        let shown = |app: &App| {
            let title: String = summary_line(app, &[])
                .spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect();
            let mut terminal = Terminal::new(TestBackend::new(320, 8)).unwrap();
            terminal.draw(|f| render_header(f, app, f.area())).unwrap();
            let header: String = terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|c| c.symbol())
                .collect();
            (title, header)
        };

        app.egress_profiler.set_policy(Some(Default::default()));
        let (title, header) = shown(&app);
        assert!(title.contains("all precise"), "{title}");
        assert!(header.contains("policy: all precise"), "{header}");

        let warning = ConfigWarning {
            file: "egress-policy.toml".into(),
            kind: ConfigWarningKind::UnknownKey("stirct".into()),
        };
        app.egress_profiler.set_policy(Some(EgressPolicy {
            load_warnings: vec![warning.clone()],
            ..Default::default()
        }));
        let (title, header) = shown(&app);
        assert!(title.contains("1 unknown key"), "{title}");
        assert!(header.contains("policy: 1 unknown key"), "{header}");
        assert!(
            !title.contains("precise") && !header.contains("precise"),
            "{title} {header}"
        );

        app.egress_profiler.set_policy(Some(EgressPolicy {
            load_warnings: vec![warning.clone(), warning],
            ..Default::default()
        }));
        assert!(shown(&app).0.contains("2 unknown keys"));
    }

    /// `count` is ticks-since-first-seen, i.e. seconds. Rendering it raw was
    /// the bug: `31427` reads as a request count but means 8.7 hours.
    #[test]
    fn dwell_reads_as_a_duration_not_a_count() {
        assert_eq!(dwell(0), "—");
        assert_eq!(dwell(45), "45s");
        assert_eq!(dwell(600), "10m");
        assert_eq!(dwell(31_427), "8.7h");
        assert_eq!(dwell(200_000), "2.3d");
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
    fn spark_scales_to_its_own_maximum() {
        let s = spark(&[0, 50, 100], 7);
        assert_eq!(s.chars().count(), 3);
        assert_eq!(s.chars().next().unwrap(), '▁');
        assert_eq!(s.chars().last().unwrap(), '█');
    }

    /// An all-zero series is a real answer — a flat floor — not an empty
    /// cell, which would look like missing data.
    #[test]
    fn spark_renders_a_flat_floor_for_all_zero() {
        assert_eq!(spark(&[0, 0, 0], 7), "▁▁▁");
        assert_eq!(spark(&[], 7), "");
    }

    #[test]
    fn spark_shows_only_the_most_recent_window() {
        let s = spark(&[1, 2, 3, 4, 5, 6, 7, 8, 9], 4);
        assert_eq!(s.chars().count(), 4, "oldest samples are dropped");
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
