use crate::app::{sort_columns_for_tab, App, InterfaceFilter, Tab};
use crate::collectors::pulse::Way;
use crate::collectors::traffic::InterfaceTraffic;
use crate::platform::InterfaceInfo;
use crate::sort::{
    apply_direction, cmp_case_insensitive, cmp_f64, cmp_ip, SortColumn, TabSortState,
};
use crate::ui::{text::truncate_end, widgets};
use ratatui::{
    prelude::*,
    widgets::{Cell, Paragraph, Row, Table},
};

pub const COLUMNS: &[SortColumn] = &[
    SortColumn { name: "Iface" },
    SortColumn { name: "IP" },
    SortColumn { name: "Role" },
    SortColumn { name: "RX/s" },
    SortColumn { name: "TX/s" },
    SortColumn { name: "RX Total" },
    SortColumn { name: "TX Total" },
];

pub const DEFAULT_SORT: TabSortState = TabSortState {
    column: 3, // RX/s desc by default
    ascending: false,
};

pub fn sort_interfaces(
    interfaces: &mut [InterfaceTraffic],
    tab: Tab,
    column: usize,
    ascending: bool,
    interface_info: &[crate::platform::InterfaceInfo],
) {
    let cols = sort_columns_for_tab(tab);
    let col_name = cols.get(column).map(|c| c.name).unwrap_or("");

    interfaces.sort_by(|a, b| {
        let info_a = interface_info.iter().find(|i| i.name == a.name);
        let info_b = interface_info.iter().find(|i| i.name == b.name);
        let ord = match col_name {
            "Interface" | "Name" | "Iface" => cmp_case_insensitive(&a.name, &b.name),
            "IP Address" | "IPv4" | "IP" => {
                let ip_a = info_a.and_then(|i| i.ipv4.as_deref()).unwrap_or("");
                let ip_b = info_b.and_then(|i| i.ipv4.as_deref()).unwrap_or("");
                cmp_ip(ip_a, ip_b)
            }
            "Role" => cmp_case_insensitive(
                role_for_iface(&a.name, interface_info),
                role_for_iface(&b.name, interface_info),
            ),
            "RX/s" | "Rx Rate" | "RX B/s" => cmp_f64(a.rx_rate, b.rx_rate),
            "TX/s" | "Tx Rate" | "TX B/s" => cmp_f64(a.tx_rate, b.tx_rate),
            "RX Total" | "Rx Total" => a.rx_bytes_total.cmp(&b.rx_bytes_total),
            "TX Total" | "Tx Total" => a.tx_bytes_total.cmp(&b.tx_bytes_total),
            _ => std::cmp::Ordering::Equal,
        };
        apply_direction(ord, ascending)
    });
}

/// The table's rows, in the order drawn: filtered, sorted, and under the order
/// the tab opens on with loopback last.
fn listed(app: &App) -> Vec<InterfaceTraffic> {
    // Once per render of this tab is the budget; the Arc on the read path
    // keeps the other callers cheap.
    let mut rows: Vec<InterfaceTraffic> = (*app.traffic.interfaces()).clone();
    apply_filter(&mut rows, app);
    if let Some(state) = app.ui.sort_states.get(&Tab::Interfaces) {
        sort_interfaces(
            &mut rows,
            Tab::Interfaces,
            state.column,
            state.ascending,
            &app.interface_info,
        );
        if *state == DEFAULT_SORT {
            rows.sort_by_key(|i| role_for(&i.name, None) == "loopback");
        }
    }
    rows
}

fn selected(app: &App, rows: usize) -> usize {
    app.ui
        .selected_interface
        .unwrap_or(0)
        .min(rows.saturating_sub(1))
}

/// Where `↵` goes: the connections from the selected interface's address.
pub fn connections_filter(app: &App) -> Option<String> {
    let rows = listed(app);
    let iface = rows.get(selected(app, rows.len()))?;
    let info = info_of(app, &iface.name)?;
    let addr = info.ipv4.as_ref().or(info.ipv6.as_ref())?;
    Some(format!("local:{addr}"))
}

fn info_of<'a>(app: &'a App, name: &str) -> Option<&'a InterfaceInfo> {
    app.interface_info.iter().find(|i| i.name == name)
}

/// Rows the panels under the table need.
const DETAIL_MIN_ROWS: u16 = 13;
const SIGNAL_ROWS: u16 = 6;

/// The table is as tall as its rows and no taller, within what the screen can
/// give it: the graph is the panel that can use the rest.
fn table_height(rows: usize, area_height: u16) -> u16 {
    let detail = if area_height < 30 {
        11
    } else {
        DETAIL_MIN_ROWS
    };
    // header 3, chips 1, footer 3
    let room = area_height.saturating_sub(3 + 1 + 3 + detail);
    let wanted = (rows.max(1) as u16).saturating_add(3);
    wanted.min(room).max(4)
}

pub fn render(f: &mut Frame, app: &App, area: Rect) {
    let rows = listed(app);
    let at = selected(app, rows.len());
    let (header, rest) = widgets::take_top(area, 3);
    let (chips, rest) = widgets::take_top(rest, 1);
    let (body, footer) = widgets::take_top(rest, rest.height.saturating_sub(3));
    let (table, detail) = widgets::take_top(body, table_height(rows.len(), area.height));

    widgets::render_header(f, app, header);
    render_chip_row(f, app, chips);
    render_table(f, app, &rows, at, table);
    let iface = rows.get(at);
    // The words fit a narrow screen; the graph beside them does not.
    let words = if detail.width >= 76 { 42 } else { detail.width };
    let cols = Layout::horizontal([Constraint::Length(words), Constraint::Min(0)]).split(detail);
    render_detail(f, app, iface, cols[0]);
    if let Some(iface) = iface {
        let signal = app
            .caches
            .signal_history
            .get(&iface.name)
            .filter(|h| !h.is_empty() && cols[1].height >= DETAIL_MIN_ROWS + SIGNAL_ROWS);
        let signal_h = if signal.is_some() { SIGNAL_ROWS } else { 0 };
        let (graph, link) = widgets::take_top(cols[1], cols[1].height - signal_h);
        if graph.width >= 20 {
            crate::ui::dashboard::render_throughput(
                f,
                app,
                graph,
                crate::ui::dashboard::Throughput {
                    name: "",
                    rx: app.traffic_signal(&[iface], Way::Rx),
                    tx: app.traffic_signal(&[iface], Way::Tx),
                    rx_rate: iface.rx_rate,
                    tx_rate: iface.tx_rate,
                    badge: None,
                },
            );
        }
        if let Some(history) = signal {
            render_signal(f, app, link, iface.signal_dbm, history);
        }
    }
    let hints = vec![
        widgets::hint("f", "filter"),
        widgets::hint("s", "sort"),
        widgets::hint("t", "scale"),
        widgets::hint("↵", "its connections"),
    ];
    widgets::render_footer(f, app, footer, hints);
}

/// Rows the table draws under the current filter, so the cursor can be
/// clamped to them rather than to every interface.
pub fn visible_count(app: &App) -> usize {
    let mut interfaces: Vec<InterfaceTraffic> = (*app.traffic.interfaces()).clone();
    apply_filter(&mut interfaces, app);
    interfaces.len()
}

fn apply_filter(interfaces: &mut Vec<InterfaceTraffic>, app: &App) {
    interfaces.retain(|i| {
        let info = app.interface_info.iter().find(|info| info.name == i.name);
        let is_up = info.map(|inf| inf.is_up).unwrap_or(false);
        let has_traffic = crate::ui::widgets::interface_recently_active(i);
        let role = role_for(&i.name, info.and_then(|inf| inf.is_wireless));
        match app.ui.interface_filter {
            InterfaceFilter::Active => is_up && has_traffic,
            InterfaceFilter::All => true,
            // `ethernet/wifi` is the unknown-platform fallback — include it so
            // the Wi-Fi chip still works when detection isn't available.
            InterfaceFilter::Wifi => role == "wifi" || role == "ethernet/wifi",
            InterfaceFilter::Vpn => role == "vpn",
            InterfaceFilter::Idle => !has_traffic,
        }
    });
}

fn render_chip_row(f: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let interfaces = app.traffic.interfaces();

    let counts = chip_counts(&interfaces, app);
    let chips: [(InterfaceFilter, usize); 5] = [
        (InterfaceFilter::Active, counts.active),
        (InterfaceFilter::All, counts.all),
        (InterfaceFilter::Wifi, counts.wifi),
        (InterfaceFilter::Vpn, counts.vpn),
        (InterfaceFilter::Idle, counts.idle),
    ];

    let mut spans: Vec<Span> = vec![Span::styled(" show  ", Style::default().fg(t.text_muted))];

    for (filter, count) in chips.iter() {
        let label = match filter {
            InterfaceFilter::Wifi | InterfaceFilter::Vpn => filter.label().to_string(),
            _ => format!("{} {}", filter.label(), count),
        };
        let active = *filter == app.ui.interface_filter;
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
        spans.push(Span::raw(" "));
    }

    spans.push(Span::raw("  "));
    spans.push(Span::styled("f cycles", Style::default().fg(t.text_muted)));

    let row1 = Line::from(spans);
    let row2 = Line::from(vec![Span::raw("")]);

    f.render_widget(Paragraph::new(vec![row1, row2]), area);
}

struct ChipCounts {
    active: usize,
    all: usize,
    wifi: usize,
    vpn: usize,
    idle: usize,
}

fn chip_counts(interfaces: &[InterfaceTraffic], app: &App) -> ChipCounts {
    let mut counts = ChipCounts {
        active: 0,
        all: interfaces.len(),
        wifi: 0,
        vpn: 0,
        idle: 0,
    };
    for i in interfaces {
        let info = app.interface_info.iter().find(|info| info.name == i.name);
        let is_up = info.map(|inf| inf.is_up).unwrap_or(false);
        let has_traffic = crate::ui::widgets::interface_recently_active(i);
        let role = role_for(&i.name, info.and_then(|inf| inf.is_wireless));
        if is_up && has_traffic {
            counts.active += 1;
        }
        if role == "wifi" || role == "ethernet/wifi" {
            counts.wifi += 1;
        }
        if role == "vpn" {
            counts.vpn += 1;
        }
        if !has_traffic {
            counts.idle += 1;
        }
    }
    counts
}

/// Columns of the table, in order: header, width, right-aligned.
const COLS: [(&str, u16, bool); 9] = [
    ("  iface", 14, false),
    ("address", 16, false),
    ("link", 18, false),
    ("rx/s", 10, true),
    ("tx/s", 10, true),
    (" of link speed", 16, false),
    ("errors", 7, true),
    ("drops", 8, true),
    // Whatever is left.
    ("", 0, false),
];
const SPARK: usize = 8;
/// What the graph at the end of a row covers.
const SPARK_SPAN: std::time::Duration = std::time::Duration::from_secs(60);
/// Cells of the bar under `of link speed`, and what follows it.
const BAR: usize = 8;

/// Columns that stay at `width`. The drops-first order is what a narrow
/// screen can best do without; the detail panel has all of it.
fn kept(width: u16) -> [bool; COLS.len()] {
    let mut keep = [true; COLS.len()];
    let used = |keep: &[bool; COLS.len()]| -> u16 {
        COLS.iter()
            .zip(keep)
            .filter(|(_, k)| **k)
            .map(|(c, _)| c.1 + 1)
            .sum()
    };
    // The graph wants twelve columns.
    keep[SPARK] = used(&keep) + 12 <= width;
    for drop in [6, 7, 5] {
        if used(&keep) <= width {
            break;
        }
        keep[drop] = false;
    }
    keep
}

/// Signal in the words the Wi-Fi rule uses: at its threshold it is weak.
fn signal_word(dbm: i32, weak_at: f64) -> &'static str {
    match f64::from(dbm) - weak_at {
        d if d <= 0.0 => "weak",
        d if d < 10.0 => "fair",
        _ => "good",
    }
}

/// Bits a second over what the link is rated for. A radio takes turns, so
/// both directions count against it; a cable carries each on its own.
fn link_share(iface: &InterfaceTraffic, wifi: bool, bps: u64) -> f64 {
    let bytes = if wifi {
        iface.rx_rate + iface.tx_rate
    } else {
        iface.rx_rate.max(iface.tx_rate)
    };
    (bytes * 8.0 / bps as f64).clamp(0.0, 1.0)
}

fn link_speed(bps: u64) -> String {
    let mbps = bps as f64 / 1e6;
    if mbps >= 1000.0 {
        format!("{} Gb/s", mbps / 1000.0)
    } else {
        format!("{mbps:.0} Mb/s")
    }
}

fn render_table(f: &mut Frame, app: &App, rows: &[InterfaceTraffic], at: usize, area: Rect) {
    let t = &app.theme;
    let counts = chip_counts(&app.traffic.interfaces(), app);
    let down = app.interface_info.iter().filter(|i| !i.is_up).count();
    let mut meta = format!("{} active · {} idle", counts.active, counts.idle);
    if down > 0 {
        meta.push_str(&format!(" · {down} down"));
    }
    let inner = widgets::Panel::new("interfaces")
        .meta(meta)
        .fit(area.width)
        .render(f, t, area)
        .inner(Margin::new(1, 0));
    if inner.height < 2 {
        return;
    }
    let keep = kept(inner.width);
    let line = |cells: Vec<Cell<'static>>| {
        Row::new(
            cells
                .into_iter()
                .zip(keep)
                .filter(|(_, k)| *k)
                .map(|(c, _)| c),
        )
    };
    let widths = COLS.iter().zip(keep).filter(|(_, k)| *k).map(|(c, _)| {
        if c.1 == 0 {
            Constraint::Min(0)
        } else {
            Constraint::Length(c.1)
        }
    });
    let cell = |text: String, right: bool, color: Color| {
        let line = Line::styled(text, Style::default().fg(color));
        Cell::from(if right {
            line.alignment(Alignment::Right)
        } else {
            line
        })
    };
    let recent = app.graph_span(SPARK_SPAN).at(app.graph_now());
    let recent = format!("  {}", widgets::last(recent));
    let header = line(
        COLS.iter()
            .enumerate()
            .map(|(i, (name, _, right))| {
                let name = if i == SPARK { &recent } else { *name };
                cell(name.to_string(), *right, t.text_muted)
            })
            .collect(),
    );

    // Scroll so the selection stays on screen when there are more interfaces
    // than rows: hosts with many VLANs or NICs (#66).
    let visible = usize::from(inner.height - 1);
    let top = crate::ui::tree::window_top(at, rows.len(), visible);
    let body = rows
        .iter()
        .enumerate()
        .skip(top)
        .take(visible)
        .map(|(i, iface)| {
            let info = info_of(app, &iface.name);
            let up = info.is_some_and(|i| i.is_up);
            let active = up && widgets::interface_recently_active(iface);
            let main = if active || i == at {
                t.text_primary
            } else {
                t.text_muted
            };
            let role = role_for(&iface.name, info.and_then(|i| i.is_wireless));
            let link = match (up, iface.signal_dbm) {
                (false, _) => format!("{role} · down"),
                (true, Some(dbm)) => format!("{role} · {dbm} dBm"),
                _ => role.to_string(),
            };
            let share = match role {
                "loopback" => " no limit".to_string(),
                _ => match crate::platform::link_speed_bps(&iface.name).filter(|_| up) {
                    Some(bps) => {
                        let share = link_share(iface, role == "wifi", bps);
                        let on = (share * BAR as f64).ceil() as usize;
                        format!(
                            " {}{} {:>3.0}%",
                            "■".repeat(on),
                            "·".repeat(BAR - on),
                            share * 100.0
                        )
                    }
                    None => format!(" {}", widgets::NO_VALUE),
                },
            };
            let count = |n: u64| {
                let color = if n > 0 { t.text_primary } else { t.text_muted };
                cell(widgets::format_count(n as usize), true, color)
            };
            let rate = |v: f64, color| {
                let color = if v > 0.0 { color } else { t.text_muted };
                cell(widgets::format_bytes_rate(v), true, color)
            };
            line(vec![
                Cell::from(Line::from(vec![
                    Span::styled(
                        if i == at { "▸ " } else { "  " },
                        Style::default().fg(t.brand),
                    ),
                    Span::styled(iface.name.clone(), Style::default().fg(main).bold()),
                ])),
                cell(
                    info.and_then(|i| i.ipv4.clone())
                        .unwrap_or_else(|| widgets::NO_VALUE.into()),
                    false,
                    main,
                ),
                cell(
                    link,
                    false,
                    if up { t.text_secondary } else { t.text_muted },
                ),
                rate(iface.rx_rate, t.rx_rate),
                rate(iface.tx_rate, t.tx_rate),
                cell(share, false, t.text_secondary),
                count(iface.rx_errors + iface.tx_errors),
                count(iface.rx_drops + iface.tx_drops),
                Cell::default(),
            ])
            .style(if i == at {
                Style::default().bg(t.selection_bg)
            } else {
                Style::default()
            })
        });
    f.render_widget(Table::new(body, widths).header(header), inner);

    if keep[SPARK] {
        let x = COLS[..SPARK].iter().map(|c| c.1 + 1).sum::<u16>() + 2;
        let w = inner.width - x;
        for (y, iface) in rows.iter().skip(top).take(visible).enumerate() {
            let both = app.traffic_signal(&[iface], Way::Both);
            let at = Rect::new(inner.x + x, inner.y + 1 + y as u16, w, 1);
            crate::ui::processes::render_spark(f, app, at, both);
        }
    }

    if rows.is_empty() {
        f.render_widget(
            Paragraph::new("  No interface matches this filter. f shows the next one.")
                .style(Style::default().fg(t.text_muted)),
            Rect::new(inner.x, inner.y + 1, inner.width, 1),
        );
    }
}

/// Whether a local endpoint is on this interface. A host has several IPv6
/// addresses on one link and only one is on record, so the network half of it
/// is what is compared.
fn is_local_to(info: &InterfaceInfo, local: &str) -> bool {
    use std::net::IpAddr;
    let Some(ip) = crate::app::addr_parts(local)
        .0
        .and_then(|ip| ip.split('%').next()?.parse::<IpAddr>().ok())
    else {
        return false;
    };
    match ip.to_canonical() {
        IpAddr::V4(ip) => info.ipv4.as_deref() == Some(ip.to_string().as_str()),
        IpAddr::V6(ip) => info
            .ipv6
            .as_deref()
            .and_then(|a| {
                a.split(['%', '/'])
                    .next()?
                    .parse::<std::net::Ipv6Addr>()
                    .ok()
            })
            .is_some_and(|a| a == ip || (a.segments()[..4] == ip.segments()[..4])),
    }
}

/// Programs with a connection from this interface, the busiest first:
/// `(name, bytes a second, connections)`.
fn users(app: &App, info: &InterfaceInfo) -> Vec<(String, f64, usize)> {
    let mut by_name: std::collections::HashMap<String, (f64, usize)> = Default::default();
    for c in app.connection_collector.connections().iter() {
        if c.process_name.is_none()
            || c.state == "LISTEN"
            || c.state == "CLOSED"
            || !is_local_to(info, &c.local_addr)
        {
            continue;
        }
        let name = c.process_name.clone().unwrap_or_default();
        let at = by_name.entry(name).or_default();
        at.0 += c.rx_rate.unwrap_or(0.0) + c.tx_rate.unwrap_or(0.0);
        at.1 += 1;
    }
    let mut out: Vec<_> = by_name.into_iter().map(|(n, (r, c))| (n, r, c)).collect();
    out.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    out
}

fn render_detail(f: &mut Frame, app: &App, iface: Option<&InterfaceTraffic>, area: Rect) {
    let t = &app.theme;
    let info = iface.and_then(|i| info_of(app, &i.name));
    let role = iface.map_or("", |i| role_for(&i.name, info.and_then(|i| i.is_wireless)));
    let mut panel = widgets::Panel::new(iface.map_or("detail".into(), |i| i.name.clone()));
    if !role.is_empty() {
        panel = panel.meta(role.to_string());
    }
    let inner = panel
        .fit(area.width)
        .render(f, t, area)
        .inner(Margin::new(1, 0));
    let Some(iface) = iface else { return };
    let muted = Style::default().fg(t.text_muted);
    let width = usize::from(inner.width);
    let kv = |k: &str, v: String| {
        Line::from(vec![
            Span::styled(format!("{k:<10}"), muted),
            Span::styled(
                truncate_end(&v, width.saturating_sub(10)).to_string(),
                Style::default().fg(t.text_primary),
            ),
        ])
    };

    let mut groups: Vec<Vec<Line>> = Vec::new();
    let mut link = Vec::new();
    // No line for what the platform does not report.
    if let Some(bps) = crate::platform::link_speed_bps(&iface.name) {
        link.push(kv("speed", link_speed(bps)));
    }
    if let Some(dbm) = iface.signal_dbm {
        let weak = app.diagnose.engine.settings().thresholds.wifi_rssi_dbm;
        link.push(kv(
            "signal",
            format!("{dbm} dBm, {}", signal_word(dbm, weak)),
        ));
    }
    if let Some(mtu) = info.and_then(|i| i.mtu) {
        link.push(kv("mtu", mtu.to_string()));
    }
    if let Some(mac) = info.and_then(|i| i.mac.clone()) {
        link.push(kv("mac", mac));
    }
    groups.push(link);

    let mut addresses = Vec::new();
    if let Some(ip) = info.and_then(|i| i.ipv4.clone()) {
        addresses.push(kv("ipv4", ip));
    }
    if let Some(ip) = info.and_then(|i| i.ipv6.clone()) {
        addresses.push(kv("ipv6", ip));
    }
    if app.default_route_dev.as_deref() == Some(iface.name.as_str()) {
        let config = &app.config_collector.config;
        if let Some(gateway) = &config.gateway {
            addresses.push(kv("gateway", gateway.clone()));
        }
        if !config.dns_servers.is_empty() {
            addresses.push(kv("dns", config.dns_servers.join(", ")));
        }
    }
    groups.push(addresses);

    let count = |rx: u64, tx: u64| match rx + tx {
        0 => "0".to_string(),
        _ => format!(
            "{} received, {} sent",
            widgets::format_count(rx as usize),
            widgets::format_count(tx as usize)
        ),
    };
    groups.push(vec![
        kv(
            "received",
            widgets::format_bytes_total(iface.rx_bytes_total),
        ),
        kv("sent", widgets::format_bytes_total(iface.tx_bytes_total)),
        kv("errors", count(iface.rx_errors, iface.tx_errors)),
        kv("drops", count(iface.rx_drops, iface.tx_drops)),
    ]);
    groups.retain(|g| !g.is_empty());

    let facts: usize = groups.iter().map(Vec::len).sum();
    // Blanks between the groups while there is room for what is under them.
    let spaced = usize::from(inner.height) >= facts + groups.len() + 3;
    let mut lines: Vec<Line> = Vec::new();
    for group in groups {
        if spaced && !lines.is_empty() {
            lines.push(Line::default());
        }
        lines.extend(group);
    }

    let users = info.map(|i| users(app, i)).unwrap_or_default();
    let room = usize::from(inner.height).saturating_sub(lines.len() + usize::from(spaced) + 1);
    if room >= 1 && !users.is_empty() {
        if spaced {
            lines.push(Line::default());
        }
        let measured = users.iter().any(|u| u.1 > 0.0);
        let label = if measured { "now" } else { "connections" };
        lines.push(Line::styled(
            format!("who is using it{label:>w$}", w = width.saturating_sub(15)),
            muted,
        ));
        let weight = |u: &(String, f64, usize)| if measured { u.1 } else { u.2 as f64 };
        let most = users.first().map_or(1.0, weight).max(1.0);
        let shown = if users.len() <= room {
            users.len()
        } else {
            room - 1
        };
        let name_w = width.saturating_sub(BAR + 12);
        for u in &users[..shown] {
            let name = truncate_end(&u.0, name_w).to_string();
            let pad = name_w.saturating_sub(crate::ui::text::width(&name)) + 1;
            let on = (weight(u) / most * BAR as f64).round() as usize;
            let value = if measured {
                widgets::format_bytes_rate(u.1)
            } else {
                u.2.to_string()
            };
            lines.push(Line::from(vec![
                Span::styled(name, Style::default().fg(t.text_secondary)),
                Span::raw(" ".repeat(pad)),
                Span::styled("■".repeat(on), Style::default().fg(t.neutral())),
                Span::styled("·".repeat(BAR - on), Style::default().fg(t.border)),
                Span::styled(format!("{value:>11}"), Style::default().fg(t.text_primary)),
            ]));
        }
        if shown < users.len() {
            lines.push(Line::styled(format!("{} more", users.len() - shown), muted));
        }
    }
    f.render_widget(Paragraph::new(lines), inner);
}

/// The floor of a signal graph. A radio hears nothing under it.
pub const SIGNAL_FLOOR_DBM: i32 = -100;
const SIGNAL_SECS: u64 = 300;

fn render_signal(
    f: &mut Frame,
    app: &App,
    area: Rect,
    now: Option<i32>,
    history: &std::collections::VecDeque<u64>,
) {
    let t = &app.theme;
    let muted = Style::default().fg(t.text_muted);
    let span = app.graph_span_since(
        app.session_started_at,
        std::time::Duration::from_secs(SIGNAL_SECS),
    );
    let window = span.at(app.graph_now());
    let inner = widgets::Panel::new("signal")
        .meta(widgets::last(window))
        .fit(area.width)
        .render(f, t, area)
        .inner(Margin::new(1, 0));
    const VALUE: u16 = 14;
    if inner.width < VALUE + 10 || inner.height < 2 {
        return;
    }
    let plot = Rect::new(inner.x, inner.y, inner.width - VALUE, inner.height - 1);
    let slots = usize::from(plot.width) * crate::graph::samples_per_column(app.graph_style);
    let trace = crate::graph::Trace::single(
        app.graph_now(),
        span,
        slots,
        app.tick_signal(history.iter().copied()),
        // −40 dBm is as strong as it gets beside the access point.
        |_| (-40 - SIGNAL_FLOOR_DBM) as u64,
    );
    crate::graph::show_trace(
        f.buffer_mut(),
        plot,
        &trace,
        0,
        app.graph_style,
        t.neutral(),
        app.graph_opts(),
    );
    if let Some(dbm) = now {
        let weak = app.diagnose.engine.settings().thresholds.wifi_rssi_dbm;
        for (y, text, style) in [
            (
                0,
                format!("{dbm} dBm"),
                Style::default().fg(t.text_primary).bold(),
            ),
            (1, signal_word(dbm, weak).to_string(), muted),
        ] {
            f.render_widget(
                Paragraph::new(text)
                    .style(style)
                    .alignment(Alignment::Right),
                Rect::new(plot.right(), plot.y + y, VALUE, 1),
            );
        }
    }
    f.render_widget(
        Paragraph::new(crate::graph::time_axis(plot.width, window.as_secs())).style(muted),
        Rect::new(plot.x, plot.bottom(), plot.width, 1),
    );
}

// ── helpers ─────────────────────────────────────────────────

/// Classify an interface for display. Special-purpose interfaces are
/// recognized by name (loopback, VPN tunnels, bridges, Apple-specific virtual
/// links); for physical adapters we consult the OS-provided wireless flag
/// rather than guessing from the name prefix. macOS in particular hands out
/// `en*` to both Wi-Fi and USB-Ethernet adapters, so name alone is wrong.
///
/// `is_wireless == None` means the platform layer couldn't tell — we fall
/// back to the hedged `ethernet/wifi` label for `en*`/`wlan*` names so
/// behaviour matches the pre-detection world for unsupported platforms.
pub fn role_for(name: &str, is_wireless: Option<bool>) -> &'static str {
    if name == "lo0" || name == "lo" {
        return "loopback";
    }
    if name.starts_with("utun") || name.starts_with("tun") || name.starts_with("wg") {
        return "vpn";
    }
    if name.starts_with("anpi") {
        return "apple";
    }
    if name.starts_with("ap") {
        return "ap";
    }
    if name.starts_with("bridge") {
        return "bridge";
    }
    if name.starts_with("awdl") {
        return "awdl";
    }
    if name.starts_with("llw") {
        return "llw";
    }
    match is_wireless {
        Some(true) => "wifi",
        Some(false) => "ethernet",
        None => {
            if name.starts_with("en") || name.starts_with("wlan") || name.starts_with("wlp") {
                "ethernet/wifi"
            } else {
                "—"
            }
        }
    }
}

/// Convenience: look up the role from `interface_info` by name. Returns the
/// `None`-fallback role when the interface isn't in the slice.
pub fn role_for_iface(
    name: &str,
    interface_info: &[crate::platform::InterfaceInfo],
) -> &'static str {
    let is_wireless = interface_info
        .iter()
        .find(|i| i.name == name)
        .and_then(|i| i.is_wireless);
    role_for(name, is_wireless)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, rx: f64, tx: f64) -> InterfaceTraffic {
        InterfaceTraffic {
            name: name.into(),
            rx_rate: rx,
            tx_rate: tx,
            rx_bytes_total: 0,
            tx_bytes_total: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_errors: 0,
            tx_errors: 0,
            rx_drops: 1280,
            tx_drops: 0,
            signal_dbm: None,
            tx_retries: None,
            rx_history: vec![rx as u64; 30].into(),
            tx_history: vec![tx as u64; 30].into(),
            sample_times: Default::default(),
        }
    }

    fn info(name: &str, ipv4: &str, wireless: Option<bool>) -> InterfaceInfo {
        InterfaceInfo {
            name: name.into(),
            ipv4: Some(ipv4.into()),
            ipv6: Some("2001:db8:1:2::5".into()),
            mac: Some("02:00:5e:10:00:01".into()),
            mtu: Some(1500),
            is_up: true,
            is_wireless: wireless,
        }
    }

    /// Loopback carries more than the link on many machines, and is never what
    /// the reader came for. An order they pick is kept.
    #[test]
    fn loopback_is_last_until_the_reader_sorts() {
        let mut app = App::prepare_with_config(crate::config::NetwatchConfig::default());
        app.interface_info = vec![
            info("lo", "127.0.0.1", None),
            info("wlan0", "192.0.2.4", Some(true)),
        ];
        app.traffic
            .publish_for_test(vec![iface("lo", 900.0, 900.0), iface("wlan0", 10.0, 1.0)]);
        app.ui.interface_filter = InterfaceFilter::All;
        app.ui.sort_states.insert(Tab::Interfaces, DEFAULT_SORT);
        let names =
            |app: &App| -> Vec<String> { listed(app).into_iter().map(|i| i.name).collect() };
        assert_eq!(names(&app), ["wlan0", "lo"]);
        assert_eq!(connections_filter(&app).as_deref(), Some("local:192.0.2.4"));
        let by_tx = TabSortState {
            column: 4,
            ascending: false,
        };
        app.ui.sort_states.insert(Tab::Interfaces, by_tx);
        assert_eq!(names(&app), ["lo", "wlan0"]);
    }

    /// A radio shares its rate between the directions, a cable does not.
    #[test]
    fn a_links_share_depends_on_what_the_link_is() {
        let i = iface("x", 5e6, 5e6);
        assert_eq!(link_share(&i, true, 100_000_000), 0.8);
        assert_eq!(link_share(&i, false, 100_000_000), 0.4);
        assert_eq!(link_speed(866_000_000), "866 Mb/s");
        assert_eq!(link_speed(2_500_000_000), "2.5 Gb/s");
    }

    #[test]
    fn signal_is_weak_where_the_rule_says_so() {
        assert_eq!(signal_word(-54, -70.0), "good");
        assert_eq!(signal_word(-65, -70.0), "fair");
        assert_eq!(signal_word(-70, -70.0), "weak");
    }

    #[test]
    fn a_connection_belongs_to_the_interface_it_leaves_from() {
        let wlan = info("wlan0", "192.0.2.4", Some(true));
        assert!(is_local_to(&wlan, "192.0.2.4:51000"));
        assert!(is_local_to(&wlan, "[::ffff:192.0.2.4]:51000"));
        assert!(is_local_to(&wlan, "[2001:db8:1:2::ffff]:51000"));
        assert!(!is_local_to(&wlan, "[2001:db8:1:3::5]:51000"));
        assert!(!is_local_to(&wlan, "127.0.0.1:51000"));
        assert!(!is_local_to(&wlan, "*:68"));
    }

    /// What a narrow screen drops is in the panel under the table.
    #[test]
    fn a_narrow_table_keeps_its_rates() {
        for width in [76, 100, 116, 141, 167] {
            let keep = kept(width);
            assert!(keep[..5].iter().all(|k| *k), "{width}");
            let used: u16 = COLS
                .iter()
                .zip(keep)
                .filter(|(_, k)| *k)
                .map(|(c, _)| c.1 + 1)
                .sum();
            assert!(used <= width, "{width}: {used}");
        }
        assert_eq!(kept(141), [true; COLS.len()]);
    }

    #[test]
    fn role_for_uses_wireless_flag_over_name_prefix() {
        // The bug from issue #30: USB-Ethernet adapters land on `en*` names
        // but are wired. With the OS-provided flag we now classify correctly.
        assert_eq!(role_for("en0", Some(true)), "wifi");
        assert_eq!(role_for("en7", Some(false)), "ethernet");
        assert_eq!(role_for("wlan0", Some(true)), "wifi");
    }

    #[test]
    fn role_for_special_names_ignore_wireless_flag() {
        // Loopback / VPN / bridge classification is name-driven; even if a
        // platform mislabels them, we shouldn't promote them to wifi/ethernet.
        assert_eq!(role_for("lo0", Some(true)), "loopback");
        assert_eq!(role_for("utun3", Some(false)), "vpn");
        assert_eq!(role_for("bridge0", Some(false)), "bridge");
        assert_eq!(role_for("awdl0", None), "awdl");
        assert_eq!(role_for("anpi0", None), "apple");
    }

    #[test]
    fn role_for_unknown_wireless_falls_back_to_hedge() {
        // When the platform can't tell us, keep the pre-detection behavior so
        // the Wi-Fi filter chip still matches `en*`/`wlan*` adapters.
        assert_eq!(role_for("en0", None), "ethernet/wifi");
        assert_eq!(role_for("wlan0", None), "ethernet/wifi");
        assert_eq!(role_for("somethingelse", None), "—");
    }
}
