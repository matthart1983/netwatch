//! What an issue means to the person reading it, and what will close it, in
//! words. The rule ids and metric names stay in the pane's last section and in
//! the report, which are what a bug report or a script quotes.

use crate::diagnose::issue::{round_for_display, Evidence, Issue, Predicate, Verify};

fn amount(v: f64, unit: &str) -> String {
    let gap = unit.starts_with("ms") || matches!(unit, "dBm" | "B");
    format!(
        "{}{}{unit}",
        round_for_display(v),
        if gap { " " } else { "" }
    )
}

/// `1.2 → 40 ms` against a baseline, `40 ms` without one.
pub fn change(e: &Evidence) -> String {
    let now = amount(e.value, &e.unit);
    match e.baseline {
        Some(b) => format!("{} → {now}", round_for_display(b)),
        None => now,
    }
}

/// What a socket's verdict means for the program that owns it. `None` for a
/// verdict that asks for nothing.
pub fn socket(
    verdict: crate::diagnose::detectors::SocketVerdict,
    rtt_ms: Option<f64>,
) -> Option<String> {
    use crate::diagnose::detectors::SocketVerdict as V;
    Some(match verdict {
        V::ZeroWindow => {
            "the receiver has no room left, so the sender waits until it reads".to_string()
        }
        V::RetransBurst => "data has to be sent again, so it stalls and slows down".to_string(),
        V::Bufferbloat => match rtt_ms {
            Some(ms) => format!(
                "it is sending, and replies take {}: they wait behind its own queue",
                amount(ms, "ms")
            ),
            None => "it is sending, and replies wait behind its own queue".to_string(),
        },
        V::Congestion => "it slowed itself down after losing packets".to_string(),
        V::ReceiverLimited | V::AppLimited | V::Ok => return None,
    })
}

/// What the issue does to whoever uses this machine. `None` for a rule with
/// nothing written for it, which a test does not allow in the catalogue.
pub fn impact(issue: &Issue) -> Option<String> {
    let e = issue.headline();
    let now = e.map_or_else(|| "longer".to_string(), |e| amount(e.value, &e.unit));
    let usual = e
        .and_then(|e| e.baseline.map(|b| amount(b, &e.unit)))
        .map(|b| format!(" It normally takes {b}."))
        .unwrap_or_default();
    let subject = issue.subject.label();
    Some(match issue.rule.as_str() {
        "dns.slow_resolver" => format!("Every new hostname waits {now}.{usual}"),
        "dns.failing" => format!("Some names do not resolve: {now} of lookups fail."),
        "dns.truncation_retry" => {
            format!("{now} of answers come back cut short, and those names are asked for again.")
        }
        "dns.hijack_suspect" => {
            format!("This resolver and a second one give different answers, {now} of the time.")
        }
        "gateway.unreachable" => {
            "The router does not answer. Nothing past it can be reached until it does.".into()
        }
        "gateway.rtt_spike" => {
            format!("The router takes {now} to answer, and everything past it waits.{usual}")
        }
        "link.down" => format!("{subject} has no link, so nothing can be sent over it."),
        "iface.errors" => {
            format!("{subject} is damaging or dropping packets, which slows every connection on it.")
        }
        "iface.saturated" => {
            format!("{subject} is full: {now} of its capacity is in use, so other traffic queues.")
        }
        "wifi.weak_signal" => {
            "The Wi-Fi signal is weak, so the link slows down and resends more.".into()
        }
        "path.changed" => format!("Traffic to {subject} takes a different route than it did."),
        "path.high_loss" => format!("{now} of packets are lost on the way to {subject}."),
        "path.rtt_spike" => format!("{subject} takes {now} to answer.{usual}"),
        "tcp.bufferbloat_local" => {
            format!("Uploads from here fill a queue, and every reply waits {now} longer.")
        }
        "tcp.bufferbloat_remote" => {
            format!("Replies on this connection take {now}, stuck behind data still queued.")
        }
        "tcp.retrans_burst" => {
            "Data on this connection has to be sent again, so it stalls and slows down.".into()
        }
        "tcp.zero_window" => {
            "The receiver has no room left, so the sender has to stop until it reads.".into()
        }
        "tcp.connect_failures" => {
            format!("New connections are being refused or timing out, {now}.")
        }
        "tcp.timewait_exhaustion" => format!(
            "Closed connections still hold {now} of the ports for new ones. When they run out, new connections fail."
        ),
        "pmtu.blackhole" => {
            "Small packets arrive and large ones vanish, so connections open and then hang.".into()
        }
        "nat.symmetric" => {
            "Each destination sees this machine at a different port, so direct peer-to-peer \
             connections may fail."
                .into()
        }
        "ipv6.broken" => {
            "IPv6 does not work here. Programs that try it first wait before using IPv4.".into()
        }
        "captive.portal" => "A sign-in page answers in place of the internet.".into(),
        "target.resolve_failed" => {
            format!("{subject} cannot be reached: its name does not resolve.")
        }
        "target.connect_failed" => {
            format!("{subject} cannot be reached: the connection is not accepted.")
        }
        "target.tls_failed" => {
            format!("{subject} cannot be used: the secure connection does not set up.")
        }
        "target.http_error" => format!("{subject} answers, but with an error."),
        "target.slow_stage" => format!("{subject} answers slower than it usually does."),
        "egress.drift" => {
            "A program is using a destination it had not used before. Nothing is blocked.".into()
        }
        "egress.policy_violation" => {
            "A program is using a destination your policy does not allow. Nothing is blocked."
                .into()
        }
        _ => return None,
    })
}

/// When the issue closes itself: `dns answers in under 5 ms for 60 s`.
pub fn closes_when(v: &Verify) -> String {
    let what = match v.metric.as_str() {
        "dns.rtt_p50" => "dns answers in",
        "dns.cycle_failure_rate" => "lookups that fail are",
        "dns.tc_rate" => "answers cut short are",
        "dns.answer_mismatch" => "answers that differ are",
        "gateway.loss" => "loss to the router is",
        "gateway.rtt_sigma" => "the router's round trip is",
        "iface.fault_ratio" => "errors and drops are",
        "iface.utilisation" => "use of the link is",
        "wifi.rssi" => "the signal is",
        "path.hop_loss" => "loss on the path is",
        "path.rtt_sigma" => "the round trip is",
        "tcp.loaded_rtt_delta" => "the wait added by uploads is",
        "tcp.socket_rtt" => "this connection's round trip is",
        "tcp.retrans_rate" => "segments sent again are",
        "tcp.connect_failure_rate" => "failed connections are",
        "tcp.timewait_pct" => "ports held by closed connections are",
        "ipv6.probe_loss" => "loss over ipv6 is",
        "target.worst_stage_sigma" => "its slowest stage is",
        // Yes or no, so a number would say less than the words.
        other => {
            let done = match other {
                "path.hop_changes" => "the route has not changed again",
                "iface.carrier" => "the link is up",
                "tcp.rwnd" => "the receiver has room",
                "pmtu.transfer_ok" => "large packets get through",
                "nat.symmetric" => "every destination sees the same port",
                "captive.probe_204" => "the internet answers itself",
                "target.resolve_ok" => "the name resolves",
                "target.connect_ok" => "the connection is accepted",
                "target.tls_ok" => "the secure connection sets up",
                "target.http_ok" => "it answers without an error",
                "egress.new_destinations" => "no new destination is in use",
                "egress.denied_flows" => "no destination outside the policy is in use",
                _ => return v.label(),
            };
            return format!("{done} for {} s", v.hold_secs);
        }
    };
    let side = match v.predicate {
        Predicate::Below => "under",
        Predicate::Above => "over",
    };
    let limit = match v.unit.as_str() {
        "σ" => format!("{}σ above normal", round_for_display(v.threshold)),
        unit => amount(v.threshold, unit),
    };
    format!("{what} {side} {limit} for {} s", v.hold_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnose::rules;

    /// A rule added to the catalogue needs its words, or the pane would open
    /// on nothing and close on a metric name.
    #[test]
    fn every_rule_says_what_it_means_and_when_it_closes() {
        let (engine, _) = crate::diagnose::fixture::run();
        let mut issue = engine.primary()[0].clone();
        for rule in rules::CATALOGUE {
            issue.rule = rule.id.into();
            assert!(impact(&issue).is_some(), "{}", rule.id);
            let verify = rules::default_verify(rule.id).unwrap();
            let words = closes_when(&verify);
            assert_ne!(words, verify.label(), "{}", rule.id);
            assert!(!words.contains(&verify.metric), "{words}");
        }
    }

    #[test]
    fn the_words_carry_the_numbers() {
        let (engine, _) = crate::diagnose::fixture::run();
        let dns = engine
            .primary()
            .into_iter()
            .find(|i| i.rule == "dns.slow_resolver")
            .unwrap();
        assert_eq!(
            impact(dns).unwrap(),
            "Every new hostname waits 40 ms. It normally takes 1.2 ms."
        );
        assert_eq!(change(dns.headline().unwrap()), "1.2 → 40 ms");
        assert_eq!(
            closes_when(&dns.verify),
            "dns answers in under 5 ms for 60 s"
        );
    }
}
