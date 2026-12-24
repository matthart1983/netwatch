//! What a packet is doing, in words.
//!
//! The Packets list, the decode under it and the conversation beside that all
//! describe the same packet, so they take their wording from here. Nothing
//! is said that the capture does not show: a segment sent twice is a resend,
//! but whether the first copy was lost or its acknowledgement was, no one on
//! this end can tell.

use crate::collectors::packets::{
    CapturedPacket, IndexSpace, Stream, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST,
    TCP_FLAG_SYN,
};
use crate::dpi::AppProtocol;
use std::collections::HashMap;

/// A segment whose data had been sent before.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Resend {
    /// The packet that first carried it.
    pub first_id: u64,
    pub after_ms: f64,
}

/// Whether a packet carries application bytes, and so uses sequence numbers.
///
/// A pure ACK carries the number the next data segment will start at, which
/// made that segment look like a resend until acknowledgements were left out.
pub fn carries_payload(pkt: &CapturedPacket) -> bool {
    pkt.tcp_flags
        .is_none_or(|f| f & (TCP_FLAG_RST | TCP_FLAG_SYN | TCP_FLAG_FIN) == 0)
        && !pkt.payload_text.is_empty()
}

/// Every resent segment in the capture, by packet id.
pub fn resends(packets: &[CapturedPacket], index_space: &IndexSpace) -> HashMap<u64, Resend> {
    type Key<'a> = (u32, &'a str, Option<u16>, u32);
    let mut first: HashMap<Key, (u64, u64)> = HashMap::new();
    let mut out = HashMap::new();
    for p in packets {
        let (Some(stream), Some(seq)) = (p.stream_index, p.tcp_seq) else {
            continue;
        };
        if !carries_payload(p) || !index_space.holds(p) {
            continue;
        }
        let (first_id, at) = *first
            .entry((stream, p.src_ip.as_str(), p.src_port, seq))
            .or_insert((p.id, p.timestamp_ns));
        if first_id != p.id {
            out.insert(
                p.id,
                Resend {
                    first_id,
                    after_ms: p.timestamp_ns.saturating_sub(at) as f64 / 1e6,
                },
            );
        }
    }
    out
}

/// `12 µs`, `24 ms`, `1.2 s`, `3 min`: a length of time that needs no
/// converting.
pub fn duration(ms: f64) -> String {
    if ms <= 0.0 {
        "0 ms".into()
    } else if ms < 0.9995 {
        format!("{:.0} µs", ms * 1000.0)
    } else if ms < 9.95 {
        format!("{ms:.1} ms")
    } else if ms < 999.5 {
        format!("{ms:.0} ms")
    } else if ms < 99_950.0 {
        format!("{:.1} s", ms / 1000.0)
    } else {
        format!("{:.0} min", ms / 60_000.0)
    }
}

/// A number the TCP summary carries, as in `Seq=518 Win=501`.
fn field<'a>(info: &'a str, name: &str) -> Option<&'a str> {
    info.split_whitespace()
        .find_map(|w| w.strip_prefix(name)?.strip_prefix('='))
}

/// How serious the words are, for their colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Warn,
    Error,
}

/// One packet's info cell: the words, and the numbers that follow them.
#[derive(Debug, Clone, PartialEq)]
pub struct Info {
    pub words: String,
    pub detail: String,
    pub tone: Tone,
}

/// What surrounds a packet that its own bytes do not say.
#[derive(Default)]
pub struct Context<'a> {
    pub resend: Option<Resend>,
    /// The packet's stream, looked up only for a reset or a close.
    pub stream: Option<&'a Stream>,
    /// How long a DNS reply took, and what its resolver usually takes.
    pub answered_ms: Option<f64>,
    pub usual_ms: Option<f64>,
}

/// Which end sent this packet, when the capture saw the connection open.
pub fn sender(pkt: &CapturedPacket, stream: Option<&Stream>) -> Option<&'static str> {
    let (ip, port) = stream?.initiator.as_ref()?;
    Some(if pkt.src_ip == *ip && pkt.src_port == Some(*port) {
        "client"
    } else {
        "server"
    })
}

/// Whether a reset turned the connection down rather than ending it: the
/// capture saw the request and no acceptance.
fn refused(pkt: &CapturedPacket, stream: Option<&Stream>) -> bool {
    sender(pkt, stream) == Some("server")
        && stream
            .and_then(|s| s.handshake.as_ref())
            .is_some_and(|h| h.syn_ack_ns.is_none())
}

/// At this many times its usual, an answer is called slow.
pub const SLOW_MULTIPLE: f64 = 3.0;

fn slow(ctx: &Context) -> bool {
    matches!((ctx.answered_ms, ctx.usual_ms), (Some(ms), Some(usual)) if usual > 0.0 && ms / usual >= SLOW_MULTIPLE)
}

fn zero_window(pkt: &CapturedPacket) -> bool {
    pkt.tcp_flags
        .is_some_and(|f| f & (TCP_FLAG_RST | TCP_FLAG_SYN | TCP_FLAG_FIN) == 0)
        && field(&pkt.info, "Win") == Some("0")
}

/// The words for a TCP packet's part in its connection, or `None` when it is
/// ordinary data and what it carries says more.
///
/// The flags come before the application, because a flow's classification
/// sticks to every later packet on it: a reset used to read `HTTPS
/// example.com`, like the request it cut short.
pub fn info(pkt: &CapturedPacket, ctx: &Context) -> Option<Info> {
    let say = |words: String, detail: String, tone| {
        Some(Info {
            words,
            detail,
            tone,
        })
    };
    if let Some(r) = ctx.resend {
        return say(
            format!("resend of #{}, {} later", r.first_id, duration(r.after_ms)),
            String::new(),
            Tone::Warn,
        );
    }
    if let Some(AppProtocol::Dns {
        qname,
        qtype,
        rcode,
    }) = &pkt.app_protocol
    {
        let kind = crate::dpi::dns::qtype_label(*qtype);
        return match rcode {
            None => say(format!("query {kind} {qname}"), String::new(), Tone::Plain),
            Some(0) => {
                let words = format!("answer {kind} {qname}");
                match (ctx.answered_ms, ctx.usual_ms) {
                    (Some(ms), Some(usual)) if slow(ctx) => say(
                        // The finding first: a narrow list cuts the end.
                        format!("slow: {}, usually {}", duration(ms), duration(usual)),
                        words,
                        Tone::Warn,
                    ),
                    (Some(ms), _) => say(words, format!("in {}", duration(ms)), Tone::Plain),
                    _ => say(words, String::new(), Tone::Plain),
                }
            }
            Some(3) => say(format!("no such name: {qname}"), String::new(), Tone::Error),
            Some(rc) => say(
                format!("{} for {qname}", crate::dpi::dns::rcode_label(*rc)),
                String::new(),
                Tone::Error,
            ),
        };
    }
    let flags = pkt.tcp_flags?;
    let who = sender(pkt, ctx.stream);
    let numbers = |names: &[(&str, &str)]| {
        names
            .iter()
            .filter_map(|(name, label)| field(&pkt.info, name).map(|v| format!("{label} {v}")))
            .collect::<Vec<_>>()
            .join("  ")
    };
    if flags & TCP_FLAG_RST != 0 {
        let words = match who {
            Some(who) if refused(pkt, ctx.stream) => format!("rst, the {who} refused"),
            Some(who) => format!("rst, the {who} closed it"),
            None => "rst, closed abruptly".into(),
        };
        return say(words, String::new(), Tone::Error);
    }
    if flags & TCP_FLAG_SYN != 0 {
        let words = if flags & TCP_FLAG_ACK != 0 {
            "syn·ack"
        } else {
            "syn"
        };
        return say(words.into(), numbers(&[("Win", "win")]), Tone::Plain);
    }
    if flags & TCP_FLAG_FIN != 0 {
        let words = match who {
            Some(who) => format!("fin, the {who} is done"),
            None => "fin".into(),
        };
        return say(words, String::new(), Tone::Plain);
    }
    if zero_window(pkt) {
        return say(
            "zero window, it can take no more data".into(),
            String::new(),
            Tone::Warn,
        );
    }
    if !carries_payload(pkt) && flags & TCP_FLAG_PSH == 0 {
        // What it acknowledges is what tells one from the next.
        return say(
            "ack".into(),
            numbers(&[("Ack", "to"), ("Win", "win")]),
            Tone::Plain,
        );
    }
    let bytes = field(&pkt.info, "Payload")?;
    say(
        format!("data, {bytes} bytes"),
        numbers(&[("Seq", "seq"), ("Win", "win")]),
        Tone::Plain,
    )
}

/// One or two sentences about the selected packet.
pub fn sentence(pkt: &CapturedPacket, ctx: &Context, from: &str, to: &str) -> (String, Tone) {
    if let Some(r) = ctx.resend {
        return (
            format!(
                "The same data as #{}, sent again {} later. {from} had not seen it acknowledged.",
                r.first_id,
                duration(r.after_ms)
            ),
            Tone::Warn,
        );
    }
    if let Some(AppProtocol::Dns { qname, rcode, .. }) = &pkt.app_protocol {
        return match rcode {
            None => (format!("Asks {to} for {qname}."), Tone::Plain),
            Some(0) => match (ctx.answered_ms, ctx.usual_ms) {
                (Some(ms), Some(usual)) if usual > 0.0 => (
                    format!(
                        "Answered in {}. This resolver usually takes {}{}.",
                        duration(ms),
                        duration(usual),
                        if slow(ctx) {
                            format!(", so {:.0} times as long", ms / usual)
                        } else {
                            String::new()
                        }
                    ),
                    if slow(ctx) { Tone::Warn } else { Tone::Plain },
                ),
                (Some(ms), _) => (format!("Answered in {}.", duration(ms)), Tone::Plain),
                _ => (
                    format!("Answers for {qname}. The query was not captured."),
                    Tone::Plain,
                ),
            },
            Some(3) => (format!("{from} says {qname} does not exist."), Tone::Error),
            Some(rc) => (
                format!(
                    "{from} could not answer for {qname}: {}.",
                    crate::dpi::dns::rcode_label(*rc)
                ),
                Tone::Error,
            ),
        };
    }
    let plain = |s: String| (s, Tone::Plain);
    let Some(flags) = pkt.tcp_flags else {
        return plain(format!("{} from {from} to {to}.", pkt.protocol));
    };
    if flags & TCP_FLAG_RST != 0 {
        return (
            if refused(pkt, ctx.stream) {
                format!("{from} refused the connection.")
            } else {
                format!("{from} closed the connection abruptly. Anything unread is lost.")
            },
            Tone::Error,
        );
    }
    if flags & TCP_FLAG_SYN != 0 {
        return plain(if flags & TCP_FLAG_ACK != 0 {
            format!("{from} accepts the connection.")
        } else {
            format!("Asks {to} to open a connection.")
        });
    }
    if flags & TCP_FLAG_FIN != 0 {
        return plain(format!("{from} has finished sending."));
    }
    if zero_window(pkt) {
        return (
            format!("{from} can take no more data until its program reads some."),
            Tone::Warn,
        );
    }
    if !carries_payload(pkt) && flags & TCP_FLAG_PSH == 0 {
        return plain(format!("{from} confirms what it has received."));
    }
    plain(format!("Data from {from} to {to}."))
}

/// Split one decoded layer into a label and lines of `name value` pairs.
///
/// The decoders write `TCP: 52344 (—) → 443 (HTTPS), Seq: 518, Flags: [PSH,
/// ACK]`. The first line is what the layer is between; the named fields go
/// under it. A comma inside a value starts no field of its own.
pub fn layer(line: &str) -> (String, Vec<String>) {
    let Some((label, rest)) = line.split_once(": ") else {
        return (String::new(), vec![line.trim().to_string()]);
    };
    if label.len() > 14 || label.starts_with(' ') {
        return (String::new(), vec![line.trim().to_string()]);
    }
    let mut parts: Vec<String> = Vec::new();
    for part in rest.split(", ") {
        let named = part
            .split_once(": ")
            .is_some_and(|(n, _)| n.len() <= 12 && n.starts_with(|c: char| c.is_ascii_uppercase()));
        match parts.last_mut() {
            Some(last) if !named => {
                last.push(' ');
                last.push_str(part);
            }
            _ => parts.push(part.to_string()),
        }
    }
    let head = parts.remove(0).replace(" (—)", "");
    let fields = parts
        .iter()
        .map(|p| match p.split_once(": ") {
            Some((n, v)) => {
                let v = v.trim_start_matches('[').trim_end_matches(']');
                let v = if n == "Flags" {
                    v.to_lowercase()
                } else {
                    v.to_string()
                };
                format!("{} {v}", n.to_lowercase())
            }
            None => p.clone(),
        })
        .collect::<Vec<_>>()
        .join(" · ");
    let mut lines = vec![head];
    if !fields.is_empty() {
        lines.push(fields);
    }
    (label.to_lowercase(), lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::packets::PacketCollector;

    fn demo() -> (PacketCollector, Vec<CapturedPacket>) {
        let c = PacketCollector::default();
        c.seed_demo_capture();
        let p = c.get_packets().clone();
        (c, p)
    }

    #[test]
    fn a_resend_names_the_packet_it_repeats() {
        let (c, p) = demo();
        let r = resends(&p, &c.index_space());
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[&10].first_id, 9);
        let ctx = Context {
            resend: Some(r[&10]),
            ..Default::default()
        };
        let i = info(&p[9], &ctx).unwrap();
        assert_eq!(i.words, "resend of #9, 250 ms later");
        assert_eq!(i.tone, Tone::Warn);
    }

    #[test]
    fn a_reset_names_the_end_that_sent_it() {
        let (c, p) = demo();
        let stream = c.get_stream(1);
        let ctx = Context {
            stream: stream.as_ref(),
            ..Default::default()
        };
        assert_eq!(
            info(&p[10], &ctx).unwrap().words,
            "rst, the server closed it"
        );
        assert_eq!(
            info(&p[10], &Context::default()).unwrap().words,
            "rst, closed abruptly",
            "with no opening seen, neither end is the server"
        );
        // The same reset with no acceptance before it is a refusal.
        let mut s = stream.unwrap();
        s.handshake.as_mut().unwrap().syn_ack_ns = None;
        let ctx = Context {
            stream: Some(&s),
            ..Default::default()
        };
        assert_eq!(info(&p[10], &ctx).unwrap().words, "rst, the server refused");
    }

    #[test]
    fn a_live_tcp_summary_is_put_in_words() {
        let (_, p) = demo();
        let mut pkt = p[4].clone();
        pkt.info = "10.0.0.1:5 → 10.0.0.2:443 [ACK] Seq=7 Win=501 Ack=2825 Payload=0".into();
        let i = info(&pkt, &Context::default()).unwrap();
        assert_eq!(
            (i.words.as_str(), i.detail.as_str()),
            ("ack", "to 2825  win 501")
        );

        pkt.info = "10.0.0.1:5 → 10.0.0.2:443 [ACK] Seq=7 Win=0 Ack=2825 Payload=0".into();
        assert_eq!(info(&pkt, &Context::default()).unwrap().tone, Tone::Warn);

        let mut data = p[8].clone();
        data.info = "10.0.0.1:5 → 10.0.0.2:443 [PSH, ACK] Seq=7 Win=501 Ack=1 Payload=446".into();
        assert_eq!(
            info(&data, &Context::default()).unwrap().words,
            "data, 446 bytes"
        );
        // A summary with no numbers in it is left for the caller to show.
        assert_eq!(info(&p[8], &Context::default()), None);
    }

    #[test]
    fn a_slow_answer_is_measured_against_its_resolver() {
        let (_, p) = demo();
        let ctx = |ms, usual| Context {
            answered_ms: Some(ms),
            usual_ms: usual,
            ..Default::default()
        };
        let i = info(&p[1], &ctx(40.0, Some(1.2))).unwrap();
        assert_eq!(i.words, "slow: 40 ms, usually 1.2 ms");
        assert_eq!(info(&p[1], &ctx(2.0, Some(1.2))).unwrap().tone, Tone::Plain);
        assert_eq!(info(&p[1], &ctx(40.0, None)).unwrap().tone, Tone::Plain);
        let (s, _) = sentence(&p[1], &ctx(40.0, Some(1.2)), "a", "b");
        assert_eq!(
            s,
            "Answered in 40 ms. This resolver usually takes 1.2 ms, so 33 times as long."
        );
    }

    #[test]
    fn a_layer_is_split_at_its_named_fields_only() {
        let (label, lines) =
            layer("TCP: 52344 (—) → 443 (HTTPS), Seq: 518, Flags: [PSH, ACK], Win: 64240");
        assert_eq!(label, "tcp");
        assert_eq!(
            lines,
            ["52344 → 443 (HTTPS)", "seq 518 · flags psh ack · win 64240"]
        );
        let (label, lines) = layer("Frame: 74 bytes on wire");
        assert_eq!((label.as_str(), lines.len()), ("frame", 1));
        assert_eq!(layer("no label here").1, ["no label here"]);
    }

    #[test]
    fn durations_keep_one_unit() {
        for (ms, want) in [
            (0.0, "0 ms"),
            (0.012, "12 µs"),
            (1.2, "1.2 ms"),
            (250.0, "250 ms"),
            (1200.0, "1.2 s"),
            (180_000.0, "3 min"),
        ] {
            assert_eq!(duration(ms), want);
        }
    }
}
