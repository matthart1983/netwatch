//! Command routing and validation, before any application side effects.
use crate::{app::ViewMode, sandbox::Mode};
#[derive(Debug)]
pub enum Command {
    Help,
    Version,
    GenerateConfig,
    Doctor {
        json: bool,
        check_capture: bool,
        interface: Option<String>,
    },
    Resolver(Vec<String>),
    Diagnose(Vec<String>),
    Uptime(Vec<String>),
    Egress(Vec<String>),
    GeoipUpdate {
        city: bool,
        /// None refreshes the source in use.
        source: Option<crate::geoip_update::Source>,
    },
    CaptureChild {
        interface: String,
        mode: Mode,
    },
    Run(Run),
}
#[derive(Debug, Default)]
pub struct Run {
    pub daemon: bool,
    pub demo: bool,
    pub view: Option<ViewMode>,
    pub sandbox: Option<Mode>,
    pub remote: Option<String>,
    pub api_key: Option<String>,
    pub insecure_remote: bool,
    pub metrics: bool,
    pub metrics_addr: Option<String>,
    /// `--flow-log`: where the daemon writes its connection log. Experimental.
    pub flow_log: Option<crate::collectors::flow_log::FlowLogMode>,
    /// `--flow-log-dir`: where `--flow-log file` writes. Experimental.
    pub flow_log_dir: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressExportOpenSnitch {
    pub out: Option<std::path::PathBuf>,
    pub policy: Option<std::path::PathBuf>,
    pub process_paths: Vec<(String, String)>,
    pub allow_name_regex: bool,
    pub dry_run: bool,
    pub unstable: bool,
}
// One option catalogue supplies both accepted spellings and help text.
const OPTIONS: &[(&str, bool, &str)] = &[
    (
        "--remote",
        true,
        "Experimental: remote https:// URL (requires API key)",
    ),
    ("--api-key", true, "Deprecated: use NETWATCH_API_KEY"),
    (
        "--insecure-remote",
        false,
        "Experimental: allow an http:// remote URL",
    ),
    ("--view", true, "full, lite, or dense"),
    ("--lite", false, "Start in Lite view"),
    ("--demo", false, "Replay the Diagnose demo"),
    ("--no-sandbox", false, "Disable sandbox"),
    ("--sandbox-strict", false, "Require sandbox enforcement"),
    ("--metrics", false, "Daemon metrics on 127.0.0.1:9464"),
    ("--metrics-addr", true, "Daemon metrics address"),
    ("--flow-log", true, "Experimental: daemon connection log"),
    (
        "--flow-log-dir",
        true,
        "Experimental: directory for the connection log",
    ),
    ("--daemon", false, "Headless mode (alias: --headless)"),
];
/// What `--api-key` prints on stderr. Names the replacement and why, and it is a
/// constant so that it cannot pick up the key. The flag stays accepted through 1.x,
/// because units and scripts use it, and goes in 2.0.
pub const API_KEY_DEPRECATION: &str = "--api-key is deprecated and will go in 2.0, because any user on this host can read the key with ps. Set NETWATCH_API_KEY instead.";
pub fn help() -> String {
    let mut text = format!("netwatch {}\n\nUsage: netwatch [OPTIONS] | daemon [OPTIONS]\n       netwatch doctor [--json] [--check-capture] [--interface NAME]\n       netwatch diagnose run [--target NAME] [--budget 30s] [--format json]\n       netwatch diagnose coverage [--json] [--seconds 1..120] [--test CHECK] [--doc [PATH]]\n       netwatch diagnose episodes [DIR]\n       netwatch diagnose corpus --unstable [--only ID] [DIR]\n       netwatch diagnose replay --unstable [--json] <FILE|DIR>...\n       netwatch diagnose features --unstable [--out FILE] [--schema FILE] <FILE|DIR>...\n       netwatch diagnose export [--since DAYS] [--out FILE] [--dry-run] [DIR]\n       netwatch egress export-opensnitch --unstable [--out <DIR>] [--policy <PATH>] [--process-path <NAME=PATH>] [--allow-name-regex] [--dry-run]\n       netwatch uptime [--since 7d] [--json | --csv | --md] [DIR]\n       netwatch geoip update [--city] [--source dbip|ip2location]\n       netwatch resolver status\n       netwatch resolver set <IP> --unmanaged [--seconds 1..3600]  (experimental)\n       netwatch resolver recover --unmanaged  (experimental)\n\nOptions:\n", env!("CARGO_PKG_VERSION"));
    for (name, value, description) in OPTIONS {
        text.push_str(&format!(
            "  {name:<19} {}{description}\n",
            if *value { "<value> " } else { "" }
        ));
    }
    text.push_str("  --unstable           Required by diagnose corpus, replay and features, whose\n                       formats can change in any release\n  --generate-config    Write default config and exit\n  --help, -h           Show help\n  --version, -V        Show version\n\nKeys: 1–9,0 tabs; V view; L Lite; q quit; Shift+R/F/E recorder\n\nExperimental, and can change in any release: what --remote, --insecure-remote and\n--api-key do, resolver set and recover, AI Insights, and the JSON in PCAPNG packet\ncomments. Those three flags stay accepted through 1.x; --api-key goes in 2.0.\n");
    text
}

fn parse_geoip_update(rest: &[&str]) -> anyhow::Result<Command> {
    let usage = "usage: netwatch geoip update [--city] [--source dbip|ip2location]";
    if rest.first().copied() != Some("update") {
        anyhow::bail!("{usage}");
    }
    let mut city = false;
    let mut source = None;
    let mut i = 1;
    while i < rest.len() {
        match rest[i] {
            "--city" if !city => city = true,
            "--source" if source.is_none() && i + 1 < rest.len() => {
                i += 1;
                source = Some(match rest[i] {
                    "dbip" => crate::geoip_update::Source::DbIp,
                    "ip2location" => crate::geoip_update::Source::Ip2Location,
                    _ => anyhow::bail!("{usage}"),
                });
            }
            _ => anyhow::bail!("{usage}"),
        }
        i += 1;
    }
    Ok(Command::GeoipUpdate { city, source })
}

pub fn parse(args: &[String]) -> anyhow::Result<Command> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Command::Help);
    }
    if args == ["--version"] || args == ["-V"] {
        return Ok(Command::Version);
    }
    if args == ["--generate-config"] {
        return Ok(Command::GenerateConfig);
    }
    if args.first().map(String::as_str) == Some("resolver") {
        return Ok(Command::Resolver(args[1..].to_vec()));
    }
    if args.first().map(String::as_str) == Some("diagnose") {
        return Ok(Command::Diagnose(args[1..].to_vec()));
    }
    if args.first().map(String::as_str) == Some("uptime") {
        return Ok(Command::Uptime(args[1..].to_vec()));
    }
    if args.first().map(String::as_str) == Some("egress") {
        return Ok(Command::Egress(args[1..].to_vec()));
    }
    if args.first().map(String::as_str) == Some("geoip") {
        let rest: Vec<_> = args[1..].iter().map(String::as_str).collect();
        return parse_geoip_update(&rest);
    }
    if args.first().map(String::as_str) == Some("__capture-check") {
        if args.len() != 3 || !["off", "strict", "best-effort"].contains(&args[2].as_str()) {
            anyhow::bail!("invalid capture check arguments");
        }
        return Ok(Command::CaptureChild {
            interface: args[1].clone(),
            mode: Mode::from_config(&args[2]),
        });
    }
    if args.first().map(String::as_str) == Some("doctor") {
        let (mut json, mut check_capture, mut interface) = (false, false, None);
        let mut rest = args[1..].iter();
        while let Some(arg) = rest.next() {
            match arg.as_str() {
                "--json" if !json => json = true,
                "--check-capture" if !check_capture => check_capture = true,
                "--interface" if interface.is_none() => interface = Some(value(&mut rest, arg)?),
                _ => anyhow::bail!("unknown or repeated doctor option: {arg}"),
            }
        }
        return Ok(Command::Doctor {
            json,
            check_capture,
            interface,
        });
    }
    let mut run = Run::default();
    let mut seen = std::collections::HashSet::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let key = match arg.as_str() {
            "daemon" | "--headless" => "--daemon",
            s => s,
        };
        if !OPTIONS.iter().any(|o| o.0 == key) {
            anyhow::bail!("unknown option: {arg}; see --help");
        }
        if !seen.insert(key) {
            anyhow::bail!("repeated option: {arg}");
        }
        match key {
            "--daemon" => run.daemon = true,
            "--demo" => run.demo = true,
            "--remote" => run.remote = Some(value(&mut rest, arg)?),
            "--api-key" => run.api_key = Some(value(&mut rest, arg)?),
            "--insecure-remote" => run.insecure_remote = true,
            "--view" | "--lite" => {
                if run.view.is_some() {
                    anyhow::bail!("choose only one view option");
                }
                let name = if key == "--lite" {
                    "lite".to_owned()
                } else {
                    value(&mut rest, arg)?
                };
                if !["full", "lite", "dense"].contains(&name.as_str()) {
                    anyhow::bail!("--view expects full, lite, or dense");
                }
                run.view = Some(ViewMode::by_name(&name));
            }
            "--no-sandbox" | "--sandbox-strict" => {
                if run.sandbox.is_some() {
                    anyhow::bail!("sandbox flags conflict");
                }
                run.sandbox = Some(if key == "--no-sandbox" {
                    Mode::Disabled
                } else {
                    Mode::Strict
                });
            }
            "--metrics" => run.metrics = true,
            "--metrics-addr" => run.metrics_addr = Some(value(&mut rest, arg)?),
            "--flow-log" => {
                let name = value(&mut rest, arg)?;
                run.flow_log = Some(
                    crate::collectors::flow_log::FlowLogMode::by_name(&name)
                        .filter(|m| m.enabled())
                        .ok_or_else(|| {
                            anyhow::anyhow!("--flow-log expects file, stdout, or both")
                        })?,
                );
            }
            "--flow-log-dir" => run.flow_log_dir = Some(value(&mut rest, arg)?),
            _ => unreachable!(),
        }
    }
    if run.daemon && (run.demo || run.view.is_some()) {
        anyhow::bail!("daemon cannot use demo or view options");
    }
    if !run.daemon && (run.metrics || run.metrics_addr.is_some()) {
        anyhow::bail!("metrics options require daemon mode");
    }
    if !run.daemon && (run.flow_log.is_some() || run.flow_log_dir.is_some()) {
        anyhow::bail!("flow log options require daemon mode");
    }
    if run.metrics && run.metrics_addr.is_some() {
        anyhow::bail!("choose --metrics or --metrics-addr");
    }
    Ok(Command::Run(run))
}
pub fn parse_egress_export_opensnitch(args: &[String]) -> anyhow::Result<EgressExportOpenSnitch> {
    match args.first().map(String::as_str) {
        Some("export-opensnitch") => {}
        Some(other) => anyhow::bail!("unknown egress subcommand: {other}"),
        None => {
            anyhow::bail!("usage: netwatch egress export-opensnitch --unstable [--out <DIR>]")
        }
    }

    let mut out: Option<std::path::PathBuf> = None;
    let mut policy: Option<std::path::PathBuf> = None;
    let mut process_paths: Vec<(String, String)> = Vec::new();
    let mut allow_name_regex = false;
    let mut dry_run = false;
    let mut unstable = false;

    let mut rest = args[1..].iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--unstable" => unstable = true,
            "--dry-run" => dry_run = true,
            "--allow-name-regex" => allow_name_regex = true,
            "--out" => out = Some(std::path::PathBuf::from(value(&mut rest, arg)?)),
            "--policy" => policy = Some(std::path::PathBuf::from(value(&mut rest, arg)?)),
            "--process-path" => {
                let spec = value(&mut rest, arg)?;
                let (name, path) = spec
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("--process-path expects <name>=<path>"))?;
                if name.is_empty() || path.is_empty() {
                    anyhow::bail!("--process-path expects non-empty <name>=<path>");
                }
                process_paths.push((name.to_string(), path.to_string()));
            }
            _ => anyhow::bail!("unknown export-opensnitch option: {arg}"),
        }
    }

    if !unstable {
        anyhow::bail!("export-opensnitch requires --unstable");
    }
    if !dry_run && out.is_none() {
        anyhow::bail!("export-opensnitch requires --out <DIR> unless --dry-run is set");
    }

    Ok(EgressExportOpenSnitch {
        out,
        policy,
        process_paths,
        allow_name_regex,
        dry_run,
        unstable,
    })
}
fn value<'a>(rest: &mut impl Iterator<Item = &'a String>, flag: &str) -> anyhow::Result<String> {
    rest.next()
        .filter(|s| !s.is_empty() && !s.starts_with('-'))
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("{flag} requires a value"))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn command(s: &str) -> anyhow::Result<Command> {
        parse(&s.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
    }
    #[test]
    fn aliases_and_existing_views_are_preserved() {
        for s in ["daemon", "--daemon", "--headless"] {
            assert!(matches!(
                command(s).unwrap(),
                Command::Run(Run { daemon: true, .. })
            ));
        }
        assert!(matches!(
            command("--view dense").unwrap(),
            Command::Run(Run {
                view: Some(ViewMode::Dense),
                ..
            })
        ));
        assert!(matches!(
            command("--lite").unwrap(),
            Command::Run(Run {
                view: Some(ViewMode::Lite),
                ..
            })
        ));
    }
    #[test]
    fn flow_log_is_a_daemon_option_with_a_mode() {
        use crate::collectors::flow_log::FlowLogMode;
        for (s, mode) in [
            ("daemon --flow-log file", FlowLogMode::File),
            ("daemon --flow-log stdout", FlowLogMode::Stdout),
            ("--flow-log both daemon", FlowLogMode::Both),
        ] {
            match command(s).unwrap() {
                Command::Run(run) => assert_eq!(run.flow_log, Some(mode), "{s}"),
                _ => panic!("{s}"),
            }
        }
        match command("daemon --flow-log file --flow-log-dir /var/log/netwatch").unwrap() {
            Command::Run(run) => assert_eq!(run.flow_log_dir.as_deref(), Some("/var/log/netwatch")),
            _ => panic!(),
        }
        for s in [
            "--flow-log file",
            "--flow-log-dir /var/log/netwatch",
            "daemon --flow-log-dir",
            "daemon --flow-log",
            "daemon --flow-log off",
            "daemon --flow-log typo",
        ] {
            assert!(command(s).is_err(), "{s}");
        }
    }
    #[test]
    fn ambiguous_or_missing_values_fail_before_startup() {
        for s in [
            "--remote",
            "--api-key --demo",
            "--view typo",
            "--lite --view full",
            "--no-sandbox --sandbox-strict",
            "daemon --demo",
            "--metrics",
            "--typo",
            "doctor --remote secret",
            "doctor --interface",
        ] {
            assert!(command(s).is_err(), "{s}");
        }
        assert!(matches!(
            command("doctor --json --check-capture --interface eth0").unwrap(),
            Command::Doctor {
                json: true,
                check_capture: true,
                ..
            }
        ));
    }

    #[test]
    fn insecure_remote_is_off_unless_given() {
        assert!(matches!(
            command("--remote http://10.0.0.1 --api-key k --insecure-remote").unwrap(),
            Command::Run(Run {
                insecure_remote: true,
                ..
            })
        ));
        assert!(matches!(
            command("--remote https://cloud.example.com --api-key k").unwrap(),
            Command::Run(Run {
                insecure_remote: false,
                ..
            })
        ));
        assert!(command("--insecure-remote --insecure-remote").is_err());
    }

    #[test]
    fn help_steers_the_api_key_to_the_environment() {
        let help = help();
        let line = help
            .lines()
            .find(|l| l.trim_start().starts_with("--api-key"))
            .unwrap();
        assert!(line.contains("Deprecated"), "{line}");
        assert!(line.contains("NETWATCH_API_KEY"), "{line}");
        assert!(API_KEY_DEPRECATION.contains("NETWATCH_API_KEY"));
        // Deprecated, not removed: existing units keep starting through 1.x.
        assert!(matches!(
            command("--remote https://cloud.example.com --api-key k").unwrap(),
            Command::Run(Run {
                api_key: Some(_),
                ..
            })
        ));
    }

    /// Where a user meets them, the things that can change in any release say so.
    #[test]
    fn help_labels_what_is_experimental() {
        let help = help();
        for option in ["--remote", "--insecure-remote"] {
            let line = help
                .lines()
                .find(|l| l.trim_start().starts_with(option))
                .unwrap();
            assert!(line.contains("Experimental"), "{line}");
        }
        for usage in ["netwatch resolver set", "netwatch resolver recover"] {
            let line = help.lines().find(|l| l.contains(usage)).unwrap();
            assert!(line.contains("(experimental)"), "{line}");
        }
        assert!(!help
            .lines()
            .find(|l| l.contains("netwatch resolver status"))
            .unwrap()
            .contains("experimental"));
        let footer = help
            .split("Experimental, and")
            .nth(1)
            .unwrap()
            .replace('\n', " ");
        for word in [
            "AI Insights",
            "PCAPNG packet comments",
            "what --remote, --insecure-remote and --api-key do",
            "stay accepted through 1.x",
            "--api-key goes in 2.0",
        ] {
            assert!(footer.contains(word), "{word}: {footer}");
        }
    }

    #[test]
    fn geoip_routes() {
        assert!(matches!(
            command("geoip update").unwrap(),
            Command::GeoipUpdate {
                city: false,
                source: None
            }
        ));
        assert!(matches!(
            command("geoip update --city").unwrap(),
            Command::GeoipUpdate {
                city: true,
                source: None
            }
        ));
        assert!(matches!(
            command("geoip update --source ip2location --city").unwrap(),
            Command::GeoipUpdate {
                city: true,
                source: Some(crate::geoip_update::Source::Ip2Location)
            }
        ));
        assert!(matches!(
            command("geoip update --source dbip").unwrap(),
            Command::GeoipUpdate {
                city: false,
                source: Some(crate::geoip_update::Source::DbIp)
            }
        ));
        for s in [
            "geoip",
            "geoip download",
            "geoip update --typo",
            "geoip update --city --city",
            "geoip update --source",
            "geoip update --source maxmind",
            "geoip update --source dbip --source dbip",
            "geoip --city update",
        ] {
            assert!(command(s).is_err(), "{s}");
        }
        assert!(help().contains("netwatch geoip update [--city] [--source dbip|ip2location]"));
    }

    /// Shipped completions and the man page must cover every option the
    /// parser accepts. A flag that exists but cannot be completed, or is
    /// undocumented in the man page a distro installs, is the packaging
    /// equivalent of a missing help line — and nobody notices until a user
    /// reports it. Adding to OPTIONS fails this test until both are updated.
    #[test]
    fn completions_and_man_cover_every_option() {
        const BASH: &str = include_str!("../completions/netwatch.bash");
        const ZSH: &str = include_str!("../completions/_netwatch");
        const FISH: &str = include_str!("../completions/netwatch.fish");
        const MAN: &str = include_str!("../docs/netwatch.1");

        for (name, _, description) in OPTIONS {
            for (what, text) in [("bash", BASH), ("zsh", ZSH), ("fish", FISH)] {
                assert!(
                    text.contains(name) || text.contains(name.trim_start_matches("--")),
                    "{what} completion is missing {name}"
                );
            }
            // The two that show a description show the one help does.
            for (what, text) in [("zsh", ZSH), ("fish", FISH)] {
                assert!(
                    text.contains(description),
                    "{what} completion does not say {description:?} for {name}"
                );
            }
            // roff escapes every hyphen: `--api-key` is written `\-\-api\-key`.
            let roff = name.replace('-', "\\-");
            assert!(
                MAN.contains(&roff) || MAN.contains(name),
                "man page is missing {name}"
            );
        }

        // The subcommands the parser routes on, which are not in OPTIONS.
        for sub in [
            "daemon", "doctor", "diagnose", "uptime", "geoip", "resolver",
        ] {
            for (what, text) in [("bash", BASH), ("zsh", ZSH), ("fish", FISH), ("man", MAN)] {
                assert!(text.contains(sub), "{what} is missing the {sub} subcommand");
            }
        }

        // Its one subcommand and its flags, which are not in OPTIONS either.
        for (what, text) in [("bash", BASH), ("zsh", ZSH), ("fish", FISH)] {
            for word in ["update", "city", "source", "ip2location"] {
                assert!(
                    text.split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|w| w == word),
                    "{what} completion is missing geoip's {word}"
                );
            }
        }
        assert!(
            MAN.lines().any(|l| l.trim_end() == ".B geoip update"),
            "man page is missing geoip update"
        );
        assert!(
            MAN.contains("\\-\\-city"),
            "man page is missing geoip update --city"
        );

        // `--unstable` is not in OPTIONS either: the run parser refuses it, and only
        // the subcommands it gates take it.
        for (what, text) in [("bash", BASH), ("zsh", ZSH), ("fish", FISH)] {
            assert!(
                text.split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|w| w == "unstable"),
                "{what} completion is missing --unstable"
            );
        }
        assert!(
            help().contains("\n  --unstable "),
            "help does not list --unstable"
        );
        assert!(command("--unstable").is_err(), "gates nothing on a session");
        for sub in crate::diagnose::episode::UNSTABLE_SUBCOMMANDS {
            let usage = format!("netwatch diagnose {sub} --unstable ");
            assert!(help().contains(&usage), "help is missing {usage}");
            // The man page's entry for it, up to the next one.
            let heading = format!(".B diagnose {sub}");
            let entry: Vec<_> = MAN
                .lines()
                .skip_while(|l| l.trim_end() != heading)
                .skip(1)
                .take_while(|l| l.trim_end() != ".TP")
                .collect();
            assert!(
                entry.iter().any(|l| l.contains("\\-\\-unstable")),
                "man page's diagnose {sub} does not name --unstable: {entry:?}"
            );
        }

        for sub in crate::diagnose::episode::SUBCOMMANDS {
            for (what, text) in [("bash", BASH), ("zsh", ZSH), ("fish", FISH)] {
                assert!(
                    text.split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|w| w == *sub),
                    "{what} completion is missing diagnose {sub}"
                );
            }
            // By line: a Windows checkout has CRLF endings.
            let heading = format!(".B diagnose {sub}");
            assert!(
                MAN.lines().any(|l| l.trim_end() == heading),
                "man page is missing diagnose {sub}"
            );
        }
    }
}
