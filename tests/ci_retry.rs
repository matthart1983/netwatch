//! `scripts/retry-no-runner.sh`, which `.github/workflows/retry-no-runner.yml`
//! runs to re-run jobs that GitHub cancelled for want of a runner. Run here
//! against a fake `gh`. Unix only, like the script.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

const NO_RUNNER: &str =
    "The job was not acquired by Runner of type hosted even after multiple attempts";

/// Answers from `run-N`, `jobs-N` and `notes-ID`, where N is the attempt, and
/// moves to the next attempt on a re-run. The first look after a re-run still
/// gets the old attempt, as GitHub's API can give.
const FAKE_GH: &str = r#"#!/usr/bin/env bash
cd "$(dirname "$0")"
echo "$*" >> calls
n=$(cat attempt)
case "$*" in
    "run rerun 7 -R owner/netwatch --failed") echo $((n + 1)) > attempt; touch stale ;;
    */actions/runs/7) if [ -e stale ]; then rm stale; n=$((n - 1)); fi; cat "run-$n" ;;
    */actions/runs/7/jobs*) cat "jobs-$n" ;;
    */check-runs/*/annotations) id=${2#*check-runs/}; cat "notes-${id%/annotations}" ;;
    *) echo "unexpected: $*" >&2; exit 1 ;;
esac
"#;

/// One job in an attempt: its conclusion, and its annotation if it has one.
type Job = (&'static str, Option<&'static str>);

/// Runs the script on a run whose attempts had these jobs. Gives whether it
/// passed, its output and the number of re-runs. None without bash or jq.
fn retry(attempts: &[&[Job]]) -> Option<(bool, String, usize)> {
    for tool in ["bash", "jq"] {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: no {tool}");
            return None;
        }
    }
    let dir = std::env::temp_dir().join(format!("netwatch-retry-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let write = |name: String, text: String| fs::write(dir.join(name), text).unwrap();
    write("gh".into(), FAKE_GH.into());
    fs::set_permissions(dir.join("gh"), fs::Permissions::from_mode(0o755)).unwrap();
    write("attempt".into(), "1\n".into());
    for (n, jobs) in (1..).zip(attempts) {
        let passed = jobs.iter().all(|(c, _)| ["success", "skipped"].contains(c));
        let conclusion = if passed { "success" } else { "failure" };
        write(
            format!("run-{n}"),
            serde_json::json!({
                "status": "completed", "conclusion": conclusion, "run_attempt": n
            })
            .to_string(),
        );
        let mut list = Vec::new();
        for (i, (conclusion, note)) in jobs.iter().enumerate() {
            let id = n * 100 + i;
            let notes: Vec<_> = note
                .iter()
                .map(|m| serde_json::json!({ "message": m }))
                .collect();
            write(format!("notes-{id}"), serde_json::json!(notes).to_string());
            list.push(serde_json::json!({
                "id": id, "name": format!("job {i}"), "conclusion": conclusion
            }));
        }
        write(
            format!("jobs-{n}"),
            serde_json::json!({ "jobs": list }).to_string(),
        );
    }
    let path = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap());
    let out = Command::new("bash")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/retry-no-runner.sh"))
        .arg("7")
        .env("PATH", path)
        .env("GITHUB_REPOSITORY", "owner/netwatch")
        .env("RETRY_TRIES", "2")
        .env("RETRY_WAIT", "0")
        .env("RETRY_POLL", "0")
        .output()
        .unwrap();
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    let _ = fs::remove_dir_all(&dir);
    Some((
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        calls.lines().filter(|c| c.starts_with("run rerun")).count(),
    ))
}

const PASS: Job = ("success", None);
const STARVED: Job = ("cancelled", Some(NO_RUNNER));

#[test]
fn reruns_until_a_runner_turns_up() {
    let Some((ok, log, reruns)) = retry(&[
        &[PASS, STARVED, ("skipped", None)],
        &[PASS, STARVED],
        &[PASS, PASS],
    ]) else {
        return;
    };
    assert!(ok, "{log}");
    assert_eq!(reruns, 2, "{log}");
    assert!(log.contains("passed on attempt 3"), "{log}");
}

/// A real failure is never re-run, even beside a job that had no runner, and
/// nor is a job that was cancelled for another reason.
#[test]
fn leaves_every_other_failure_alone() {
    for jobs in [
        &[("failure", Some("Process completed with exit code 101."))][..],
        &[STARVED, ("failure", None)],
        &[STARVED, ("cancelled", Some("The operation was canceled."))],
        &[("cancelled", None)],
        &[("timed_out", None)],
    ] {
        let Some((ok, log, reruns)) = retry(&[jobs]) else {
            return;
        };
        assert!(ok, "{jobs:?}: {log}");
        assert_eq!(reruns, 0, "{jobs:?}: {log}");
        assert!(log.contains("Leaving run 7 alone"), "{jobs:?}: {log}");
    }
}

#[test]
fn stops_when_the_rerun_fails_for_real() {
    let Some((ok, log, reruns)) = retry(&[&[STARVED], &[("failure", None)]]) else {
        return;
    };
    assert!(ok, "{log}");
    assert_eq!(reruns, 1, "{log}");
    assert!(log.contains("Leaving run 7 alone"), "{log}");
}

#[test]
fn gives_up_when_the_tries_run_out() {
    let Some((ok, log, reruns)) = retry(&[&[STARVED], &[STARVED], &[STARVED]]) else {
        return;
    };
    assert!(!ok, "{log}");
    assert_eq!(reruns, 2, "{log}");
    assert!(log.contains("::error::Run 7 still has no runner"), "{log}");
}
