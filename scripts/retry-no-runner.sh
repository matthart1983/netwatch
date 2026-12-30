#!/usr/bin/env bash
# Re-run a workflow run's jobs that GitHub cancelled for want of a runner.
#
#   scripts/retry-no-runner.sh RUN_ID
#
# When no hosted runner takes a job within about 15 minutes, GitHub cancels it
# with the annotation "The job was not acquired by Runner of type hosted".
# None of our steps has run by then. macOS runners are the ones that run short.
#
# Re-runs only when every job that did not pass has that annotation, so a
# failed test, a timeout or a job someone cancelled is left alone. Waits for
# the re-run and looks again. Exits 0 once the run passes or there is nothing
# to retry, and 1 when the tries run out. The run keeps its own result.
#
# Needs jq and a gh that can read checks and re-run workflows. RETRY_TRIES is
# the number of re-runs (6). RETRY_WAIT before each (600) and RETRY_POLL
# between checks (60) are in seconds. tests/ci_retry.rs shortens them and puts
# a fake gh on PATH.
set -euo pipefail

RUN="${1:?usage: retry-no-runner.sh RUN_ID}"
REPO="${GITHUB_REPOSITORY:-matthart1983/netwatch}"
TRIES="${RETRY_TRIES:-6}"
WAIT="${RETRY_WAIT:-600}"
POLL="${RETRY_POLL:-60}"

[[ "${RUN}" =~ ^[0-9]+$ ]] || { echo "::error::${RUN} is not a run id"; exit 1; }

# Did every job that did not pass go without a runner? Prints each one.
only_lacked_runners() {
    local jobs id conclusion name found=1
    jobs=$(gh api "repos/${REPO}/actions/runs/${RUN}/jobs?filter=latest&per_page=100" |
        jq -r '.jobs[] | select(.conclusion != "success" and .conclusion != "skipped")
            | "\(.id)\t\(.conclusion)\t\(.name)"') || return 1
    while IFS=$'\t' read -r id conclusion name; do
        [ -n "${id}" ] || continue
        if [ "${conclusion}" != cancelled ] ||
            ! gh api "repos/${REPO}/check-runs/${id}/annotations" |
                jq -e 'any(.[]; .message | contains("not acquired by Runner"))' > /dev/null; then
            echo "${name}: ${conclusion}, and not for want of a runner"
            return 1
        fi
        echo "${name}: no runner took it"
        found=0
    done <<< "${jobs}"
    return "${found}"
}

try=0
last=0
while :; do
    # One failed request should not end a wait of hours.
    state=$(gh api "repos/${REPO}/actions/runs/${RUN}" |
        jq -r '"\(.status) \(.conclusion) \(.run_attempt)"') || state="unknown - 0"
    read -r status conclusion attempt <<< "${state}"
    # Just after a re-run is asked for, the API can still give the old result.
    if [ "${status}" != completed ] || [ "${attempt}" -le "${last}" ]; then
        sleep "${POLL}"
        continue
    fi
    if [ "${conclusion}" = success ]; then
        echo "Run ${RUN} passed on attempt ${attempt}"
        exit 0
    fi
    if ! only_lacked_runners; then
        echo "Leaving run ${RUN} alone"
        exit 0
    fi
    if [ "${try}" -ge "${TRIES}" ]; then
        echo "::error::Run ${RUN} still has no runner after ${try} re-runs. Try later: gh run rerun ${RUN} --failed"
        exit 1
    fi
    try=$((try + 1))
    last="${attempt}"
    echo "Re-run ${try} of ${TRIES} in ${WAIT} seconds"
    sleep "${WAIT}"
    gh run rerun "${RUN}" -R "${REPO}" --failed
done
