# NetWatch threat model

This describes the 0.39 implementation so far: the wave-1 capability and WHOIS
fixes, the parser and capture roles, capture authority and the no-socket filter. It is a
containment inventory, not a guarantee against arbitrary code execution. Linux non-root capability-based operation is preferred. Running
as root works, but containment is limited; the sandbox is defence in depth.
See [the restricted-group setup](REFERENCE.md#running-without-sudo-linux) and
[reporting policy](../SECURITY.md).

## Run modes and assets

TUI and daemon startup install worker policy, start resources, restrict the main
thread, and then audit every thread's capabilities. Capture opens its device
before entry. Early CLI dispatch can return
before policy installation, so a file-reading subcommand must not be assumed
sandboxed. Strict startup rejects required entry failures; best-effort reports
degradation. Disabled mode installs no restrictions. See
[main](../src/main.rs#L20), [bootstrap](../src/runtime/bootstrap.rs#L1), and
[worker lifecycle](../src/sandbox/worker.rs#L1).

Assets include capture payloads and TLS key material, process identities, DNS and
peer history, diagnostic episodes, local configuration, export files, credentials
for remote publishing, and the host's capture and eBPF privileges. These cross
collector, UI, persistence and optional outbound-service interfaces; see
[packet capture](../src/collectors/packets/mod.rs#L1),
[remote publishing](../src/remote/mod.rs#L1), and
[episode storage](../src/diagnose/episode.rs#L1).

## Adversaries and boundaries

| Adversary | Input or authority |
| --- | --- |
| T1 Network peer | Arbitrary packet bytes, names and protocol fields |
| T2 Local unprivileged user | Process names, local traffic, accessible files |
| T3 File supplier | Episodes, databases, keylogs and configuration |
| T4 Network intermediary | DNS replies and unauthenticated HTTP services |
| T5 Remote service | WHOIS, GeoIP downloads, Insights or ingestion responses |
| T6 Dependency/build compromise | Crates, actions, tool downloads, release credentials |
| T7 Already-root attacker | Outside the host-protection promise |

The boundaries are B1 packet decoding, B2 kernel/FFI collection, B3 input files,
B4 terminal rendering, B5 persistence/export, B6 outbound services, B7 per-thread
sandbox entry, and B8 build/release distribution. These are different interfaces,
not isolated address spaces. The input inventory below names their implementation.

## Linux policy

Every confined thread takes a filesystem layer. Parser and capture threads stack
a second layer on it; main and the network workers do not
([roles](../src/sandbox/roles.rs#L47)). The network workers are reverse DNS,
WHOIS, health, traceroute, Insights, remote publishing, the three Diagnose probe
workers and the runtime's blocking pool. Every other worker is a
parser, and so is any worker name missing from the table. Main keeps the network
because it starts network workers after its own entry, and a thread keeps every
layer it inherits.

The second layer has no rules, so it denies everything it handles. That is TCP
bind and connect (`parser-net`, Linux 6.7), and connecting to an abstract Unix
socket or signalling a process outside the thread's domain (`parser-scope`, Linux
6.12). Signals are scoped only on a kernel that reports the erratum 2 fix. The
layer also denies connecting to a pathname Unix socket (`parser-fs`, Linux 7.1).
Capture's layer also handles every filesystem right and takes only the read rows
of the grants table, so the capture thread can write nothing. Strict mode requires
the TCP part and refuses to start below ABI 4; best-effort logs one line and runs
without it. The other parts are taken where the kernel has them, so these numbers
alone do not establish what a kernel enforced. `netwatch doctor --json` reports what
a parser thread enforces on this kernel, and a running session's log says what each of
its threads got ([where each value can be read](doctor.md#where-each-value-can-be-read)).
See
[ruleset construction](../src/sandbox/linux.rs#L466) and
[layer entry](../src/sandbox/linux.rs#L682).

```text
<!-- policy:abi -->
filesystem: V4
parser-net: V4
parser-scope: V6
parser-fs: ResolveUnix
<!-- /policy:abi -->
```

Four workers also take a seccomp filter, after their Landlock layers: socket(2) and
io_uring_setup(2) return EPERM, and so does socketcall(2) on 32-bit ARM. Every other
syscall is allowed. A syscall through another architecture's table, or an x32 one on x86_64,
kills the process. The filter stays on the thread and on anything it starts, and
each of these opens what it needs before entry or takes it from accept(2). The
filter is on x86_64, aarch64 and little-endian 32-bit ARM. A build for any other
architecture skips it and reports `socket_filter: unknown_arch`, strict included.
Where the architecture is supported and the kernel refuses the filter, the entry
gets a warning, so strict refuses to start
([filter](../src/sandbox/seccomp.rs#L1),
[which workers](../src/sandbox/roles.rs#L78)). The other parser threads go
without it. Connections, tcp-info and traffic start `ss`, `ip` and `iw`, which need
netlink. The rest, the terminal thread and the eBPF worker's load path among them,
have not been audited for it.

```text
<!-- policy:no-sockets -->
capture
keylog
metrics-listener
metrics-client
<!-- /policy:no-sockets -->
```

Capability removals are verified in the Effective, Permitted, Inheritable and
Ambient sets. The first row is dropped on every confined thread, the second is
additional in strict mode, and the third is additional on parser and capture
threads in every mode. The fourth is additional on main and the network workers
in sessions that never reopen capture: the daemon, `diagnose run`, `diagnose
coverage` and every strict session. A best-effort TUI, the demo included, leaves
it on them so `c`, `i` and `Shift+R` can reopen capture, though network workers
that start before the session is known still drop it. The BPF load worker
temporarily retains the fifth row. Threads that never enter drop capabilities
themselves: the proc broker keeps only what it started with from the sixth row,
and the TUI's shutdown-deadline thread and a capture thread whose device failed
to open keep nothing. This is a deny-list, not a complete root allow-list. See
[capability policy](../src/sandbox/linux.rs#L45),
[capture authority](../src/sandbox/mod.rs#L71) and
[broker entry](../src/sandbox/worker.rs#L1).

After main enters, startup reads every thread's four sets from
`/proc/self/task/*/status`. A thread holding CAP_NET_ADMIN, or CAP_NET_RAW in a
session that drops it, gets a warning naming it and its thread id, and strict
refuses to start ([audit](../src/sandbox/audit.rs#L1)). The audit runs once; a
thread started later from one that holds CAP_NET_RAW inherits it unchecked.

```text
<!-- policy:caps -->
default: CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN, CAP_SYS_RAWIO, CAP_SYS_MODULE, CAP_SYS_BOOT, CAP_SYS_TIME, CAP_SYS_PACCT, CAP_SYS_TTY_CONFIG, CAP_SYSLOG, CAP_WAKE_ALARM, CAP_BLOCK_SUSPEND, CAP_SYS_PTRACE, CAP_KILL, CAP_CHECKPOINT_RESTORE, CAP_IPC_OWNER, CAP_SETUID, CAP_SETGID, CAP_SETPCAP, CAP_SETFCAP, CAP_MKNOD, CAP_SYS_CHROOT, CAP_LINUX_IMMUTABLE, CAP_LEASE, CAP_MAC_ADMIN, CAP_MAC_OVERRIDE, CAP_AUDIT_CONTROL, CAP_AUDIT_WRITE, CAP_AUDIT_READ, CAP_NET_BROADCAST, CAP_NET_ADMIN
strict-extra: CAP_NET_RAW
parser-extra: CAP_NET_RAW
after-open: CAP_NET_RAW
bpf-load: CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN
proc-broker: CAP_SYS_PTRACE, CAP_DAC_READ_SEARCH
<!-- /policy:caps -->
```

The following grants are checked against the rule list the ruleset is built
from, with every optional path supplied. Placeholders are prepared application
directories or exact input files, not literal paths. Missing paths are skipped;
grants are pinned to opened objects. A file replacement requires a new session.
The test also checks that each rule allows what its label says: a read row allows
execute, read-file and read-directory beneath it; the city, ASN and keylog files
allow read-file only; a write row allows every filesystem right the requested ABI
handles, so read access accompanies it. A row that names a file rather than a
directory keeps only the file rights. The worker acceptance test checks the
enforced result: a confined thread cannot open a file beneath the `/proc` read
grant for writing. See [path collection](../src/sandbox/linux.rs#L358),
[access per grant](../src/sandbox/linux.rs#L616) and
[path preparation](../src/sandbox/paths.rs#L1).

```text
<!-- policy:grants -->
read: /proc
read: /sys
read: /bin
read: /sbin
read: /usr
read: /lib
read: /lib64
read: /etc/resolv.conf
read: /etc/hosts
read: /etc/services
read: /etc/nsswitch.conf
read: /etc/host.conf
read: /etc/gai.conf
read: /etc/protocols
read: /etc/passwd
read: /etc/group
read: /etc/os-release
read: /etc/localtime
read: /etc/timezone
read: /etc/ssl
read: /etc/pki
read: /etc/ca-certificates
read: /etc/ld.so.cache
read: /etc/ld.so.conf
read: /etc/ld.so.conf.d
read: /run/systemd/resolve
read: /run/dbus
read: <city-file>
read: <asn-file>
read: <keylog-file>
write: <config>
write: <cache>
write: <state>
write: <exports>
write: <cache>/scratch
write: <flow-log>
write: /dev/null
<!-- /policy:grants -->
```

## What containment does not cover

1. Threads share memory and open descriptors. A per-thread Landlock domain is not
   a process boundary ([worker](../src/sandbox/worker.rs#L1)).
2. ProcBroker stays outside Landlock to scan procfs. Wave 1 limits its capabilities
   to ptrace and DAC read/search; it is still privileged
   ([broker policy](../src/sandbox/linux.rs#L160)).
3. The SDK reader inherits the eBPF worker's layers but keeps its creation-time
   load capabilities; it has no separate entry hook
   ([eBPF startup](../src/ebpf/conn_tracker.rs#L130)).
4. Landlock denies only connect(2) and bind(2) on TCP sockets, only on parser and
   capture threads, and only from Linux 6.7. The no-socket filter stops capture,
   keylog and the metrics threads opening any new socket through socket(2) or a new
   io_uring. Every
   other parser thread can still open UDP, ICMP, SCTP and netlink sockets, and
   MPTCP, which falls back to TCP: on Linux 7.1 an MPTCP socket on a parser thread
   connected to a plain TCP listener. So can any thread through a descriptor
   opened earlier, the filtered ones included, because threads share descriptors
   (item 1); a test holds a UDP socket opened before the filter to that
   ([filter tests](../src/sandbox/seccomp.rs#L1)). On a thread with socket(2) open,
   two TCP calls get past the deny. listen(2) on an unbound socket takes an
   ephemeral port on every address without bind(2); that works from a parser
   thread on Linux 7.1, and a test fails if it changes. A TCP Fast Open send
   (`sendto` or `sendmsg` with `MSG_FASTOPEN`) opens a connection and delivers
   its data without connect(2) on kernels before 7.2. Linux 7.2 checks it
   against the connect rules, and the fix is marked for stable kernels, so an
   older kernel may have it too. Landlock has no erratum for it, so netwatch
   cannot tell which kernels do, and the report does not claim it; the test
   accepts either result ([gap tests](../src/sandbox/linux.rs#L1122)). Accepting on a listener bound
   before entry is not mediated either, which is how the metrics threads serve.
   Main, the network workers and the proc broker have no network restriction,
   and a parser running injected code can reach them through shared memory
   (item 1) or use a socket another thread holds. The deny raises the cost of
   exfiltration after code execution; it does not prevent it
   ([layer](../src/sandbox/linux.rs#L501)).
5. Unix sockets and signals are scoped on parser and capture threads only, and
   only where the kernel has the feature: abstract sockets from Linux 6.12,
   signals from 6.12 on a kernel that reports the erratum 2 fix, pathname sockets
   from 7.1. Below 7.1 a parser thread can connect to the D-Bus system bus, and
   as root it could ask systemd to start a command outside the sandbox. Main and
   the network workers are not scoped on any kernel: the resolver, the clipboard
   helpers and D-Bus clients need those sockets
   ([layer](../src/sandbox/linux.rs#L501)).
6. There is no syscall allow-list. The one seccomp filter denies socket(2),
   socketcall(2) and io_uring_setup(2) on four workers and allows everything else.
   io_uring_setup is on the list because `IORING_OP_SOCKET` makes a socket with no
   socket(2) call for a filter to see: on Linux 7.1, under a filter without that
   row, a thread set up a ring, got a socket and sent a UDP datagram from it. With
   the row a ring cannot be set up, and that same attempt stops at EPERM. The other
   io_uring syscalls stay allowed, so a ring opened before the filter would still
   work, like any other inherited descriptor (item 4): on Linux 7.1 a ring opened
   first still made a socket under the filter, and a test holds the filter to that.
   None exists to inherit. `src` opens no ring, and in the locked crates the only
   code that could is switched off (tokio's needs `tokio_unstable`, rustix's a
   feature nothing enables). libpcap 1.10.6, libnl, libibverbs and glibc on the
   Linux 7.1 host do not contain the name. Real daemon and TUI sessions there, under
   a filter from before exec that kills the process on any io_uring syscall, ran and
   exited cleanly with no ring among their descriptors. That run could not load eBPF,
   which needs real root. accept4(2) and socketpair(2) are allowed too. Main, the
   network workers and the other parser threads have no filter at all, so they can
   set up a ring, and a thread under the filter can reach them through shared memory
   (item 1). On an architecture without a syscall table the filter is skipped
   ([filter](../src/sandbox/seccomp.rs#L1)).
7. Root retains filesystem, scheduling and other capabilities. The new deny-list
   reduces authority but does not promise root containment, and `doctor` and Settings
   say `running as root: containment limited`. Previous wording that
   a compromised parser cannot read SSH keys was too broad: shared descriptors,
   other threads and privileged interfaces must also be considered
   ([retained capabilities](../src/sandbox/linux.rs#L45)).
8. Parser and capture threads drop CAP_NET_RAW in best-effort and strict mode.
   A best-effort TUI keeps it on main and the network workers, because `c`,
   `i` and `Shift+R` reopen capture on a new thread started from main; a parser
   running injected code can still reach main's (item 1). The daemon,
   `diagnose run`, `diagnose coverage` and strict sessions drop it on every
   thread once capture has opened, so capture cannot reopen there, and the
   startup audit checks that no thread holds it. In those sessions the `ping`
   that health falls back to, and the one Diagnose's PMTU probe runs, can hold
   no more than the worker that starts it, so on a host whose `ping_group_range`
   excludes the user both fail and health falls back to TCP. With the sandbox
   on, no thread keeps CAP_NET_ADMIN; disabled mode drops neither capability
   from main or the workers. Dropping CAP_NET_RAW stops a thread opening raw or
   packet sockets and setting `IP_TRANSPARENT` or `SO_MARK`, and its
   subprocesses inheriting it through the Ambient set; it does not revoke the
   capture descriptor (below)
   ([parser list](../src/sandbox/linux.rs#L135),
   [after-open list](../src/sandbox/linux.rs#L143),
   [strict list](../src/sandbox/linux.rs#L124)).
9. Every confined thread but capture can write the configuration, so a
   compromised parser can persist a setting such as `sandbox = "off"` for the
   next start. The capture thread has no write grant
   ([write grants](../src/sandbox/linux.rs#L427),
   [capture layer](../src/sandbox/linux.rs#L487)). They can write the cache too,
   so `applied.json` and `baselines.json` may hold anything by the next start. A
   session reads each only as a regular file under a size limit, without following a
   symlink at that name, so a FIFO or a link to a device there cannot hang it. The
   journal is evidence and nothing more: netwatch reads it only if this user owns it,
   reports the paths it names, opens neither and writes neither, even as root
   ([recovery store](recovery-store.md#legacy-journal)). `config.toml` and
   `egress-policy.toml` are read the same way, except that they may be symlinks, since a
   dotfiles repository is an ordinary place for them. `egress-profiles.json` is not
   followed.
10. Subcommands returning before worker installation are outside this policy,
    including file-oriented operations ([dispatch](../src/main.rs#L20)). Static
    doctor is one, and opens the GeoIP databases it reports on unconfined.
    `netwatch resolver set` and `recover` are others: as root they write
    `/etc/resolv.conf` and `/var/lib/netwatch` unconfined, and they accept no target
    or journal path from their arguments or a user's home
    ([resolver adapter](resolver-adapter.md)). `status` and `recover` do read 0.30's
    `applied.json` from the home they run with, even as root, but only to print a
    notice: a regular, single-link file this user owns, up to 64 KiB, with control
    characters replaced, the same read a session makes.
11. `netwatch geoip update` installs the policy, downloads on main, which stays
    unconfined and keeps any capability the process started with, and undoes the
    gzip or ZIP, reads and writes each database on a `geoip-update` parser thread. TLS
    and HTTP framing are handled on main by rustls and ureq. A body marked with a
    content coding, which ureq would decompress on main, is refused unread. A
    session reads each database on main before main enters its policy, then looks
    addresses up on the threads that ask, so a hostile file that passed validation
    still reaches them ([update](../src/geoip_update.rs#L1)).
12. macOS, Windows and FreeBSD have no NetWatch filesystem sandbox backend
    ([platform dispatch](../src/sandbox/mod.rs#L1)).
13. Strict means required policy entry succeeds, the parser TCP deny and on a
    supported architecture the no-socket filter included; it does not imply no network for main and the network workers, no privileged
    reader, or a separate parser process
    ([worker startup](../src/sandbox/worker.rs#L1)).
14. File capabilities on a world-executable binary let every local account invoke
    capture. Restrict execution to the intended group as in the setup recipe, which
    the capture-error hint and the package install messages also give. A package
    prints the commands and never runs them, so nothing stops an administrator
    granting a world-executable binary by hand.

Capture drops CAP_NET_RAW on entry, and in sessions that never reopen every
other thread drops it too, but that does not revoke the AF_PACKET descriptor
capture opened before. Such a descriptor retains layer-2 capture/injection
authority in its network namespace. With every capability dropped, a libpcap
descriptor opened on one interface still sent a frame out of another and, once
rebound, read another interface's traffic (Linux 7.1, libpcap 1.10.6). Every
thread shares it (item 1), so no capability drop takes capture authority away
from a compromised parser. Capture opens before policy entry; a dumpcap-style
separate capture process is needed for a stronger boundary. The drops and the
audit are measured as root in a user and network namespace with a veth pair, by
[the sandbox lab](../tests/capture_authority.rs) on real sessions and
[an audit of the real daemon](../scripts/capture-authority-audit.sh). A user
namespace is not real root. In particular the `/proc/kcore` check is against the
initial namespace's capabilities, so it stays a manual `sudo` acceptance step, and
this document does not claim an independent root capture acceptance test was
performed. See [capture startup](../src/collectors/packets/mod.rs#L1).

## Input inventory

| Input | Boundary and handling site |
| --- | --- |
| I1 Ethernet/IP packets | B1, [capture/decode](../src/collectors/packets/mod.rs#L1) |
| I2 DNS messages and names | B1/B4, [DPI](../src/dpi/mod.rs#L1) |
| I3 TLS/QUIC handshakes | B1, [DPI](../src/dpi/mod.rs#L1) |
| I4 HTTP and other application payloads | B1/B4, [DPI](../src/dpi/mod.rs#L1) |
| I5 Kernel socket/process records | B2, [connections](../src/collectors/connections.rs#L1) |
| I6 eBPF events | B2/B7, [tracker](../src/ebpf/conn_tracker.rs#L1) |
| I7 Interface/OS API data | B2, [platform](../src/platform/mod.rs#L1) |
| I8 TLS keylog | B3/B5, exact configured file grant above |
| I9 GeoIP databases | B3, exact city/ASN file grants above; regular files up to 2 GiB, or 256 MiB for downloaded ones; [reader](../src/collectors/geo.rs#L1) |
| I10 Configuration | B3/B5, [config](../src/config.rs#L1) |
| I11 Episode JSON/gzip | B3/B4, [episodes](../src/diagnose/episode.rs#L1); A1 hardening pending |
| I12 Uptime history | B3/B4, [uptime](../src/uptime.rs#L1); A1 hardening pending |
| I13 Peer/process strings on screen | B4, [sanitizer](../src/ui/sanitize.rs#L1) |
| I14 Capture export requests | B5, [export](../src/collectors/packets/export.rs#L1) |
| I15 RDAP responses | B6, [WHOIS](../src/collectors/whois.rs#L1) |
| I16 Insights responses | B6, [Insights](../src/collectors/insights.rs#L1) |
| I17 Remote ingestion errors | B6, [remote](../src/remote/mod.rs#L1); A1 URL redaction pending |
| I18 Probe responses | B1/B6, [active probes](../src/diagnose/active.rs#L1) |
| I19 Downloaded GeoIP gzip and databases | B3/B6, [update](../src/geoip_update.rs#L1), on a parser thread |

These rows identify review surfaces; they do not claim every parser has the same
bounds or that terminal sanitization protects other output formats.

## Outbound inventory

The marked inventory is checked row by row against default health, startup-trace,
active-probe, load-test, WHOIS and GeoIP update endpoints. User-configured endpoints
can differ. DNS resolution itself can contact the system resolver. Health checks, one
startup trace and any configured Diagnose targets run automatically; explicit
experiments, traceroute, WHOIS and the GeoIP update require their respective user
actions.

`third_party_probes = false` stops the rows below that name it, and the three
Diagnose tests that ask 1.1.1.1 (`dns.alt_resolver`,
`path.internet_tracks_gateway` and `load.idle_vs_loaded`, which is the upload
test). Their readings then show as not measured, and Diagnose opens no issue on
them. It does not cover probes of the configured
resolver and gateway, or traffic the user starts or configures: `T`, `W`, `t` on a
coverage row, `netwatch geoip update`, configured Diagnose targets, Insights, remote, and `diagnose_probes.trace_refresh_secs`, whose
default `trace_target` is 1.1.1.1. See
[health](../src/collectors/health.rs#L177),
[startup trace](../src/collectors/traceroute.rs#L37),
[active defaults](../src/diagnose/active.rs#L35),
[load test](../src/diagnose/next_test.rs#L403),
[WHOIS](../src/collectors/whois.rs#L11), and
[GeoIP update](../src/geoip_update.rs#L1).

<!-- egress -->
| Service | Destination and disclosure |
| --- | --- |
| Reference DNS | 1.1.1.1, querying dns.google; off with third_party_probes = false |
| Internet reachability | 1.1.1.1, TCP fallback on port 443; 8.8.8.8 the same way, only in a cycle 1.1.1.1 did not answer and the gateway did; off with third_party_probes = false |
| Startup trace | 1.1.1.1; TTL-limited trace (UDP, ICMP echo on Windows) on every TUI start, demo included; ignores trace_target; off with third_party_probes = false |
| STUN | stun.l.google.com:19302 and stun.cloudflare.com:3478; public mapping; off with third_party_probes = false |
| Traceroute on T | The selected peer on Connections or Topology; TTL-limited trace |
| Dual-stack experiments | 1.1.1.1:443, [2606:4700:4700::1111]:443, 8.8.8.8:443, [2001:4860:4860::8888]:443 |
| Captive portal | http://connectivitycheck.gstatic.com/generate_204 and http://cp.cloudflare.com/generate_204 |
| Explicit upload test | https://speed.cloudflare.com/__up; up to 25 MB, timing connections to 1.1.1.1:443; off with third_party_probes = false |
| WHOIS on W | https://rdap.org/ip/ and the registry it redirects to; on Connections the selected remote address; on Packets the selected packet's source and destination, your own public address included; private ranges are not sent |
| GeoIP update | https://download.db-ip.com/free/ ; only when `netwatch geoip update` runs; HTTPS only, no redirects; the file name and date, no addresses. With `--source ip2location`, and in later runs until `--source dbip`, https://download.ip2location.com/lite/ip2location/ instead; the file name only |
| Insights, opt-in | Configured Ollama-compatible /api/chat endpoint; network and packet summaries; an http:// endpoint off this host is sent to, and flagged cleartext_off_host in Diagnose, Settings and doctor |
| Remote, opt-in | Configured ingestion endpoint; metrics; HTTPS unless explicitly allowed insecure |
| Other probes | Configured resolver, gateway, trace/PMTU targets and `[[diagnose_targets]]`, which run on their own schedule; targets and traffic depend on configuration |
<!-- /egress -->

## Platforms, release trust and remaining work

Linux alone has the filesystem backend. Windows uses Npcap and OS APIs; macOS and
FreeBSD use libpcap/BPF and platform collectors. See
[capability matrix](CAPABILITIES.md). Memory safety in Rust does not eliminate
unsafe FFI, native dependencies or resource-exhaustion failures. [PERFORMANCE.md](PERFORMANCE.md) gives the measured memory ceiling and behaviour under a flood, which limit resource exhaustion but don't rule it out.

Unsafe Rust is allowed only in modules and items marked `allow(unsafe_code)`, and
every unsafe block and impl has a `SAFETY:` comment.
`cargo clippy --all-targets -- -D warnings` fails on a break of either. `ci.yml`
runs it on Linux, macOS and Windows, and `tier3.yml` on FreeBSD, which does not
hold a release. Nothing under `src/dpi` has that mark, so unsafe in a DPI parser
fails the check. Clippy shows that a comment exists, not that it is right, and does
not reach dependencies or native libraries. See the
[contributor policy](../CONTRIBUTING.md#unsafe-code-policy).

Actions are SHA-pinned, Cargo.lock records dependency versions, and releases
include checksums, attestations, an SBOM and auditable binaries. These provide
traceability, not proof that a maintainer, dependency or runner is uncompromised.
Registry publishing uses a token; some cargo-installed build tools remain
unversioned. Fuzz dependencies have a separate lockfile. See
[release workflow](../.github/workflows/release.yml#L1),
[fuzz workflow](../.github/workflows/fuzz.yml#L1), and [Cargo.lock](../Cargo.lock).

| Work | Status / target |
| --- | --- |
| A1 hostile files and log redaction | Separate wave-1 PR; not included here |
| A2 selection leaking addresses to RDAP | Fixed: only W queues WHOIS |
| A4 root capability deny-list and broker restriction | Included; full root allow-list deferred |
| B1 parser TCP deny, scopes, ResolveUnix, no-write capture policy, CAP_NET_RAW off parser threads | Included |
| C1 capture authority and NET_ADMIN audit | Included |
| D1 seccomp no-socket filter on capture, keylog and the metrics threads | Included; other parser threads and descriptors opened earlier remain open (items 4 and 6) |
| C2 `netwatch geoip update`, downloads parsed on a parser thread | Included |
| E2 online GeoIP fallback | Removed: lookups read local files, and `geoip_online` is ignored |
| E3 capture-error hint and package messages restrict the binary to a group before setcap | Included |
| E4 probe opt-out, covering the startup trace, and cleartext Insights warning | Included |
| F1 doctor reports actual containment: kernel and enforced ABI, network policy, capture authority, `running as root` | Included |
| Unsafe-block audit and lints | Included: every site has its comment, and CI's clippy fails on a new one without |
| Full-path LoadLibraryExW for Npcap | Deferred |
| Trusted publishing, signed tags, pinned cargo tools, fuzz lock maintenance | Deferred |
| Separate privileged capture process | After 1.0 |

Preventing an already-root attacker, containing arbitrary native code in a shared
process, and protecting deliberately public metrics endpoints are non-goals.
Report hostile-input bugs and non-root sandbox escapes through
[SECURITY.md](../SECURITY.md). Every hardening PR must update the affected rows;
`cargo test threat_model` checks the marked policy and endpoint inventories.
