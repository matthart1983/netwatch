# RPM spec for Fedora COPR.
#
# This builds netwatch *from source* against the system libpcap, which is what
# a distro repository is expected to ship — unlike the `.rpm` attached to each
# GitHub release, which repackages the musl-static binary and depends on
# nothing. Both exist on purpose: the release rpm installs anywhere, this one
# is a normal Fedora package.
#
# COPR builds it via its SCM source method (see docs/PACKAGING.md), so
# `upstream` below must be Cargo.toml's version, and `Version` the same with a
# pre-release's hyphen as a tilde (1.0.0-rc.1 is 1.0.0~rc.1, which RPM sorts
# below 1.0.0 and allows, where it allows no hyphen). scripts/release.sh writes
# both. `spec_version_matches_the_crate` in tests/packaging.rs fails the build
# if they drift.
%global upstream 1.1.0
Name:           netwatch
Version:        1.1.0
Release:        1%{?dist}
Summary:        Real-time network diagnostics in your terminal

License:        MIT
URL:            https://github.com/matthart1983/netwatch
Source0:        %{url}/archive/v%{upstream}/%{name}-%{upstream}.tar.gz

BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  gcc
BuildRequires:  libpcap-devel
# Defines %{_unitdir}; without it the %files list fails with
# "File must begin with /" on an unexpanded macro.
BuildRequires:  systemd-rpm-macros
Requires:       libpcap

%description
Live per-connection throughput with application-protocol decoding, process
attribution where the platform allows it, packet and interface views, and a
diagnostic engine that learns a per-network baseline and opens an issue when
that baseline breaks. Runs in a terminal and needs no configuration.

Packet capture needs elevated access. Prefer to restrict the binary to a group
and grant the capabilities to it, as root, naming the account that will run it:
  groupadd -f netwatch
  usermod -aG netwatch YOUR_USER
  chown root:netwatch %{_bindir}/netwatch
  chmod 0750 %{_bindir}/netwatch
  setcap 'cap_net_raw,cap_bpf,cap_perfmon+eip' %{_bindir}/netwatch
Running netwatch with sudo also works, but as root the sandbox is defence in
depth only.

%prep
%autosetup -n %{name}-%{upstream}

%build
# Not %%cargo_build: that macro expects the vendored-dependency layout Fedora
# uses for packages in the main repository. COPR builders have network access,
# so an ordinary cargo build against Cargo.lock is both simpler and exactly
# what upstream CI tests.
cargo build --release --locked

%install
install -Dpm0755 target/release/%{name} %{buildroot}%{_bindir}/%{name}
install -Dpm0644 docs/%{name}.1 %{buildroot}%{_mandir}/man1/%{name}.1
install -Dpm0644 completions/%{name}.bash \
    %{buildroot}%{_datadir}/bash-completion/completions/%{name}
install -Dpm0644 completions/_%{name} \
    %{buildroot}%{_datadir}/zsh/site-functions/_%{name}
install -Dpm0644 completions/%{name}.fish \
    %{buildroot}%{_datadir}/fish/vendor_completions.d/%{name}.fish
install -Dpm0644 packaging/systemd/%{name}.service \
    %{buildroot}%{_unitdir}/%{name}.service

%post
# Deliberately does not run setcap — granting a binary raw-socket access is
# the administrator's decision. See packaging/debian/postinst.
cat <<'MSG'

netwatch is installed. Packet capture needs elevated access. Prefer to
restrict the binary to a group and grant the capabilities to it:

  sudo groupadd -f netwatch
  sudo usermod -aG netwatch "$USER"   # takes effect at your next login
  sudo chown root:netwatch /usr/bin/netwatch
  sudo chmod 0750 /usr/bin/netwatch
  sudo setcap 'cap_net_raw,cap_bpf,cap_perfmon+eip' /usr/bin/netwatch

An upgrade resets the file, so re-run the last three after each one. Without
the group restriction every local account could capture. `sudo netwatch` also
works, but as root the sandbox is defence in depth only.

MSG

%files
%license LICENSE
%doc README.md CHANGELOG.md
%{_bindir}/%{name}
%{_mandir}/man1/%{name}.1*
%{_datadir}/bash-completion/completions/%{name}
%{_datadir}/zsh/site-functions/_%{name}
%{_datadir}/fish/vendor_completions.d/%{name}.fish
%{_unitdir}/%{name}.service

%changelog
* Fri Dec 25 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.1.0-1
- every tab redesigned, colour that means health, and tick or smooth graphs

* Fri Dec 25 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.1.0~rc.4-1
- the fourth 1.1 release candidate: Stats history gives back the memory it no longer needs

* Fri Dec 25 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.1.0~rc.3-1
- the third 1.1 release candidate: steady graphs on Stats, Timeline and Egress

* Thu Dec 24 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.1.0~rc.2-1
- the second 1.1 release candidate: graphs and process names stay on screen while paused

* Thu Dec 24 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.1.0~rc.1-1
- a release candidate: every tab redesigned, colour that means health, and tick or smooth graphs

* Sun Dec 06 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.0.2-1
- 1.0.1 republished: yanked pin-project-lite replaced, chrono to jiff, dependency updates

* Sun Dec 06 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.0.1-1
- sudo on macOS keeps to root's home, doctor capture_access, dependency updates

* Thu Nov 19 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.0.0-1
- Diagnose with rule maturity and earned verdicts, DNS and interface rule repairs, CIDR packet filters

* Sat Nov 14 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.0.0~rc.4-1
- Diagnose rule maturity, earned verdicts, DNS and interface rule repairs, CIDR packet filters

* Tue Nov 10 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.0.0~rc.3-1
- the third 1.0 release candidate: the capture fix line stops when netwatch isn't on PATH instead of changing the working directory on Ubuntu 26.04, with rc.2's fixes, as rc.2 was never released

* Tue Nov 10 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.0.0~rc.2-1
- the second 1.0 release candidate: memory that holds flat under a flood with transparent huge pages off, the Nix build passing on Linux 7.2, and pre-release packages named as GitHub serves them

* Sat Nov 07 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 1.0.0~rc.1-1
- the first 1.0 release candidate: an ISP outage report (netwatch uptime --md) behind a second internet target, the daemon's flow log (experimental), readable paper graphs, and release candidates in the release path

* Wed Nov 04 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.40.0-1
- the contract freeze: STABILITY.md says what 1.0 promises, a JSON Schema for each stable output, unknown config keys warn, --unstable on the experimental diagnose commands, and config saves that keep your edits

* Sat Oct 31 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.39.0-1
- hardening and evidence: seccomp and a Landlock network deny on parser threads, CAP_NET_RAW dropped where capture never reopens, offline GeoIP replacing the online lookup, a threat model, and a one-hour flood soak with published numbers

* Sun Oct 25 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.38.0-1
- native Windows collectors, PCAPNG exports, IPv6 stream joins and refreshed dependencies

* Thu Oct 22 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.37.0-1
- CI, fuzzing and supply chain: fuzz targets, cargo-deny, SBOM and attestations, auditable binaries, pcap golden tests

* Sat Oct 17 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.35.4-1
- Windows interfaces on non-English installs; scrollable interface list

* Mon Oct 05 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.35.3-1
- FreeBSD interface up-state from IFF_UP

* Sun Oct 04 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.35.2-1
- FreeBSD binary builds on 13.5 and runs on 13+

* Sat Oct 03 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.35.1-1
- Fix a flaky CI test and the spec version left behind in 0.35.0 (never published)

* Sat Oct 03 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.35.0-1
- FreeBSD support: interfaces, routes, process attribution, clipboard, and sockstat-based connections

* Thu Oct 01 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.34.0-1
- Diagnose issues expire and close when they should, Observations, schema 2

* Tue Sep 29 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.33.0-1
- Diagnose abstains on missing inputs, and a health lab tests the engine end to end

* Sun Sep 27 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.32.5-1
- 0.32.4 with its macOS test fixed

* Sun Sep 27 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.32.4-1
- terminal escapes, attacker-driven memory, capture panics, owner-only exports

* Sun Sep 20 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.32.3-1
- Diagnostic evidence rules, eBPF under the sandbox, and the RPM spec bumped
  with the crate

* Sun Sep 20 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.32.1-1
- Packaging release: deb/rpm, container image, completions and man page

* Sun Sep 20 2026 Matt Hartley <matthew.t.hartley@gmail.com> - 0.32.0-1
- Initial COPR package
