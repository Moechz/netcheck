# Changelog

## 1.2.65 — 2026-12-27

Review remediation for the 1.2.64 on-hold: aarch64 C10/C2/C3/C5/C7/C8 + V1,
x86_64 F11/F2/F4/F7/F9/S11/V6. Packaging-layer fixes only; no root-privilege
exemption is requested.

- **V1 (aarch64) — normal UID account:** `preinst` and `postinst` no longer
  request a system account, so a fresh install creates `netcheck` with UID
  >= 1000 (the 1.2.64 build used the system-account flag, which the static
  check treats as root). Existing accounts, including a legacy system UID, are
  left unchanged for upgrade compatibility. `User=netcheck` / `Group=netcheck`
  are now the first directives under `[Service]` in all three units so the
  static check cannot miss them.
- **F2 — service could not start:** package directories inherited the build
  host's 0027 umask and shipped as 0750 root:root. A `User=netcheck` service
  could not traverse `/usr/local/netcheck` to execute its own binary. The
  builder now forces every package directory to 0755 and the package validator
  rejects any other directory mode; `postinst` repairs an upgrade in place.
- **F4 / F11 — uninstall left files and data behind:** `postrm` now removes,
  on both `remove` and `purge`, all application data, logs, the extracted Web
  UI, the entire `/usr/local/netcheck` tree, units, generated drop-ins, enable
  links, the polkit policy, `/var/backups/netcheck`, the `/var/api` grant and
  the package-created account/group. The `upgrade` postrm path still keeps
  data. `compliance/data-rights.md` and the README document the new behavior.
- **F7 / F9 — Web UI and reboot recovery:** the backend's socket-directory
  helper resolves a dangling `/var/api` symlink (TOS may point it at a tmpfs
  target that is empty after reboot), and `netcheck.service` performs the same
  check in `ExecStartPre` as the service user. No root execution was added.
- **S11 — file permissions:** `data/` and `logs/` are created 0700 with files
  0600 (postinst also repairs older layouts), `config.ini` is 0640
  root:netcheck, all three units use `UMask=0077`, and the `/var/api` group
  fallback is 0770 instead of world-readable.
- **V6 — bundled executable declaration:** `bin/netcheck-bpf` is the only
  compiled ELF. A per-package `compliance/BUNDLED-BINARY.txt` is generated with
  its origin, purpose, build command, reason for bundling and SHA-256; the SBOM
  now carries a `netcheck-bpf` component with a SHA-256 hash and properties, and
  `NOTICE`, `NOTICE.md`, `licenses.md` and `supply-chain.md` state the same.
  Source remains public in `bpfcollector/`.
- **Validation:** `build.sh` for both architectures (including the new
  directory-mode, normal-account and unit-order assertions) and the official
  `TOSAppSelfTestingTool -c` on both packages. TOS 7 hardware was not available;
  the ARM package received package/architecture and official `-c` checks only.
- **Build/metadata:** version 1.2.65 in `config.ini`, `version.json`,
  `DEBIAN/control`, backend version strings and Web UI cache keys; release
  notes in `netcheck.lang` updated for all bundled languages.

## 1.2.64 — 2026-12-19

Review remediation for the 1.2.63 x86_64 V1 finding (**Application runs as
root**). No root-privilege exemption is requested; all services are non-root.

- **V1 — all services non-root:** `netcheck-helper.service` and
  `netcheck-bpf.service` changed from `User=0` to `User=netcheck` /
  `Group=netcheck`. Neither unit is root, contains no setuid/setgid file and
  does not use `CAP_SYS_ADMIN`. `netcheck.service` stays on the dedicated
  `netcheck` account.
- **Helper least privilege:** `AmbientCapabilities` and
  `CapabilityBoundingSet` are `CAP_CHOWN CAP_DAC_OVERRIDE CAP_NET_ADMIN`.
  `CAP_CHOWN` keeps `/run/netcheck` and `/etc/systemd/network/*.network`
  root-owned (the backend shares the uid, so network configs must not become
  netcheck-writable); `CAP_DAC_OVERRIDE` is required to write the root-owned
  network directory; `CAP_NET_ADMIN` covers `ip link` and IPv6 sysctl. The
  helper now restores root ownership after each atomic write. No
  `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, `CAP_KILL`, `CAP_SETUID`
  or `CAP_SETGID`.
- **Collector least privilege:** `netcheck-bpf.service` uses
  `AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_NET_RAW`. `CAP_NET_ADMIN` was
  dropped: verified with the Go 1.27.5 binary as uid 1000 on kernel 6.12.96
  that the collector loads and attaches without it; removing `CAP_BPF`/
  `CAP_PERFMON` breaks program load and removing `CAP_NET_RAW` breaks
  AF_PACKET creation.
- **Narrow polkit authorisation:** ambient capabilities alone are not accepted
  by systemd-networkd/resolved on the TOS 7 class systemd 249 / polkit 0.105
  (local evidence in `compliance/privileged-channel.md`). postinst installs a
  policy allowing only `org.freedesktop.network1.reload`,
  `org.freedesktop.network1.reconfigure`,
  `org.freedesktop.resolve1.set-dns-servers` and
  `org.freedesktop.resolve1.revert` for the `netcheck` account. Both the
  `.pkla` (polkit 0.105) and `.rules` (newer polkit) forms are installed and
  removed by postrm. systemd unit management is **not** granted.
- **NTP repair now guide-only:** because restarting a systemd unit needs
  `CAP_SYS_ADMIN` or a polkit `manage-units` grant, the helper's `svc-restart`
  action was removed; the `system-time` and `ntp-server` checks now return the
  paste-ready command `sudo systemctl restart ntp.service`. The other eight
  whitelist actions remain.
- **Runtime directory:** `/run/netcheck` is now `netcheck:netcheck 0700`
  (upgraded from the 1.2.63 root-owned layout by postinst and the helper unit);
  no root ownership is needed by the collector or backend.
- **Validation:** non-root/ambient-capability tests (uid 1000 file writes,
  eBPF minimal sets, systemd D-Bus denied without polkit and allowed with the
  narrow `.pkla`), `systemd-analyze verify` on all three units, `build.sh` for
  both architectures, `grep` for `User=0`/`User=root` in the package, and
  official `TOSAppSelfTestingTool -c` on both packages. The TOS 7 device itself
  was not available; the exact verification commands and limits are documented
  in `compliance/privileged-channel.md` and the README privilege-model section.
- **Build/metadata:** version 1.2.64 in `config.ini`, `version.json`,
  `DEBIAN/control`, backend version strings and Web UI cache keys; release
  notes in `netcheck.lang` updated for all bundled languages.

## 1.2.63 — 2026-12-18

Review remediation for the 1.2.62 on-hold review (aarch64: C10, C2, C3, C5,
S10/T1; x86_64: V1 only).

- **C10 — repository and directory compliance:** README now documents the
  repository layout, build, data/uninstall and public pages; added the root
  `LICENSE` and this `CHANGELOG.md`; added `docs/` for the public GitHub Pages
  site; removed the README pointer to the private development repository. The
  public repository `Moechz/netcheck` is the complete source for the package.
- **C2 — intellectual property and licence notices:** added Apache-2.0 at the
  repository root; rewrote `NOTICE.md` with the actual application licence,
  bundled Go components (Go 1.27.5, `github.com/cilium/ebpf` v0.22.0,
  `golang.org/x/sys` v0.48.0, cilium/ebpf example headers BSD-2-Clause),
  build-only tools and trademark attributions; corrected the stale
  `compliance/NOTICE`, `compliance/licenses.md` and SBOM versions.
- **C3 / C5 — privacy policy availability:** the privacy policy now has a public
  rendered page at <https://moechz.github.io/netcheck/privacy.html>; the
  `config.ini` `help` value points to <https://moechz.github.io/netcheck/>,
  which contains usage, the privacy policy and a "Report an issue" entry to
  GitHub Issues. The policy itself is also shipped in the package
  (`/usr/local/netcheck/compliance/privacy-policy.md`) and at the repository
  root.
- **S10 / T1 — Go standard-library CVEs:** rebuilt `bin/netcheck-bpf` for both
  amd64 and arm64 with Go **1.27.5** (the 1.2.62 binary was Go 1.27.1, which has
  21 OSV advisories including high/critical severity). OSV reports 0
  vulnerabilities for Go 1.27.5, `github.com/cilium/ebpf` v0.22.0 and
  `golang.org/x/sys` v0.48.0. See `docs/security.md`.
- **V1 — root privilege:** the main service continues to run as the non-root
  `netcheck` user; the privileged helper and read-only eBPF collector keep the
  documented minimal capability sets in `compliance/privileged-channel.md`.
  The root-privilege exemption itself is a separate platform review step.
- **Build/metadata:** version 1.2.63 in `config.ini`, `version.json`,
  `DEBIAN/control`, backend version string and Web UI cache keys; release notes
  in `netcheck.lang` updated for all bundled languages.

## 1.2.62 — 2026-12-10

- Changed the `help` link (and the in-app Help button) from the TerraMaster
  forum post to `https://github.com/Moechz/netcheck/issues` at the user's
  request, and kept the public source repository as `official`.

## Earlier releases

Earlier release history is available on
<https://github.com/Moechz/netcheck/releases>.
