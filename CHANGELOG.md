# Changelog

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
