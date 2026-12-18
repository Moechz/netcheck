# Security and CVE remediation note (S10 / T1)

## Finding

The 1.2.62 aarch64 review recorded **S10 / T1: "High or critical severity CVE
detected"** at item granularity. No CVE identifier was supplied, and the review
report's verification summary says the vulnerability scan was **not run**
("scanner unavailable in this review environment"). The x86_64 report did not
include S10/T1. NetCheck does not ship a container image; the scanner-visible
artefact is the statically linked Go collector `bin/netcheck-bpf`.

## Investigation

1. **Upstream check (done first).** `Moechz/netcheck` had no release or tag newer
   than `v1.2.62` (latest Release published 2026-12-10; `main` was the 1.2.62
   source at remediation time). There was therefore no newer upstream package to
   adopt.
2. **Artefact inspection.** `go version -m bin/netcheck-bpf` on the 1.2.62
   package showed `go1.27.1`, `github.com/cilium/ebpf v0.22.0` and
   `golang.org/x/sys v0.48.0`. The packaged 1.2.62 SBOM and licence notes were
   stale and still listed `cilium/ebpf v0.15.0`, `golang.org/x/sys v0.15.0` and
   `golang.org/x/exp`; those documents are corrected in 1.2.63.
3. **OSV query.**
   - Go standard library `1.27.1`: **21 advisories**, including high/critical
     ones such as `GO-2026-6612` (CVE-2026-78663, HTTP/2 double flow-control
     refund, CVSS 9.1), `GO-2026-6604` (CVE-2026-56857, Root.Mkdir on Windows,
     CVSS 9.8, not applicable on Linux) and multiple CVSS 7.5 HTTP/1, HTTP/2,
     MIME, JSON and IDNA issues.
   - Go standard library `1.27.5`: **0 advisories**.
   - `github.com/cilium/ebpf v0.22.0`: **0 advisories**.
   - `golang.org/x/sys v0.48.0`: **0 advisories**.
4. **Reachability.** `netcheck-bpf` is a local collector; it exposes a snapshot
   endpoint over a Unix socket and imports `net/http`, so part of the Go
   standard-library surface is compiled in. Instead of arguing that the findings
   are unreachable, 1.2.63 is rebuilt with the fixed Go release, which removes
   the affected standard-library code entirely.

## Remediation in 1.2.63

- `bin/netcheck-bpf` for both `amd64` and `arm64` is rebuilt from
  `bpfcollector/` with **Go 1.27.5**.
- Module versions remain pinned and clean: `github.com/cilium/ebpf v0.22.0`,
  `golang.org/x/sys v0.48.0` (see `bpfcollector/go.mod`/`go.sum`). The optional
  indirect `golang.org/x/sync` is not linked into the shipped binary.
- `compliance/SBOM.json`, `compliance/licenses.md`, `compliance/NOTICE` and
  `NOTICE.md` now list the versions actually linked into the binary.
- Verification evidence after the rebuild:

  ```
  $ go version -m bin/netcheck-bpf
  bin/netcheck-bpf: go1.27.5
      dep github.com/cilium/ebpf   v0.22.0
      dep golang.org/x/sys         v0.48.0
  $ # OSV: stdlib@1.27.5, cilium/ebpf@0.22.0, golang.org/x/sys@0.48.0 -> 0 vulnerabilities
  ```

No claim is made that the 1.2.62 scanner finding is fixed by documentation
alone: the shipped binary in 1.2.63 is a different, rebuilt Go 1.27.5 binary.

## Regression guidance

The build must keep using a current patched Go toolchain. `bpfcollector/go.mod`
declares the minimum Go language version; `build.sh` rebuilds from source when a
Go toolchain is available and preserves the previous binary only when no Go
toolchain is installed. Before a store submission, run `go version -m
bin/netcheck-bpf` and an OSV query for the Go standard library and the module
versions.

## Other review items addressed in 1.2.63

- **C10** — public repository and README repository layout completed; root
  `LICENSE`, `CHANGELOG.md` and `docs/` added; the README no longer points to a
  private development repository.
- **C2** — root `LICENSE` added (Apache-2.0); `NOTICE.md` rewritten with the
  actual licence, component versions, build-only tools and trademark notices;
  licence notices and SBOM corrected.
- **C3 / C5** — privacy policy is available in the package, at the repository
  root and as a public rendered page at
  <https://moechz.github.io/netcheck/privacy.html>; the `help` URL now opens
  <https://moechz.github.io/netcheck/>, which includes usage, privacy and a
  "Report an issue" entry to GitHub Issues.
- **V1** — the privileged helper and eBPF collector still run with the minimal
  capability sets documented in `compliance/privileged-channel.md`; the main
  backend runs as the non-root `netcheck` user. A root-privilege exemption for
  the helper remains separate from the documentation remediation above.
