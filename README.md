# NetCheck — Network Diagnostics & Repair for TOS 7

![Release](https://img.shields.io/badge/release-1.2.65-2E8B52) ![TOS](https://img.shields.io/badge/platform-TerraMaster%20TOS%207-1877f2) ![Languages](https://img.shields.io/badge/i18n-23%20languages-0d9488)

**NetCheck** is a network health application for TerraMaster NAS running **TOS 7**. It diagnoses connectivity problems from the TOS web UI, explains what broke and where, and walks you through safe repairs — no SSH required.

---

## ✨ Features

### One-click full diagnosis
Nine check groups cover the whole path from cable to cloud: **Link layer · IPv4 · Routing · DNS · IPv6 · Internet · TOS services · Transport**. Every item reports **Pass / Warn / Fail** with measured values and human-readable reasons — from cable errors to DNS hijacking, clock skew to SMB multichannel.

### Guided repair wizard
Fix broken settings through a four-step wizard: **back up configuration → apply fix → verify connectivity → record history**. Every repair is reversible with pre-fix snapshots.

### Interface inspector
All physical, OVS bridge, virtual, tunnel, and Docker interfaces in one table — state, speed, duplex, driver, MTU, error counters, and bearer relationships.

### Monitoring & alerts
Gateway RTT and packet-loss trends (1/7/30 days), continuous background sampling, and an alert history that tells you *when* the network was bad, not just that it was.

### Security exposure scan
Firewall status, listening-port exposure with risk levels, and remote-tunnel state — find that SSH port bound to `0.0.0.0` before someone else does.

### Targeted tools
Device discovery with IP-conflict detection · TCP/UDP port check · traceroute breakpoint hunting · local-vs-public DNS comparison.

### Config snapshots & history
Version your network configuration with notes, diff before/after, and restore in one click. Diagnosis and repair history keeps scores, actions, and downloadable reports.

### Truly international
**23 languages** including English, Chinese, German, French, Japanese, Korean, and Russian — with full right-to-left layout for Arabic and Hebrew. Light & dark themes included.

---

## 🔍 Source & auditability

This repository is the application's complete public source: the Python backend
([`lib/`](./lib), shipped as plain `.py` inside the package), the web UI
([`webui/`](./webui)), the Go/eBPF traffic collector
([`bpfcollector/`](./bpfcollector) — source of the single compiled ELF
`bin/netcheck-bpf`, including the embedded BPF program `_bpf/traffic.bpf.c`),
the maintainer scripts ([`DEBIAN/`](./DEBIAN)), systemd units
([`init.d/`](./init.d)), and the build/test suites ([`tools/`](./tools),
[`tests/`](./tests)). The collector is rebuilt from source with **Go 1.27.5**;
Go modules are pinned by `bpfcollector/go.mod`/`go.sum` (a `go mod vendor` step
is optional, not required). A full source snapshot pinned to each version is
attached to every Release as `netcheck_<version>_src.tar.gz` with its SHA-256.

## 🗂 Repository layout

| Path | Contents |
|---|---|
| `lib/` | Python 3.10 backend and diagnostics/repair engine |
| `webui/` | SPA shell, assets and generated in-package compliance pages |
| `bpfcollector/` | Go/eBPF collector source, BPF program, vendored headers, `go.mod`/`go.sum` |
| `DEBIAN/` | dpkg maintainer scripts (`preinst`/`postinst`/`prerm`/`postrm`) |
| `init.d/` | systemd units (non-root backend, repair helper, eBPF collector) |
| `tools/` | deb builder, compliance/README generators, release helpers |
| `tests/` | packaging, compliance, i18n and API tests |
| `compliance/` | privacy policy, third-party services, data rights, licences, privileged-channel and supply-chain dossier |
| `docs/` | public GitHub Pages sources: help, privacy, notices, licences, security |
| `release/` | per-version package manifests and source bundles |
| `bin/` | Python entry points (the Go collector is built to `bin/netcheck-bpf` by `build.sh`) |
| `.github/` | CI workflows |

## 📦 Install

**Requirements**: TerraMaster NAS with TOS 7 · Intel/AMD (amd64) or ARM (arm64)

Download the package matching your NAS architecture from [Releases](https://github.com/Moechz/netcheck/releases) or the table below, verify the checksum, and install with TOS package tools.

**Which package do I need?** Run `dpkg --print-architecture` over SSH — its output (`amd64` or `arm64`) is exactly the file suffix you need. Alternatively, check the CPU in TOS Control Panel: Intel/AMD processors → `amd64`, ARM processors → `arm64`. The suffix always matches the package's internal Debian architecture, so `dpkg -i` will also refuse a mismatched one.

```bash
curl -LO https://github.com/Moechz/netcheck/releases/download/v1.2.65/netcheck_1.2.65_amd64.deb
curl -LO https://github.com/Moechz/netcheck/releases/download/v1.2.65/netcheck_1.2.65_amd64.deb.sha256
shasum -a 256 -c netcheck_1.2.65_amd64.deb.sha256   # optional integrity check
sudo dpkg -i netcheck_1.2.65_amd64.deb
```

After installation, open NetCheck from the TOS desktop and create the admin account on first launch.

## Current release: 1.2.65

| Architecture | For NAS with | Package | SHA-256 |
|---|---|---|---|
| amd64 (x86-64) | Intel / AMD 64-bit models | [netcheck_1.2.65_amd64.deb](https://github.com/Moechz/netcheck/releases/download/v1.2.65/netcheck_1.2.65_amd64.deb) | `a20f1de97074903367ab85256ac2557a24efc8cf5a0a64098c12d0fbe3a5bb34` |
| arm64 (aarch64) | ARM 64-bit models | [netcheck_1.2.65_arm64.deb](https://github.com/Moechz/netcheck/releases/download/v1.2.65/netcheck_1.2.65_arm64.deb) | `cf9de8ba3b1cfb0ff8c52d6ac5efb03a97610b10bbd179d69e2c1234051c5567` |

Not sure? `dpkg --print-architecture` over SSH tells you which one. 不确定机型时，SSH 执行 `dpkg --print-architecture`，输出什么后缀就下载哪个包。

## Verify

```bash
shasum -a 256 -c netcheck_1.2.65_amd64.deb.sha256
shasum -a 256 -c netcheck_1.2.65_arm64.deb.sha256
```

## 🛠 Build from source

Requirements: Python 3.10+, Node.js 18+ with `javascript-obfuscator` 5.6.0
(packaging-time only), Go 1.27.5, and `dpkg-deb`. Run from the repository root:

```bash
export NETCHECK_GO=/path/to/go1.27.5/bin/go   # or put Go 1.27.5 in PATH
./build.sh x86_64                             # builds bin/netcheck-bpf for amd64
./build.sh aarch64                            # builds bin/netcheck-bpf for arm64
```

`build.sh` compiles the Go/eBPF collector for the selected architecture, runs
the metadata and JS checks, regenerates the compliance pages and writes
`netcheck_<version>_<deb-arch>.deb` plus its `.sha256`. The shipped collector's
module metadata can be verified with `go version -m bin/netcheck-bpf`.

## 🗑 Data and uninstallation

NetCheck stores its data under `/usr/local/netcheck/data` (accounts, settings,
history, trends, alerts, snapshots and repair backups) and logs under
`/usr/local/netcheck/logs`; runtime sockets live under `/run/netcheck`.

```bash
sudo dpkg -r netcheck       # full uninstall: data, logs, units and account
sudo dpkg --purge netcheck  # same cleanup (purge leaves no package residue)
```

Both remove and purge delete `/usr/local/netcheck` (including `data/` and
`logs/`), service units, drop-ins, runtime sockets, the polkit policy and the
package-created account. Back up `/usr/local/netcheck/data` first if you need
it; version upgrades do not delete data. The App Center's remove action uses
the same package scripts. See `compliance/data-rights.md` for per-item deletion
paths and export options.

## 🔐 Compliance & policies

Privacy policy, third-party service and data-flow disclosure, open-source
licence notices, user data access/correction/deletion paths, the non-root
privilege model dossier and the software bill of materials ship with every
package under `/usr/local/netcheck/compliance/`, and are published as rendered
pages at <https://moechz.github.io/netcheck/>:

- [Help, usage and issue reporting](https://moechz.github.io/netcheck/) — the `help` URL in `config.ini`
- [Privacy policy](https://moechz.github.io/netcheck/privacy.html)
- [Licence notices and attributions](https://moechz.github.io/netcheck/notices.html)
- [Licences & dependencies](https://moechz.github.io/netcheck/licenses.html)
- [Third-party services & data flows](https://moechz.github.io/netcheck/third-party-services.html)
- [Data access, correction and deletion](https://moechz.github.io/netcheck/data-rights.html)
- [Non-root privilege model: capabilities, authorisation & verification](https://moechz.github.io/netcheck/privileged-channel.html)
- [Supply chain & build provenance](https://moechz.github.io/netcheck/supply-chain.html)
- [Security and CVE remediation note](https://moechz.github.io/netcheck/security.html)
- [Software bill of materials](compliance/SBOM.json)
- [Per-architecture package manifest](release/1.2.65/MANIFEST.amd64.json) (package SHA-256 and every packaged file hash)

## Privilege model and verification

NetCheck 1.2.65 keeps root out of **all** services and uses a normal UID >= 1000
service account for review item V1. The
backend, repair helper and eBPF collector run as the same dedicated non-root
`netcheck` account, with no setuid/setgid files and no `CAP_SYS_ADMIN`:

| Unit | Capabilities (ambient + bounding) | Why |
|---|---|---|
| `netcheck.service` | none | backend, WebUI API, diagnostics |
| `netcheck-helper.service` | `CAP_CHOWN CAP_DAC_OVERRIDE CAP_NET_ADMIN` | write root-owned `/etc/systemd/network` files while keeping them root-owned; `ip link` / IPv6 sysctl |
| `netcheck-bpf.service` | `CAP_BPF CAP_PERFMON CAP_NET_RAW` | load the socket-filter eBPF program and open AF_PACKET sockets; no CAP_NET_ADMIN is needed |

systemd-networkd / systemd-resolved D-Bus methods are authorised by a narrow
polkit policy installed by the package (networkd reload/reconfigure and
resolved DNS set/revert only). It does **not** grant systemd unit management,
which is why the NTP service restart is guide-only (`sudo systemctl restart
ntp.service`) instead of being executed by the helper. All services keep
`NoNewPrivileges=true`; the helper preserves root ownership of network files
after each atomic replacement.

Verify on a device:

```bash
systemctl show -p User -p Group -p AmbientCapabilities \
  -p CapabilityBoundingSet -p NoNewPrivileges \
  netcheck.service netcheck-helper.service netcheck-bpf.service
find /usr/local/netcheck -perm -4000 -o -perm -2000
getcap -r /usr/local/netcheck 2>/dev/null
grep -RIn -E '^User=(0|root)$' /usr/local/netcheck/init.d
```

The full rationale, local test evidence and the narrow polkit policy are in
[the privilege-model dossier](https://moechz.github.io/netcheck/privileged-channel.html)
and in `compliance/privileged-channel.md` inside the package.

## Privacy

NetCheck runs entirely on your NAS. The developer does not collect or have access
to your data; there is no telemetry or analytics. Data is kept until you delete
it, and you can export or delete it at any time. Full policy:
[PRIVACY.md](PRIVACY.md) · <https://moechz.github.io/netcheck/privacy.html>.

## Third-party services (API disclosure)

The developer operates no server in this path; the app contacts only the services
you configure. Full table: [docs/third-party-services.md](docs/third-party-services.md)
or `compliance/third-party-services.md` §2/§3.

## Licence and attributions

**Apache-2.0** — see [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md). "NetCheck",
"TerraMaster" and "TOS" are trademarks of their respective owners; this is an
independent community package. Rendered notices:
<https://moechz.github.io/netcheck/notices.html>.

## Support

- Help page: <https://moechz.github.io/netcheck/>
- Report an issue: <https://github.com/Moechz/netcheck/issues>
- Email: moechz@163.com

## Security

The package ships Go 1.27.5 for `bin/netcheck-bpf`. OSV reports no known
vulnerabilities for Go standard library 1.27.5, `github.com/cilium/ebpf`
v0.22.0 or `golang.org/x/sys` v0.48.0; the previous Go 1.27.1 toolchain had
known high/critical standard-library advisories. See
[docs/security.md](docs/security.md) for the remediation note and evidence.
