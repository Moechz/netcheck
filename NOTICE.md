# NOTICE — third-party components and attributions

This repository and the `.deb` package are an independent packaging of **NetCheck**
by Moechz. The application and its packaging files are released under the
**Apache License 2.0** — see [LICENSE](LICENSE) and the full text shipped at
`/usr/local/netcheck/compliance/LICENSE`.

- Public source repository: <https://github.com/Moechz/netcheck>
- Public rendered pages: <https://moechz.github.io/netcheck/> (see
  [notices](https://moechz.github.io/netcheck/notices.html) and
  [licences](https://moechz.github.io/netcheck/licenses.html))
- Contact / issue tracker: <https://github.com/Moechz/netcheck/issues>

## Components redistributed in the package

`bin/netcheck-bpf` is a statically linked Go binary built from
`bpfcollector/` with the Go 1.27.5 toolchain. It contains:

| Component | Version | Licence | Attribution |
|---|---|---|---|
| Go standard library | 1.27.5 | BSD-3-Clause | Copyright (c) 2009 The Go Authors |
| github.com/cilium/ebpf | v0.22.0 | MIT | Copyright (c) 2017 Nathan Sweet; (c) 2018, 2019 Cloudflare; (c) 2019 Authors of Cilium |
| golang.org/x/sys | v0.48.0 | BSD-3-Clause | Copyright (c) 2009 The Go Authors |
| cilium/ebpf example headers (`bpfcollector/_headers/`, compiled into the eBPF object) | v0.22.0 header set | BSD-2-Clause | Copyright (c) 2017 Nathan Sweet; (c) 2018, 2019 Cloudflare; (c) 2019 Authors of Cilium |

The full licence texts ship in `/usr/local/netcheck/compliance/licenses/` and are
published at <https://moechz.github.io/netcheck/licenses.html>.

The backend uses only the Python 3.10 standard library (PSF-2.0) provided by
TOS. No third-party Python package is bundled or redistributed; the optional
`requests` module is never shipped.

## Bundled executable declaration (review item V6)

The package contains exactly one bundled executable, `bin/netcheck-bpf`
(`/usr/local/netcheck/bin/netcheck-bpf`). It is our own Go/eBPF collector, not
a third-party prebuilt binary:

- **Origin:** built from `bpfcollector/` in the public source repository
  <https://github.com/Moechz/netcheck> (release tag `v1.2.65`), with Go 1.27.5;
  module versions are pinned by `bpfcollector/go.mod` / `go.sum`.
- **Purpose:** read-only network byte counters and the socket-filter eBPF
  program for `netcheck-bpf.service` (non-root, ambient capabilities
  `CAP_BPF CAP_PERFMON CAP_NET_RAW`).
- **Why it must be bundled:** TOS does not ship a Go toolchain, and building on
  the NAS at install time would fail on offline devices. The source remains
  public and the binary is reproducible.
- **Checksums (SHA-256, this release):**
  - amd64: `3c70adfe688974e5d05ea18d1694bd4836e1faaaac5f6bca2dc73259805536c5`
  - arm64: `f9ec5895679bf3cafd054f718c210aadb72ac8cd7adc9760d3e8681a891af455`
  The authoritative per-package value is generated into
  `compliance/BUNDLED-BINARY.txt`, `compliance/SBOM.json` (component
  `netcheck-bpf`) and `contract/expected.json` from the exact shipped file.
- **Build:** `CGO_ENABLED=0 GOOS=linux GOARCH=<arch> go build -trimpath
  -ldflags='-s -w -buildid=' -o bin/netcheck-bpf .`
- **Licences:** NetCheck collector Apache-2.0; bundled Go/cilium/ebpf/x/sys
  components as listed above.

## Build-time-only tools (not redistributed)

javascript-obfuscator 5.6.0 and terser 5.51.2 (BSD-2-Clause), Node.js (MIT),
the Go 1.27.5 toolchain (BSD-3-Clause), and clang/LLVM (Apache-2.0 with LLVM
exception, used only when regenerating the eBPF object on Linux).

## Trademarks

"NetCheck", "TerraMaster" and "TOS" are trademarks of their respective owners.
This package is an independent community package and is not affiliated with or
endorsed by TerraMaster.

## Licence notices

The application, its build scripts, documentation and packaging files are
licensed under Apache-2.0. Third-party components are used unmodified under the
permissive licences listed above.
