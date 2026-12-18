# NOTICE — third-party components and attributions

This repository and the `.deb` package are an independent packaging of **NetCheck**
by Moechz. The application and its packaging files are released under the
**Apache License 2.0** — see [LICENSE](LICENSE.html) and the full text shipped at
`/usr/local/netcheck/compliance/LICENSE`.

- Public source repository: <https://github.com/Moechz/netcheck>
- Public rendered pages: <https://moechz.github.io/netcheck/> (see the
  [notices page](https://moechz.github.io/netcheck/notices.html) and the
  [licence page](https://moechz.github.io/netcheck/licenses.html))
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
