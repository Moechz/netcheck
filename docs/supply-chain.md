# 供应链与构建来源说明（含 .deb 维护脚本）
# Supply Chain, Build Provenance and Debian Maintainer Scripts

- 适用版本：NetCheck 1.2.65（应用 ID `netcheck`）
- 本文回答审核项 **S8 / S9（可选补充）**：`.deb`、维护脚本与仓库来源说明。

---

## 一、中文版

### 1. 仓库与来源

| 用途 | 仓库 | 可见性 |
|---|---|---|
| 开发工作仓库（非审核所需；审核相关源码与构建脚本全部在公开镜像） | `Moechz/TOS-netcheck-pv` | 私有（开发期） |
| **发布仓库 = 全量应用源码镜像 + .deb 产物 + 合规材料** | `Moechz/netcheck` | 公开：https://github.com/Moechz/netcheck（config.ini `official` 即指向此处） |
| 应用源码（Python 后端 `lib/`、Web UI `webui/`、Go/eBPF 采集器 `bpfcollector/`、维护脚本 `DEBIAN/`、单元 `init.d/`、构建与测试 `tools/`+`tests/`） | `Moechz/netcheck` 对应目录 | 公开；`vendor/` 不入镜像，依赖由 `go.mod`/`go.sum` 锁定，构建时下载 |
| 源码版本快照 | 每个 Release 附带 `netcheck_<版本>_src.tar.gz`（含 SHA-256） | 公开，随 Release 下载 |
| 合规材料（本目录） | `Moechz/netcheck/compliance/` | 公开 URL，可直接下载比对 |

**包内可审计性 / 内置可执行文件声明（V6）**：自 1.2.60 起 deb 内 Python 后端以明文
`.py` 随包分发（此前的相邻 `.pyc` 字节码载荷已移除）；Web UI 为明文 HTML/JS/CSS。
包内唯一的编译 ELF 是 `bin/netcheck-bpf`，来源、用途与校验和如下：

| 项 | 内容 |
|---|---|
| 文件 | `/usr/local/netcheck/bin/netcheck-bpf` |
| 来源 | 公开仓库 `Moechz/netcheck` 的 `bpfcollector/`（tag `v1.2.65`），Go 1.27.5 构建；依赖版本由 `go.mod`/`go.sum` 锁定 |
| 用途 | 只读 eBPF 流量采集器（AF_PACKET 字节计数 + socket-filter 程序），由非 root 的 `netcheck-bpf.service` 以最小 ambient 能力运行 |
| 为何必须内置 | TOS 设备不提供 Go 工具链；安装时现编会在离线 NAS 上失败。源码公开、构建可复现，故内置一个受校验和保护的 ELF |
| 构建命令 | `CGO_ENABLED=0 GOOS=linux GOARCH=<arch> go build -trimpath -ldflags='-s -w -buildid=' -o bin/netcheck-bpf .` |
| SHA-256（1.2.65） | amd64 `3c70adfe688974e5d05ea18d1694bd4836e1faaaac5f6bca2dc73259805536c5`；arm64 `f9ec5895679bf3cafd054f718c210aadb72ac8cd7adc9760d3e8681a891af455` |
| 随包声明 | `compliance/BUNDLED-BINARY.txt`（按实际构建生成）、`compliance/SBOM.json` 的 `netcheck-bpf` 组件（`hashes`）、`contract/expected.json` 的 `bpf_collector_binary_sha256` |

应用的全部可执行代码均由上述源码构建，无第三方预编译产物：
`bin/netcheck`、`bin/netcheck-helper` 是包内 Python 入口脚本，`bin/netcheck-bpf`
由 `bpfcollector/`（Go，依赖由 `go.mod`/`go.sum` 锁定，构建时下载）编译而来，`webui.bz2` 由
`webui/` 打包而来。

> 审核如需**明文源码**（后端 `.py`、前端未混淆 `.js`、eBPF `.bpf.c`），可通过
> https://github.com/Moechz/netcheck/issues 索取：我们提供只读仓库访问或源码压缩包（含构建脚本），
> 用于平台侧静态审计，作为「L1/L2 保护」与「可审计性」的平衡。

### 2. 构建环境与命令（可复现）

```bash
# 环境：macOS/Linux 均可；Python 3.10（目标设备版本，用于生成兼容 .pyc）、
#       Node 18+（前端检查与压缩）、Go 1.27.5（模块由 go.mod/go.sum 锁定）
#       dpkg-deb（Linux 可选；无 dpkg-deb 时使用内置 GNU deb 写入器）

cd netcheck
./build.sh amd64       # 产出 netcheck_1.2.65_amd64.deb + .sha256
./build.sh arm64       # 产出 netcheck_1.2.65_arm64.deb + .sha256
```

`build.sh` 的 8 个强制步骤：

1. Python 全量编译检查（`compileall`）；
2. WebUI 语法、i18n 键一致性、API 客户端、剪贴板、布局、导航图标检查（Node）；
3. Go/eBPF 采集器构建（`NETCHECK_GO` 或 Go 1.27.5 在 PATH 时从源码重建；无 Go 工具链时使用仓库内已提交的 `bin/netcheck-bpf`）；
4. 行尾检查（禁止 CRLF）；
5. TOS 元数据校验（`config.ini` / `DEBIAN/control` / `version.json` 版本一致、
   14 种官方语言、图标 512×512 等）；
6. 三个服务必须为非 root（`User=netcheck` / `Group=netcheck`），helper/collector 必须使用 ambient capabilities 并声明 capability bounding set，且不得授予 `CAP_SYS_ADMIN`；主服务使用官方路径；
7. 契约（`contract/expected.json`）与 `webui.bz2` 生成、合规材料（本目录）打包、
   SBOM 与 MANIFEST 生成；
8. Debian 打包与结构校验（成员顺序、`./` 前缀布局、架构、md5sums、必需文件、
   许可证与合规材料存在性）。

**确定性处理**：包内所有条目 `mtime=0`、`uid/gid=0`、`uname/gname=root`；
排除 `.DS_Store`/`__pycache__`；`bin/netcheck-bpf` 使用
`-trimpath -ldflags='-s -w -buildid='`；后端 `lib/` 以明文 `.py` 随包分发（`compileall` 仅作语法检查），前端 JS 经
javascript-obfuscator 处理（L2）。上述工具版本记录于 SBOM 的 `metadata.tools`。

### 3. .deb 维护脚本（S8/S9 核验对象）

四个脚本位于包的 control 成员中，可直接抽取核验：

```bash
dpkg-deb -e netcheck_1.2.65_amd64.deb /tmp/netcheck-control
ls -l /tmp/netcheck-control      # control md5sums preinst postinst prerm postrm
sha256sum /tmp/netcheck-control/postinst /tmp/netcheck-control/prerm \
          /tmp/netcheck-control/postrm /tmp/netcheck-control/preinst
```

| 脚本 | 行为摘要（仅使用幂等命令，无网络访问、无脚本下载） |
|---|---|
| `preinst` | 解包前创建专用普通账户/组 `netcheck`（不使用 system 账号参数，新账号 UID ≥ 1000；已存在则不动）；任何失败都不阻断 dpkg，由 `postinst` 重试 |
| `postinst` | ① 兜底创建普通账户/组；② 创建 `data/` 与 `logs/` 并设为 `netcheck` 的 0700/0600（S11）；③ 处理 TOS 的 `/var/api`（符号链接目标、ACL 或 0770 组回退）；④ 解包 `webui.bz2` → `webui/`；⑤ 注册 `/usr/www/netcheck` 符号链接；⑥ 修正包目录为 0755（F2）；⑦ 安装三个 systemd 单元、`/run/netcheck` 属主与窄范围 polkit 策略 → `daemon-reload` → `enable` → `restart` |
| `prerm` | `systemctl stop` 并 `disable` 三个单元 |
| `postrm` | 普通 `remove` 与 `purge` 都完整清理（F4/F11）：`/usr/www/netcheck`、`/run/netcheck`、`data/`、`logs/`、生成的 `webui/`、整个 `/usr/local/netcheck`、三个单元及其 drop-in/启用链接、polkit 策略、`/var/backups/netcheck`、服务账户与组；升级时不清理 |

脚本的 SHA-256 与字节数同时记录在包内 `compliance/MANIFEST.json`，便于逐版本比对；
脚本不进行任何网络下载、不执行 `curl|bash`、不修改与自身无关的目录。

### 4. 包结构

```
netcheck_1.2.65_<arch>.deb
├── debian-binary
├── control.tar.gz   → control, md5sums, preinst, postinst, prerm, postrm
└── data.tar.gz      → ./usr/local/netcheck/
                        ├── bin/{netcheck,netcheck-helper,netcheck-bpf}
                        ├── lib/netcheck/**.py
                        ├── webui.bz2（含 compliance/*.html）
                        ├── init.d/*.service
                        ├── config.ini, netcheck.lang, version.json
                        ├── contract/expected.json
                        ├── compliance/{README,privacy-policy,third-party-services,
                        │               data-rights,licenses,privileged-channel,
                        │               supply-chain}.md, MANIFEST.json, SBOM.json,
                        │               licenses/*, LICENSE, NOTICE
                        ├── LICENSE, NOTICE
                        └── images/icons/netcheck.svg
                      → ./usr/share/doc/netcheck/copyright
```

### 5. 独立复核命令

```bash
sha256sum -c netcheck_1.2.65_amd64.deb.sha256
dpkg-deb -I netcheck_1.2.65_amd64.deb          # control 字段与版本
dpkg-deb -c netcheck_1.2.65_amd64.deb | head   # 文件清单与权限
dpkg-deb -e netcheck_1.2.65_amd64.deb /tmp/nc  # 维护脚本
python3 - <<'PY'                                # 契约哈希比对（安装后）
import json,hashlib,pathlib
c=json.load(open('/usr/local/netcheck/contract/expected.json'))
for name,key in (('bin/netcheck','backend_binary_sha256'),
                 ('bin/netcheck-helper','helper_binary_sha256'),
                 ('bin/netcheck-bpf','bpf_collector_binary_sha256'),
                 ('webui.bz2','webui_bz2_sha256')):
    p=pathlib.Path('/usr/local/netcheck')/name
    print(name, hashlib.sha256(p.read_bytes()).hexdigest()==c[key])
PY
```

### 6. SBOM

`compliance/SBOM.json` 为 CycloneDX 1.5 风格的最小软件物料清单，列出应用本体
（Apache-2.0）与全部随包/构建期组件及其 SPDX 许可证标识；其中 `netcheck-bpf`
组件带 `SHA-256` 哈希、来源与“为何必须内置”属性（V6）。`MANIFEST.json` 列出
每个合规文件与维护脚本的 SHA-256、契约哈希与构建信息；`BUNDLED-BINARY.txt`
是按实际 ELF 生成的逐包校验和声明。

---

## 二、English version

Development happens in the private repository `Moechz/TOS-netcheck-pv` (not
required for review; every review-relevant source file and build script is
mirrored in the public repository); release
artifacts and compliance material are published at
https://github.com/Moechz/netcheck. Every binary in the package is built from
that source on a controlled build host — nothing is precompiled by a third
party: `bin/netcheck`/`bin/netcheck-helper` are the Python entry points,
`bin/netcheck-bpf` comes from `bpfcollector/` (Go, module versions pinned by
`go.mod`/`go.sum`), and
`webui.bz2` is packaged from `webui/`. Plaintext source (`.py`, unobfuscated
`.js`, `.bpf.c`) is available on request for platform-side static review.

Build: `./build.sh amd64` and `./build.sh arm64`, with the eight mandatory
stages listed above (compile checks, WebUI/i18n checks, Go build, CRLF check,
TOS metadata validation, non-root/all-services capability check, contract/webui/compliance/SBOM
generation, packaging validation). Staging is deterministic (`mtime=0`,
`uid/gid=0`, root names, no `.DS_Store`/`__pycache__`, `-trimpath -s -w
-buildid=`); `lib/` ships as plain Python `.py` files and the frontend JS is
obfuscated, with tool versions recorded in the SBOM.

The four Debian maintainer scripts are inside the control member and can be
extracted with `dpkg-deb -e`; their SHA-256 and sizes are recorded in
`compliance/MANIFEST.json`. `preinst` creates the normal-UID (>= 1000)
`netcheck` account/group before unpack (existing accounts are left untouched);
`postinst` retries that account creation, prepares private 0700/0600
data/log directories and the TOS `/var/api` ACL, unpacks `webui.bz2`, links
`/usr/www/netcheck`, normalises package directories to 0755, registers the
three systemd units, normalises `/run/netcheck` and installs the narrow polkit
policy used by the non-root helper; `prerm` stops and disables them; `postrm`
removes `/usr/www/netcheck`, all application data/logs, the application
directory, runtime sockets, unit files, unit drop-ins, the polkit policy and
the service account on both `remove` and `purge` (upgrades are untouched). No
maintainer script downloads anything or touches unrelated paths. Verification
commands and the CycloneDX-style `SBOM.json` / `MANIFEST.json`, plus the
per-package `BUNDLED-BINARY.txt` (V6 origin/purpose/SHA-256 declaration), are
provided in sections 5 and 6.
