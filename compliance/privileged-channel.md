# 非 root 特权通道：最小能力、授权范围与验证说明
# Non-root Privileged Channel: Least Privilege, Authorisation Scope and Verification

- 适用版本：NetCheck 1.2.65（应用 ID `netcheck`）
- 本文回答审核项 **V1 / S1**：本版本没有以 root 运行的服务，也不需要
  root 权限豁免。`netcheck.service`、`netcheck-helper.service`、
  `netcheck-bpf.service` 全部以专用非 root 账户 `netcheck` 运行，仅通过
  systemd 的 `AmbientCapabilities` 保留各自真正需要的 Linux 能力，不包含
  setuid/setgid 二进制，不授予 `CAP_SYS_ADMIN`。
- 本版本不再申请 R1 例外，也不再依赖任何 root 辅助服务授权。
- 与 1.2.63 的差异：`netcheck-helper.service` 与 `netcheck-bpf.service` 从
  `User=0`（root）改为 `User=netcheck`，并补齐 `AmbientCapabilities`；
  `netcheck-bpf.service` 不再需要 `CAP_NET_ADMIN`；systemd-networkd /
  systemd-resolved 的 D-Bus 方法改由一份只覆盖四个网络动作的窄范围 polkit
  策略授权；NTP 服务重启（`svc-restart`）不再由 helper 自动执行，改为
  「指引模式」（`sudo systemctl restart ntp.service`）。

---

## 一、中文版

### 1. 组件与运行身份（包内定义：`/usr/local/netcheck/init.d/`）

| 单元 | 运行身份 | 能力（Permitted/Inheritable/Ambient） | 作用 | 是否必需 |
|---|---|---|---|---|
| `netcheck.service` | `User=netcheck`，`Group=netcheck` | 无 | 后端、WebUI 数据接口、诊断、监控 | 必需 |
| `netcheck-helper.service` | `User=netcheck`，`Group=netcheck` | `CAP_CHOWN CAP_DAC_OVERRIDE CAP_NET_ADMIN` | 仅执行白名单内的网络修复动作 | **可选**（缺失时应用自动降级为「指引模式」） |
| `netcheck-bpf.service` | `User=netcheck`，`Group=netcheck` | `CAP_BPF CAP_PERFMON CAP_NET_RAW` | 只读实时速率计数（AF_PACKET + eBPF map） | **可选**（缺失/失败时自动回退 `/proc/net/dev`） |

三个单元都设置 `NoNewPrivileges=true`、`RestrictSUIDSGID=true`、
`LockPersonality=true`、`SystemCallArchitectures=native`，并保留
`RestrictAddressFamilies`。包内**不含**任何 setuid/setgid 文件，也不使用
`setcap`：

```bash
find /usr/local/netcheck -perm -4000 -o -perm -2000   # 应为空
getcap -r /usr/local/netcheck 2>/dev/null             # 应为空
grep -RIn -E '^User=(0|root)$|^Group=(0|root)$' \
  /usr/local/netcheck/init.d /etc/systemd/system/netcheck*.service   # 应为空
```

TOS 部分安装会把用户名 `root` 重映射到无能力的诱饵 uid 9999。本版本不再
让任何服务解析或使用 `root`，该问题不再影响运行。`netcheck` 由
`preinst`/`postinst` 创建为**普通账户（UID ≥ 1000）**，不请求 system 账号；
组名 `netcheck` 的 gid 因机器而异，因此所有单元按**名称**引用该账户/组，不
硬编码 uid/gid。

**V1 静态判定说明（1.2.65）**：1.2.64 aarch64 的判词原文为
`Package inspection: systemd unit does not declare a non-root account or
explicitly set a non-root User= => the service runs as root (evidence:
netcheck-bpf.service, netcheck-helper.service)`。当版两个单元其实已有
`User=netcheck`，但声明位于 [Service] 段较深的注释之后，且建号脚本使用了
system 账号参数（新账号 UID < 1000，静态检查会视为 root）。本版同时消除这两个
诱因：三个单元的 `User=`/`Group=` 紧跟 `[Service]` 段首，建号改为普通 UID；
已有 system UID 账号不迁移以兼容升级。复核命令：

```bash
getent passwd netcheck   # uid 应 >= 1000（1.2.64 遗留账号除外）
id -u netcheck
sed -n '1,10p' /etc/systemd/system/netcheck.service \
  /etc/systemd/system/netcheck-helper.service \
  /etc/systemd/system/netcheck-bpf.service   # 都应看到 User=netcheck
```

### 2. 为什么仍然需要这些能力

能力只在对应进程内生效，并且与 `NoNewPrivileges=true`、文件系统权限、
白名单、审计一起使用。**没有**授予 `CAP_SYS_ADMIN`、`CAP_SYS_MODULE`、
`CAP_SYS_PTRACE`、`CAP_SYS_RAWIO`、`CAP_DAC_READ_SEARCH`、`CAP_SETUID`、
`CAP_SETGID`、`CAP_KILL`、`CAP_SYS_TIME`、`CAP_NET_RAW`（helper 不需要）、
`CAP_SYS_RESOURCE`。

`netcheck-helper.service`：

| 能力 | 唯一用途 | 为什么不能去掉 |
|---|---|---|
| `CAP_CHOWN` | 启动时把 `/run/netcheck` 归一化为 `netcheck:netcheck 0700`；原子替换后把 `/etc/systemd/network/*.network` 保持/设为 `root:root` | 升级会遗留旧版 `root:netcheck` 的运行时目录；网络配置若变成 `netcheck` 属主，主后端（同一 uid）就能绕过 helper 直接修改系统网络配置，破坏信任边界 |
| `CAP_DAC_OVERRIDE` | 写入 root 属主的 `/etc/systemd/network` 目录与文件（含临时文件创建、原子替换） | TOS 的网络配置由 root 拥有；非 root 进程没有该能力无法改动，只能停留在只读诊断 |
| `CAP_NET_ADMIN` | `ip link set up/down`、`ip link set mtu`、`sysctl -w net.ipv6.conf.<if>.disable_ipv6=0` 的内核授权 | 这些是改网卡状态/IPv6 开关的必要条件；helper 不抓包，故不授予 `CAP_NET_RAW` |

`netcheck-bpf.service`：

| 能力 | 唯一用途 | 实测证据（Linux 6.12.96，uid 1000） |
|---|---|---|
| `CAP_BPF` | 加载 socket-filter eBPF 程序、创建 `traffic` map | 去掉后加载/建 map 报 `operation not permitted` |
| `CAP_PERFMON` | BPF verifier/loader 所需（kernel ≥5.8 的细分能力） | 去掉后 `program count_packet: load program: permission denied` |
| `CAP_NET_RAW` | 创建 `AF_PACKET` 套接字以统计每网卡字节/包数 | 去掉后 `open AF_PACKET for lo: operation not permitted` |

**`CAP_NET_ADMIN` 不是本采集器必需的**：过滤器附加到本进程自己创建的
AF_PACKET 套接字，采集器不改变网络状态。用同一份 Go 1.27.5 二进制在
netns 与真实主机上以非 root + `CAP_BPF CAP_PERFMON CAP_NET_RAW` 运行，
均成功监听；加不加 `CAP_NET_ADMIN` 行为相同，故本版本不再授予它。
`LimitMEMLOCK=infinity` 由 systemd 在降权前设置，不需要
`CAP_SYS_RESOURCE`。

### 3. systemd-networkd / systemd-resolved 的 D-Bus 授权

仅靠 ambient capabilities 不能完成全部网络修复：systemd-networkd 与
systemd-resolved 的 D-Bus 方法除能力检查外还走 polkit，而 TOS 7 同代的
systemd 249 / polkit 0.105 在本机实测**不承认**非 root 进程的
`CAP_NET_ADMIN`/`CAP_SYS_ADMIN`（见第 5 节）。因此本包安装一份**窄范围**
polkit 策略，只允许 `netcheck` 账户调用：

```text
org.freedesktop.network1.reload
org.freedesktop.network1.reconfigure
org.freedesktop.resolve1.set-dns-servers
org.freedesktop.resolve1.revert
```

- 不授予 `org.freedesktop.systemd1.manage-units`，也不授予
  `org.freedesktop.systemd1.reload-daemon`；本包不会通过 polkit 管理系统服务。
- TOS 7 的 polkit 0.105 读取
  `/etc/polkit-1/localauthority/50-local.d/60-netcheck.pkla`；较新的 polkit
  读取 `/etc/polkit-1/rules.d/60-netcheck.rules`。两个文件都由 postinst
  安装（内容一一对应），卸载时由 postrm 删除。
- 授权主体是 `netcheck` 账户。三个服务共用该账户，因此主后端也拥有这些
  networkd/resolved 授权；它仍然没有 `CAP_SYS_ADMIN`、没有 unit 管理权限、
  不能读 root 文件，也没有 helper 的 `CAP_DAC_OVERRIDE`/`CAP_CHOWN`。这是
  为满足「同一 `User=netcheck`」与保留网络修复功能所做的取舍；若未来要求
  更严格的进程间隔离，可改为独立 helper 账户，但这会偏离当前审核整改要求。

**NTP 重启（`svc-restart`）**：systemd 的 unit 管理需要
`CAP_SYS_ADMIN` 或 polkit `manage-units`。为避免把「管理任意系统服务」的
权限交给应用账户，本版本删除了 helper 的 `svc-restart` 动作，相关检查
（`system-time`、`ntp-server`）改为指引模式，用户可在 SSH 执行
`sudo systemctl restart ntp.service`。其余 8 个白名单动作保持不变。

### 4. 白名单与能力/授权映射

`lib/netcheck/fix/actions.py` 保留 8 个动作（无 shell、无通配、参数双侧校验）：

| 动作 | 执行机制 | 需要的能力/授权 |
|---|---|---|
| `link-toggle` | `/usr/sbin/ip link set <if> up\|down` | `CAP_NET_ADMIN` |
| `mtu-set` | `/usr/sbin/ip link set <if> mtu <n>` | `CAP_NET_ADMIN` |
| `sysctl-ipv6` | `/usr/sbin/sysctl -w net.ipv6.conf.<if>.disable_ipv6=0` | `CAP_NET_ADMIN` |
| `net-reload` | `/usr/bin/networkctl reload` + `reconfigure <if>` | polkit `network1.reload` / `network1.reconfigure` |
| `net-apply` | 写入 `/etc/systemd/network/10-<if>.network`，再 reload/reconfigure | `CAP_DAC_OVERRIDE` + `CAP_CHOWN` + 上述 polkit |
| `dns-set` | 写 `.network`，reload/reconfigure，再 `resolvectl dns/revert` | `CAP_DAC_OVERRIDE` + `CAP_CHOWN` + polkit `network1.*`、`resolve1.*` |
| `gateway-set` | 写 `.network`，reload/reconfigure | `CAP_DAC_OVERRIDE` + `CAP_CHOWN` + 上述 polkit |
| `snap-restore` | 写快照中的 `.network`，reload/reconfigure | `CAP_DAC_OVERRIDE` + `CAP_CHOWN` + 上述 polkit |
| `svc-restart` | **已移除**，改为指引 | 不授予 `CAP_SYS_ADMIN` / `manage-units` |

防御层保持不变：`SO_PEERCRED` 对端 UID 校验、启动令牌
（`secrets.compare_digest`）、双侧参数校验、模板白名单、`.network` 语法
校验、SHA-256 备份与自动回滚、JSONL 审计、同动作 30 秒限流、串行执行、
固定绝对路径 `/usr/sbin/ip`、`/usr/bin/networkctl`、`/usr/bin/resolvectl`、
`/usr/sbin/sysctl`，无 shell。

### 5. 本地验证（2026-12-19，非 TOS 真机）

验证环境：Ubuntu 22.04.3、kernel 6.12.96、systemd 249.11-0ubuntu3.11、
polkit 0.105-33。**未在 TOS 真机上运行**；下面的命令只在本机/隔离环境执行。

1. **非 root 写 root 文件：** 用 `setpriv` 降权到 uid 1000 并加
   `CAP_CHOWN,CAP_DAC_OVERRIDE,CAP_NET_ADMIN`，写入 root:root 0644 文件并
   重新 `chown root:root` 成功；不加能力时分别报 `Permission denied` /
   `Operation not permitted`。说明 `CAP_DAC_OVERRIDE` 与 `CAP_CHOWN` 的用途
   成立。
2. **eBPF 采集器最小能力：** 在 `unshare -n` 网络命名空间与真实主机上，以
   uid 1000 + `CAP_BPF CAP_PERFMON CAP_NET_RAW` 运行构建产物，输出
   `NetCheck BPF collector listening`；去掉 `CAP_BPF`/`CAP_PERFMON` 程序
   加载失败，去掉 `CAP_NET_RAW` 创建 AF_PACKET 失败；**不加
   `CAP_NET_ADMIN` 同样成功**。
3. **systemd D-Bus 授权边界（关键）：**
   - uid 1000 + ambient `CAP_NET_ADMIN` 执行 `networkctl reload` 报
     `Permission denied`；同样条件下 `ip link set lo up`、`sysctl -w ...`
     成功。
   - uid 1000 + ambient `CAP_SYS_ADMIN` 执行 `systemctl daemon-reload` /
     `systemctl restart` 报 `Interactive authentication required`；即使
     `NoNewPrivileges=no` 也一样。
   - 临时安装只含 `org.freedesktop.network1.reload` 的 `.pkla` 后，同一 uid
     的 `networkctl reload` 成功；临时授予 `manage-units` 后 `systemctl`
     成功。JS `.rules` 在 polkit 0.105 上不生效，因此本包同时安装 `.pkla`
     与 `.rules`，分别覆盖新旧 polkit。
4. **单元与包：**
   - `systemd-analyze verify` 三个 unit：通过（仅提示本机未安装
     `/usr/local/netcheck` 的 ExecStart 路径，单元语法与指令无错误）。
   - `build.sh` 双架构：均在 `[6/8]` 通过「所有服务 `User=netcheck` +
     `Group=netcheck`、helper/bpf 有 `AmbientCapabilities`、无 `CAP_SYS_ADMIN`」
     检查。
   - `grep -RIn -E '^User=(0|root)$'` 全包：无匹配；包内无 setuid/setgid。
   - 官方 `TOSAppSelfTestingTool -c`：两个架构均 `check passed`（见发布报告）。
5. **未做的验证：** 没有 TOS 设备，未在真实 TOS 7.0.1140 上验证 systemd
   polkit 版本、网络修复落盘与重启后的行为；arm64 只做包结构、架构与官方
   `-c` 校验。真机验证步骤见下。

**真机自检命令：**

```bash
systemctl show -p User -p Group -p AmbientCapabilities \
  -p CapabilityBoundingSet -p NoNewPrivileges \
  netcheck.service netcheck-helper.service netcheck-bpf.service

find /usr/local/netcheck -perm -4000 -o -perm -2000
getcap -r /usr/local/netcheck 2>/dev/null
grep -RIn -E '^User=(0|root)$|^Group=(0|root)$' \
  /usr/local/netcheck/init.d /etc/systemd/system/netcheck*.service

cat /etc/polkit-1/localauthority/50-local.d/60-netcheck.pkla
cat /etc/polkit-1/rules.d/60-netcheck.rules

# 修复动作只在设计上需要上述能力；在测试机可先切 guide 模式观察
```

### 6. 关闭特权通道 / 降级

```bash
# 应用内切换为指引模式（也可通过 API：POST /api/settings {"repair":{"mode":"guide"}}）
sudo sed -i 's/"mode": "helper"/"mode": "guide"/' /usr/local/netcheck/data/settings.json
# 停用并屏蔽两个特权单元（主服务与只读功能继续工作）
sudo systemctl disable --now netcheck-helper.service netcheck-bpf.service
```

关闭后：诊断、评分、历史、测速（回退 `/proc/net/dev`）、监控、工具、快照
创建与差异对比全部可用；修复动作改为输出指引文本，不写系统配置。NTP
重启在 1.2.64 起始终为指引模式。

### 7. 本次申请 / 审核结论

**本次申请：** 无需 root 权限豁免。三个服务均为非 root；没有
`CAP_SYS_ADMIN`，没有 setuid/setgid，没有通过 polkit 管理系统服务。请审核
确认 V1 已消除。若平台要求进一步的进程间隔离，可将 helper 改为独立低权限
账户（需调整 socket/目录属主，不在本次整改范围）；若平台不提供 polkit，
networkd/resolved 相关自动修复会失败，应用可切到指引模式，`ip`/`sysctl`
类动作仍可工作。

### 8. SecureBits 与能力保留

**不需要** `SecureBits=keep-caps`。systemd 在 `User=netcheck` 下通过
`AmbientCapabilities=` 把能力放入 permitted、inheritable、ambient 集合后
再 exec；helper/collector 从不自行改变 UID，ambient 能力在 exec
`ip`/`sysctl`/`networkctl`/`resolvectl` 时自动保留。若使用
`SecureBits=keep-caps` 反而会改变 setuid 语义，本版本不需要。安全基线仍是
`NoNewPrivileges=true` + `CapabilityBoundingSet` + `RestrictSUIDSGID=true`。

---

## 二、English version

### 1. Components and identities

| Unit | Identity | Capabilities | Purpose | Required |
|---|---|---|---|---|
| `netcheck.service` | `User=netcheck`, `Group=netcheck` | none | backend, WebUI API, diagnostics, monitoring | yes |
| `netcheck-helper.service` | `User=netcheck`, `Group=netcheck` | `CAP_CHOWN CAP_DAC_OVERRIDE CAP_NET_ADMIN` | whitelisted network repairs only | optional (falls back to guide mode) |
| `netcheck-bpf.service` | `User=netcheck`, `Group=netcheck` | `CAP_BPF CAP_PERFMON CAP_NET_RAW` | read-only realtime rate counters | optional (falls back to `/proc/net/dev`) |

All three units set `NoNewPrivileges=true`, `RestrictSUIDSGID=true`,
`LockPersonality=true`, `SystemCallArchitectures=native` and restrict address
families. The package contains **no** setuid/setgid binary and no `setcap`
entry. No unit resolves or runs as `root`; the TOS root-name remapping issue
that affected earlier versions no longer applies. `netcheck` is created by
`preinst`/`postinst` as a **normal account (UID >= 1000)**, not a system account.

**V1 static-check note (1.2.65):** the 1.2.64 aarch64 finding said
`Package inspection: systemd unit does not declare a non-root account or
explicitly set a non-root User= => the service runs as root (evidence:
netcheck-bpf.service, netcheck-helper.service)`. Both units already had
`User=netcheck`, but it sat after a long comment block in [Service], and the
account script used the system-account flag (new UID < 1000, which the static
check treats as root). This version removes both triggers: `User=`/`Group=` are
the first directives under `[Service]` in all three units and account creation
uses the normal UID range. Legacy system-UID accounts are not migrated (upgrade
compatibility). Verify with:

```bash
getent passwd netcheck   # uid should be >= 1000 (except a legacy 1.2.64 account)
id -u netcheck
sed -n '1,10p' /etc/systemd/system/netcheck.service \
  /etc/systemd/system/netcheck-helper.service \
  /etc/systemd/system/netcheck-bpf.service   # each must show User=netcheck
```

### 2. Least privilege: why the remaining capabilities are required

`netcheck-helper.service` keeps only three capabilities, each with a single
necessity:

- `CAP_CHOWN` — normalise `/run/netcheck` to `netcheck:netcheck 0700` and keep
  `/etc/systemd/network/*.network` owned by `root:root` after an atomic
  replacement. Without it, the root-owned config would become netcheck-owned
  and the backend (same UID) could bypass the helper.
- `CAP_DAC_OVERRIDE` — write the root-owned `/etc/systemd/network` directory
  and files. TOS network configuration is root-owned; without this capability
  the helper can only diagnose.
- `CAP_NET_ADMIN` — kernel authorisation for `ip link set` (`up/down`, MTU) and
  `sysctl -w net.ipv6.conf.<if>.disable_ipv6=0`. The helper does not capture
  packets and therefore does not get `CAP_NET_RAW`.

`netcheck-bpf.service` keeps only `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_RAW`.
`CAP_NET_ADMIN` was deliberately removed: the filter attaches to sockets owned
by this process and the collector never changes network state. On Linux
6.12.96 as uid 1000, the Go 1.27.5 binary ran successfully with only the three
capabilities (below); removing `CAP_BPF`/`CAP_PERFMON` breaks program/map load
and removing `CAP_NET_RAW` breaks `AF_PACKET` creation. `LimitMEMLOCK=infinity`
is set by systemd before dropping privileges and does not require
`CAP_SYS_RESOURCE`.

`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, `CAP_SYS_RAWIO`,
`CAP_DAC_READ_SEARCH`, `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL`, `CAP_SYS_TIME`,
`CAP_NET_RAW` (helper) and `CAP_SYS_RESOURCE` are explicitly absent.

### 3. D-Bus authorisation for systemd-networkd / systemd-resolved

Ambient capabilities alone are not enough for the full repair set:
systemd-networkd and systemd-resolved authorise their D-Bus methods through
polkit as well. On this TOS-class systemd 249 / polkit 0.105 system, a non-root
process with ambient `CAP_NET_ADMIN` or even `CAP_SYS_ADMIN` was **not**
accepted (section 5). The package therefore installs a narrow polkit policy
that allows the `netcheck` account to call only:

```text
org.freedesktop.network1.reload
org.freedesktop.network1.reconfigure
org.freedesktop.resolve1.set-dns-servers
org.freedesktop.resolve1.revert
```

No `org.freedesktop.systemd1.manage-units` and no
`org.freedesktop.systemd1.reload-daemon` is granted. TOS 7's polkit 0.105 reads
`/etc/polkit-1/localauthority/50-local.d/60-netcheck.pkla`; newer polkit reads
`/etc/polkit-1/rules.d/60-netcheck.rules`; postinst installs both and postrm
removes both.

The subject is the `netcheck` account. All services share that account, so the
backend also gets these networkd/resolved authorisations; it still has no
`CAP_SYS_ADMIN`, no unit-management right, cannot read root files and does not
have the helper's `CAP_DAC_OVERRIDE`/`CAP_CHOWN`. A dedicated helper account
would isolate this further but would deviate from the requested
`User=netcheck` remediation.

**NTP restart (`svc-restart`)**: systemd unit management requires
`CAP_SYS_ADMIN` or polkit `manage-units`. To avoid granting the application
account blanket service-management rights, the action was removed and the two
NTP checks (`system-time`, `ntp-server`) now return guide mode with
`sudo systemctl restart ntp.service`. The other eight whitelist actions remain.

### 4. Whitelist and capability/authorisation mapping

| Action | Mechanism | Capability / authorisation |
|---|---|---|
| `link-toggle` | `/usr/sbin/ip link set <if> up\|down` | `CAP_NET_ADMIN` |
| `mtu-set` | `/usr/sbin/ip link set <if> mtu <n>` | `CAP_NET_ADMIN` |
| `sysctl-ipv6` | `/usr/sbin/sysctl -w net.ipv6.conf.<if>.disable_ipv6=0` | `CAP_NET_ADMIN` |
| `net-reload` | `/usr/bin/networkctl reload` + `reconfigure <if>` | polkit `network1.reload` / `network1.reconfigure` |
| `net-apply` | write `/etc/systemd/network/10-<if>.network`, reload/reconfigure | `CAP_DAC_OVERRIDE` + `CAP_CHOWN` + polkit |
| `dns-set` | write `.network`, reload/reconfigure, then `resolvectl dns/revert` | `CAP_DAC_OVERRIDE` + `CAP_CHOWN` + polkit `network1.*`, `resolve1.*` |
| `gateway-set` | write `.network`, reload/reconfigure | `CAP_DAC_OVERRIDE` + `CAP_CHOWN` + polkit |
| `snap-restore` | write snapshot `.network` files, reload/reconfigure | `CAP_DAC_OVERRIDE` + `CAP_CHOWN` + polkit |
| `svc-restart` | **removed**, guide-only | no `CAP_SYS_ADMIN` / `manage-units` |

The existing defence layers remain: `SO_PEERCRED` peer-UID check, startup token
(`secrets.compare_digest`), two-sided validation, template whitelist, `.network`
syntax check, SHA-256 backup with automatic rollback, JSONL audit, 30-second
per-action rate limit, serial execution and fixed absolute binaries without a
shell.

### 5. Local verification (2026-12-19, not a TOS device)

Environment: Ubuntu 22.04.3, kernel 6.12.96, systemd 249.11-0ubuntu3.11,
polkit 0.105-33. **Not tested on TOS hardware.** Commands were run locally or
in an isolated network namespace.

1. **Non-root write to a root-owned file:** `setpriv` to uid 1000 with
   `CAP_CHOWN,CAP_DAC_OVERRIDE,CAP_NET_ADMIN` successfully wrote a root:root
   0644 file and re-chowned it to root:root; without capabilities the same
   operations failed with `Permission denied` / `Operation not permitted`.
2. **Minimal eBPF capabilities:** as uid 1000 with
   `CAP_BPF CAP_PERFMON CAP_NET_RAW`, in a `unshare -n` namespace and on the
   real host, the built binary logged `NetCheck BPF collector listening`.
   Removing `CAP_BPF`/`CAP_PERFMON` broke program load, removing `CAP_NET_RAW`
   broke AF_PACKET creation, and the collector also worked **without**
   `CAP_NET_ADMIN`.
3. **systemd D-Bus authorisation boundary:** uid 1000 with ambient
   `CAP_NET_ADMIN` got `Permission denied` from `networkctl reload`, while
   `ip` and `sysctl` succeeded. uid 1000 with ambient `CAP_SYS_ADMIN` got
   `Interactive authentication required` from `systemctl daemon-reload` /
   `restart`, with `NoNewPrivileges` on or off. A temporary `.pkla` containing
   only `org.freedesktop.network1.reload` made `networkctl reload` succeed for
   the same uid; a temporary `manage-units` grant made `systemctl` succeed.
   JS `.rules` are ignored by polkit 0.105, hence both file formats are
   shipped.
4. **Units and packages:** `systemd-analyze verify` accepted the three units
   (only the expected "ExecStart path not installed on this host" warning);
   `build.sh` passed the non-root/least-privilege gate for both architectures;
   `grep -RIn -E '^User=(0|root)$'` over the package had no match; no
   setuid/setgid; official `TOSAppSelfTestingTool -c` reported `check passed`
   for both packages (see release report).
5. **Not verified:** TOS 7.0.1140 polkit behaviour, actual repair writes and
   reboot behaviour on a TOS device, and arm64 runtime; arm64 received package,
   architecture and official `-c` checks only.

On a TOS device reviewers can verify with:

```bash
systemctl show -p User -p Group -p AmbientCapabilities \
  -p CapabilityBoundingSet -p NoNewPrivileges \
  netcheck.service netcheck-helper.service netcheck-bpf.service
find /usr/local/netcheck -perm -4000 -o -perm -2000
getcap -r /usr/local/netcheck 2>/dev/null
cat /etc/polkit-1/localauthority/50-local.d/60-netcheck.pkla
cat /etc/polkit-1/rules.d/60-netcheck.rules
```

### 6. Off-switch / guide mode

```bash
sudo sed -i 's/"mode": "helper"/"mode": "guide"/' /usr/local/netcheck/data/settings.json
sudo systemctl disable --now netcheck-helper.service netcheck-bpf.service
```

Diagnosis, scoring, history, bandwidth (falling back to `/proc/net/dev`),
monitoring, tools and snapshot creation/diff remain available; repairs become
paste-ready guidance. NTP restart is guide-only since 1.2.64.

### 7. Request / conclusion

**Request:** no root-privilege exemption is requested. All three services are
non-root, there is no `CAP_SYS_ADMIN`, no setuid/setgid file and no
systemd-unit management through polkit. If the platform requires stronger
process isolation, the helper can move to a dedicated low-privilege account
(with socket/directory ownership changes) in a later release. If a platform
does not provide polkit, networkd/resolved automatic repairs will fail and the
app can use guide mode while `ip`/`sysctl` actions still work.

### 8. SecureBits and capability retention

`SecureBits=keep-caps` is **not** required. With `User=netcheck` and
`AmbientCapabilities=`, systemd places the capabilities in the permitted,
inheritable and ambient sets before exec; the helper and collector never change
UID themselves, so ambient capabilities survive the `execve` of
`ip`/`sysctl`/`networkctl`/`resolvectl`. `SecureBits=keep-caps` would alter
setuid semantics and is unnecessary here. The security baseline remains
`NoNewPrivileges=true` + `CapabilityBoundingSet` + `RestrictSUIDSGID=true`.
