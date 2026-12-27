# NetCheck 合规与材料索引（Compliance Dossier）

本目录是 NetCheck 面向 TOS 应用上架审核（通用模板2）提交的合规材料集合。
它同时存在于三个位置，内容完全一致：

| 位置 | 路径 / URL |
|---|---|
| 安装包内 | `/usr/local/netcheck/compliance/`（本目录原样打包） |
| 应用界面 | 应用内嵌页面 `/netcheck/compliance/index.html`（由本目录 Markdown 生成，随包分发） |
| 公开可访问 URL | https://moechz.github.io/netcheck/ |

应用：NetCheck（应用 ID `netcheck`）· 开发者/发布者：Moechz · 版本：1.2.65
联系渠道 / Contact：https://github.com/Moechz/netcheck/issues

## 材料清单与审核项对应关系

| 审核项 | 要求 | 提供的材料 |
|---|---|---|
| V1 / S1 | 非 root 运行 + 最小权限实现 | [`privileged-channel.md`](privileged-channel.md)（三个服务均为非 root、ambient capabilities 最小集、窄范围 polkit 授权、白名单、审计、降级与关闭方法、本地验证与平台核验命令） |
| C2 | 知识产权 / 开源许可证与依赖许可声明 | [`licenses.md`](licenses.md)、`LICENSE`、`NOTICE`、`licenses/`（各许可证全文） |
| C3 | 隐私政策（保存期限、用户权利、安全措施、第三方共享、删除途径） | [`privacy-policy.md`](privacy-policy.md) |
| C4 | 第三方服务/API 说明（数据去向、传输地域、共享情况） | [`third-party-services.md`](third-party-services.md) |
| C5 | 隐私政策可达性（公开渲染页）与用户数据查阅、更正、删除途径 | [`privacy-policy.md`](privacy-policy.md)、[`data-rights.md`](data-rights.md)、<https://moechz.github.io/netcheck/privacy.html> |
| C10 | 仓库公开、README 与目录结构 | `README.md`、`LICENSE`、`CHANGELOG.md`、`docs/`、`compliance/` |
| S8 / S9（可选） | .deb、维护脚本、供应链来源说明 | [`supply-chain.md`](supply-chain.md)、`MANIFEST.json`、`SBOM.json` |
| V6 | 包内 bundled executable 的来源、用途与校验和 | [`supply-chain.md`](supply-chain.md) §1、`BUNDLED-BINARY.txt`（按实际 ELF 生成）、`SBOM.json` 的 `netcheck-bpf` 组件（SHA-256）、`contract/expected.json` |
| F2 / S11 | 非 root 服务可遍历安装目录；关键文件权限最小化 | `postinst` 目录 0755 修正与 `data`/`logs` 0700/0600、三个 unit 的 `UMask=0077`；核验命令见 `supply-chain.md` |

## 离线核验

安装后在设备上可直接核验这些材料，无需联网：

```bash
# 材料清单与哈希（与发布包一一对应）
cat /usr/local/netcheck/compliance/MANIFEST.json

# 组件清单（SBOM）
cat /usr/local/netcheck/compliance/SBOM.json

# 许可证全文
ls /usr/local/netcheck/compliance/licenses/
cat /usr/local/netcheck/LICENSE
```

`MANIFEST.json` 由构建流程生成，包含包内每个合规文件的 SHA-256、契约哈希
（`contract/expected.json` 的二进制哈希）、.deb 维护脚本（`preinst/postinst/prerm/postrm`）
的 SHA-256 与字节数，供审核逐项比对。

## 语言

`privacy-policy.md`、`third-party-services.md`、`data-rights.md`、
`privileged-channel.md`、`supply-chain.md` 均为中英双语（每篇先中文、后英文）。
`licenses.md`/`NOTICE` 的许可证全文按原许可证语言（英文）提供。
