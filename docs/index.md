# NetCheck — Help, Usage and Privacy

NetCheck is a network diagnosis and repair application for **TerraMaster TOS 7**.
It diagnoses connectivity from the TOS web UI and walks you through safe,
reversible repairs, with no SSH required.

This is the public help page used by the `help` entry in `config.ini`. It links
directly to the privacy policy, licence notices and the issue tracker.

## Requirements and installation

- TerraMaster NAS with TOS 7 (Intel/AMD `amd64` or ARM `arm64`).
- Download the matching `.deb` from
  [Releases](https://github.com/Moechz/netcheck/releases).
- Verify the SHA-256 file published next to the package, then install it from
  the TOS App Center or with `dpkg -i`.
- On first launch, open NetCheck from the TOS desktop and create the admin
  account.

## Usage

1. **Dashboard** — see interfaces, addresses, gateway, DNS and overall health.
2. **Diagnosis** — run the 35 checks covering link, IPv4, routing, DNS, IPv6,
   internet reachability, TOS services and transport.
3. **Repair** — every repair is a four-step flow: back up the configuration,
   apply the fix, verify connectivity and record history. Repairs can be rolled
   back.
4. **Monitoring and tools** — inspect interfaces, run bandwidth measurements,
   check ports, discover devices, compare DNS, and review firewall exposure.
5. **History, snapshots and alerts** — inspect or delete diagnosis/repair
   history, manage configuration snapshots, and configure optional alert
   channels.

All diagnostics and history stay on your NAS. The application does not send
telemetry, analytics or crash reports to the developer.

## Privacy policy

NetCheck runs locally on your device. It has no developer-operated cloud
account, no analytics SDK and no telemetry. Accounts, diagnostics, history,
snapshots, backups and logs are stored under `/usr/local/netcheck/data` and
`/usr/local/netcheck/logs`, and are controlled by you.

- [Full privacy policy](privacy.html)
- [Data access, correction and deletion](data-rights.html)
- [Third-party services and data flows](third-party-services.html)

The same privacy policy ships inside the package at
`/usr/local/netcheck/compliance/privacy-policy.md` and is also published at
<https://moechz.github.io/netcheck/privacy.html>.

## Licences and notices

NetCheck is released under the **Apache License 2.0**. Third-party component
notices and attributions are listed on the following pages:

- [Licence notices and attributions](notices.html)
- [Open-source licences and dependencies](licenses.html)
- [Full Apache-2.0 licence text](LICENSE.html)
- [Supply chain and build provenance](supply-chain.html)

## Report an issue

- **Issue tracker:** <https://github.com/Moechz/netcheck/issues>
- **Email:** moechz@163.com
- **Source repository:** <https://github.com/Moechz/netcheck>

Please include the NetCheck version, architecture (`amd64` or `arm64`), TOS
version and, where possible, the relevant diagnosis or log details. Do not
include passwords, tokens or personal file contents in an issue.

## Security

The eBPF collector ships rebuilt with Go 1.27.5, and the packaged Go modules
(`github.com/cilium/ebpf` v0.22.0 and `golang.org/x/sys` v0.48.0) are checked
against OSV. All three systemd services run as the non-root `netcheck` account
with minimal ambient capabilities; see the [privilege model and verification
note](privileged-channel.html) and the [security and CVE remediation
note](security.html).
