# Guardian for Unraid

**Monitor. Protect. Recover.** A native Unraid plugin that shows your servers' hardware health, links several servers
into one view, watches ZFS replication to a standby server, and runs a checked, manual failover when the primary dies.

> Unraid® is a registered trademark of Lime Technology, Inc. This application is not affiliated with, endorsed, or
> sponsored by Lime Technology, Inc.

## What it does

- **Hardware:** read-only health from each server's BMC (Redfish GET or IPMI: sensors, event log, power, chassis
  status), plus Unraid's disk and pool state. Every reading shows who collected it and how fresh it is; a server that
  cannot be read shows as unreachable, never as healthy.
- **Peers:** pair servers once and every server shows all of them. Each server edits only its own settings; the others
  are shown read-only with a link to edit them where they live.
- **Replication:** for a primary/standby pair it shows whether replication is current, whether the standby is set up
  to take over (same Unraid version and plugins, Docker off, datasets read-only, boot guard in place) and the result of
  the daily drift check.
- **Disaster recovery:** drill, promote (planned or emergency) and demote from the page: a preview with fresh checks of
  both servers, and for promote and demote a typed confirmation. One action at a time across the pair (lease lock). Emergency promote refuses
  while the old primary still answers.
- **DR schedule:** optionally runs the replication schedule itself, with pause and resume, and writes your original
  schedule back when switched off or removed.
- **DR scripts:** generic shell scripts in [`dr-scripts/`](dr-scripts) for the warm standby itself (replication, config
  export, daily check, drill, promote, demote, boot guard), configured with one settings file. See the
  [DR setup guide](docs/dr-setup.md).

## What it does not do

No automatic failover or fencing (a person always decides), no writes to BMCs (read-only accounts are enough), no
changes to Docker, VMs, shares or the array outside the DR scripts you run, no cloud service, no telemetry.

## Requirements

- Unraid 7.0 or newer (install, update, reboot and removal tested on 7.4.1).
- Hardware monitoring: a BMC with Redfish (e.g. Dell iDRAC 8 or newer) or IPMI over LAN, and a **read-only** account
  on it. Without a BMC you still get disk and pool state.
- Disaster recovery: two Unraid servers with a ZFS pool of the same name and the DR scripts set up (see the guide).

## Install

Plugins → Install Plugin, paste:

```
https://github.com/H0m3Lab/guardian/releases/latest/download/guardian.plg
```

A **Guardian** tab appears in the top menu. Updates show on Unraid's Plugins page; nothing updates by itself.

## Quick start

1. **Settings → This server:** the addresses other servers reach it on, and a telemetry folder on a pool (without one, the
   history is kept in memory and lost at a reboot). The first start uses the server's host name as its name: give your
   servers different names (Unraid: Settings → Identification) before you install Guardian.
2. **Settings → Hardware this server reads:** add each BMC (Redfish URL or IPMI host). **Settings → Credentials on
   this server:** enter the read-only account for each one (stored on the flash drive, never shown again, never sent
   to other servers).
3. **Several servers:** Settings → Peers on server A shows a pairing string. Paste it on server B, compare the host key
   fingerprint, confirm; then the other way round.
4. **Disaster recovery:** set up the DR scripts ([guide](docs/dr-setup.md)), then on both pair members turn DR on in
   Settings (DR section), choose the pair partner and run a drill from the Disaster Recovery page.

## Settings

Each server's settings live in `/boot/config/plugins/guardian/config.json` (edited from the Settings page; a copy is
kept for every change). Example: [`plugin/config.example.json`](plugin/config.example.json).

| Setting | Meaning |
|---|---|
| `this_server` | this server's name in every view |
| `addresses` | how peers reach this server, in order of preference |
| `web_url` | this server's Unraid web UI (for "edit on <server>" links) |
| `data_dir` | telemetry folder on a pool (disposable; not replicated) |
| `targets[]` | what this server polls: `host` (its own disks and pools), `redfish`, `ipmi-lan`, `ipmi-local`; with `url`/`host`, `profile`, `cipher`, `credential` (name of a `.cred` file), `tls_sha256` (pinned BMC certificate), `insecure_http` (plain HTTP, off by default) |
| `peers[]` | paired servers (written by pairing) |
| `intervals` | `sensors_s` (300), `events_s` (900), `inventory_s` (86400) |
| `stale_factor` | a reading older than interval × this is shown as stale (3) |
| `stackbrief` | optional status summary file: `enabled` (off), `path` ([format](docs/status-summary-v1.md)) |
| `backup` | `keep_versions` (20 settings copies), `copy_to` (optional extra folder) |
| `dr.enabled` | DR features on this server |
| `dr.scripts_dir` | folder of the DR scripts |
| `dr.dr_dir` | DR settings folder: role, peer, `dr.conf`, boot guard (default `/boot/config/guardian`) |
| `dr.cron_file` | the DR schedule file, `/boot/config/plugins/<plugin>/<name>.cron` |
| `dr.pair_peer` | the paired server that is this server's DR partner (only it may take this server's DR lock) |
| `dr.evidence_target` | the partner's BMC as polled here, used as "confirmed off" evidence for an emergency promote (a Redfish BMC counts only with `tls_sha256` set) |
| `dr.allow_standby_containers` | container name patterns allowed to run on the standby (e.g. `test-*`) |

## Security

- **Hardware access is read-only.** Use a read-only BMC account; Guardian only sends Redfish GETs and IPMI reads.
  **Pin each Redfish BMC's certificate** (TLS pin): BMC certificates are self-signed, so without a pin someone on the
  network could pose as the BMC and read the account's password. Credentials stay in `/boot/config/plugins/guardian/<name>.cred` on the server that polls the BMC.
- **Peer link:** pairing adds one line per peer to root's `authorized_keys`, limited to that peer's addresses and to
  one command (`restrict,from=...,command="/usr/local/sbin/guardian peer-api <peer>"`). Every other line stays
  byte-identical; removal takes back only Guardian's lines.
- **Pages:** behind Unraid's own login; every change is a POST with Unraid's CSRF token. The daemon listens only on a
  root-only Unix socket.
- **DR scripts** run as root and need root SSH between the two servers: see the restricted key setup in the guide.

Report a vulnerability privately: [SECURITY.md](https://github.com/H0m3Lab/.github/blob/main/SECURITY.md).

## Data and backups

Settings, credentials and the peer key are on the flash drive: back up the flash (Unraid Connect or your own copy).
Settings → Settings backups lists saved versions (preview, restore), exports this server's settings (no credentials,
keys or telemetry) and imports a file with a diff preview. Telemetry in `data_dir` is disposable. DR action history
(`actions.jsonl`) is kept on the flash.

## Troubleshooting

- **A BMC shows "not read yet" after install:** the first full Redfish pass can take a few minutes (some BMCs answer
  slowly). Readings fill in as each pass finishes.
- **A target shows unreachable:** check the address, the credential (Settings → Credentials on this server) and, for Redfish, the
  certificate pin. `guardian poll-once -target <id>` reads it once and prints the result or the error.
- **A peer shows "not reachable since …":** the other server is down, its daemon is stopped
  (`/etc/rc.d/rc.guardian status` there), or its addresses changed (re-pair).
- **Replication page says "Not fully known":** the observer has not collected the DR facts yet, or the DR scripts
  folder / DR settings folder is not set. `guardian status` shows the errors.
- **DR scripts exit with code 3:** `dr.conf` is missing a value or has a bad one; the message names it.
- Logs: `/var/log/guardian.log`; DR action output in `/boot/config/plugins/guardian/actions/`.

More: [runbook](docs/runbook.md) (files, commands, update, removal, DR actions, schedule).

## Build from source

Go (version in `go.mod`), Docker for packaging:

```
gofmt -l . && go vet ./... && go test ./...
bash tests/dr-conf.sh
sudo bash tests/dr-safety.sh                    # not on an Unraid server
scripts/package.sh 0.5.0 "change note"          # dist/0.5.0/guardian-0.5.0-x86_64-1.txz + guardian.plg
```

## Releases and contributing

Versions follow [Semantic Versioning](https://semver.org); changes are listed in [CHANGELOG.md](CHANGELOG.md) and on
the Releases page. Contributions: see [CONTRIBUTING.md](https://github.com/H0m3Lab/.github/blob/main/CONTRIBUTING.md).
Developer guide: [CLAUDE.md](CLAUDE.md).

## License

[MIT](LICENSE)
