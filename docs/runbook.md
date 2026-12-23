# Guardian runbook

Day-to-day operation: what Guardian changes on a server, its files, install and update, pairing, removal, BMC
accounts, DR actions and the DR schedule. Setting up the DR scripts themselves: [dr-setup.md](dr-setup.md).

## What Guardian changes on a server
- Installs the plugin package from `/boot/config/plugins/guardian/guardian-<version>.txz` (re-installed into RAM
  at every boot) and the manifest `/boot/config/plugins/guardian.plg`.
- Runs one daemon (`/usr/local/sbin/guardian daemon`), socket `/var/run/guardian.sock` (root only), log
  `/var/log/guardian.log` (RAM, rotated at 2 MB).
- Reads hardware only (Redfish GET, IPMI sensor/SEL/power/chassis-status reads, Unraid disk state, `zpool list`).
- Replication observer (when enabled): reads role/peer files, the DR scripts' settings, the DR cron file, state files,
  logs, and runs only `zfs list`, `zfs get`, `zpool list`, `docker ps` (enforced allowlist, 15 s timeout each, from `/`).
  It never runs a DR script and never changes a schedule. While the array is stopped (daemon in RAM mode) it reads no
  pool paths at all.
- Pairing (only when you pair servers in Settings → Peers) adds ONE line per peer to root's `authorized_keys`, flash copy
  `/boot/config/ssh/root/authorized_keys` and live copy `/root/.ssh/authorized_keys`:
  `restrict,from="<peer addresses>",command="/usr/local/sbin/guardian peer-api <peer>" ssh-ed25519 … guardian-peer:<peer>`.
  Every other line stays byte-identical (checked before and after; refused if flash and live copies already differ;
  previous copy kept as `authorized_keys.ug-bak-<time>`, last 3).
- DR schedule switch (only when you turn it on): rewrites the DR cron file; the original is kept and written back when
  you switch it off or remove the plugin.
- Does **not** touch DR scripts, other cron files, `boot-guard`, the `go` file, Docker, VMs, shares or the array.
- Two Unraid event hooks: `disks_mounted` restarts it so history moves onto the pool; `stopping_svcs` restarts it with
  history in RAM so it never holds the pool while the array stops.

## Files and data classes
| Path | What | Backup |
|---|---|---|
| `/boot/config/plugins/guardian/config.json` | this server's own settings (no secrets) | versions + flash backup |
| `/boot/config/plugins/guardian/versions/` | a copy per settings change (only when the content changes), newest N kept (Settings → Settings backups) | flash backup; optional copy folder |
| `/boot/config/plugins/guardian/<name>.cred` | one credential per BMC (`user=`, `password=`), read-only BMC accounts | flash backup only; never exported |
| `/boot/config/plugins/guardian/peer/` | this instance's peer key (`id_ed25519`), pinned peer host keys (`known_hosts`) | flash backup only; never exported |
| `<data_dir>/targets.json`, `power/`, `peers/`, `gate.jsonl` | telemetry: last readings, 7-day power, last peer reports, observer-vs-check record | **none (disposable)** |

Settings → Settings backups: list of saved versions (preview + restore), "Download settings export" (this server's
settings only; no credentials, keys or telemetry), "Import settings file" (validated, diff preview, then applied as a
new version). Import and restore never change pairing or credentials.

## Everyday commands
```
/etc/rc.d/rc.guardian status|start|stop|restart
guardian status                       # combined view JSON (all servers)
guardian pairing                      # this server's pairing string
guardian poll-once -target <id>       # read one target now and print the normalised result
tail -50 /var/log/guardian.log
```

## Install / update
- **From GitHub:** Plugins → Install Plugin → `https://github.com/H0m3Lab/guardian/releases/latest/download/guardian.plg`.
  Updates then show on Unraid's Plugins page (Check for updates); nothing installs by itself.
- **From a local package** (a build made with `scripts/package.sh <version> "<note>" --local`): copy
  `guardian-<version>-x86_64-1.txz` to `/boot/config/plugins/guardian/` and the new `guardian.plg` to `/tmp/` (never
  over `/boot/config/plugins/guardian.plg` directly: the installer then sees "the same plugin" and skips the update),
  then `plugin install /tmp/guardian.plg`.
- Check: `rc.guardian status`, `tail /var/log/guardian.log` (history must be on the pool while the array runs), then
  the Guardian tab.
- Several servers: update the standby first, then the primary, and check each before the next. Run the same version on
  a primary and its standby: the daily standby check compares the plugin lists of both servers.
- Updates are refused while a DR action holds the lock (`guardian dr-busy`).

## Pairing (once per pair of servers, both directions)
1. On server A: Settings → Peers → copy "This server's pairing string".
2. On server B: paste it under "Add or re-pair a server" → Check → compare the host key fingerprint with the one shown
   on A's Settings page → Confirm.
3. Repeat the other way (B's string on A). Each side's Overview shows the other within a minute.
Re-pairing replaces the line; changing a server's addresses needs a re-pair on the servers that accept its key
(the `from=` list is written only at pairing time).

## Roll back / remove
- Remove: `plugin remove guardian.plg`: stops the daemon, runs `guardian unpair-all` (removes only Guardian's
  authorized_keys lines with the same verified edit, and its known_hosts), removes the package. Settings, versions and
  `.cred` files stay; delete `/boot/config/plugins/guardian/` yourself if not needed. The data dir stays.
- Downgrade: install the previous version's `.plg` and `.txz` the local way (above). Settings files of a newer
  version may name settings the older one does not know: restore a saved version from `versions/` if it refuses them.
- Removal never changes your DR scripts; a schedule run by Guardian is first written back as it was.

## Read-only BMC accounts
Each monitored BMC has its own read-only account (Redfish role ReadOnly / IPMI privilege USER). To revoke one, disable
that account on the BMC; Guardian then shows the target as unreachable — never as healthy. Set or replace a credential
in Settings → Credentials on the server that polls it (write-only; never shown again).

## Notifications
Guardian reports on its pages and, when enabled, in an optional status summary file
([status-summary-v1.md](status-summary-v1.md), read by Stackbrief or anything else). Without it, a stopped or hung
Guardian on one server is visible only on the other servers' pages ("not reachable since …" / "daemon not running");
nothing is pushed. The DR scripts also raise Unraid notifications when replication fails or the daily check finds a
problem.

## DR actions from the page
- **Where:** Guardian › Disaster Recovery, on the server where the action runs: drill + promote dry runs + promote on
  the standby; demote on the primary. Every action is previewed (fresh checks of both servers); promote and demote then
  need the typed confirmation(s) shown, a drill or dry run only the click. A preview is valid for 2 minutes, once.
- **What runs:** the existing scripts in the DR scripts folder, unchanged (`standby-verify.sh`, `promote.sh`,
  `demote.sh`). Guardian re-checks the script hashes on both servers right before the start.
- **Lock:** one DR action at a time on the pair. Only the server set as "DR pair member" can take this server's lock.
  A lock held by the pair member that expired shows as STALE (it may still be running): taking over needs `OVERRIDE`.
  `guardian dr-busy` tells whether an action holds the lock; plugin updates are refused meanwhile.
  When the link breaks before the other server's lock could be given back, a note stays in
  `/boot/config/plugins/guardian/actions/<id>.unlock` and the daemon repeats it every minute until that server answers (at
  most 30 days). Plugin removal keeps the note with the other settings; it goes on after a new install. If you pick another
  pair member meanwhile, the note is dropped: the old partner then shows a stale lock until `OVERRIDE` or its next reboot.
- **Emergency promote:** only after an emergency dry run (≤ 15 min). If the other server is not *confirmed off* (fresh
  BMC reading says off, nothing answers) you type `NOT CONFIRMED` too. `FORCE` is offered only when the dry run refused
  because the old primary still answers, never when the BMC says off but something answers (conflict).
- **History:** `/boot/config/plugins/guardian/actions.jsonl` (append-only, kept forever) and the output per action in
  `/boot/config/plugins/guardian/actions/<id>.log` (secrets hidden). Live output: `/var/log/guardian/actions/`.
- **After a failed promote/demote** the history shows both servers' role and running containers. "primary, 0
  containers – services are DOWN" means the demote stopped the apps before its final sync failed: see
  [After a failed promote or demote](dr-setup.md#after-a-failed-promote-or-demote).
- **Outcome unknown:** the runner stopped without a result (e.g. a reboot mid-action). Read its output, then check both
  servers by hand before starting anything else.

## DR schedule run by Guardian
- **Switch:** Disaster Recovery page › DR schedule › "Let Guardian run this schedule" (typed server name), per server.
  The cron file keeps its name and times; each line runs `guardian run <job>` and, if Guardian is missing or exits
  70, the plain script. The original is kept as `/boot/config/plugins/guardian/schedule-original.cron.bak` (+ .sha256).
- **Switch back:** same page, "Switch back to plain cron". By hand: `cp /boot/config/plugins/guardian/schedule-original.cron.bak
  /boot/config/plugins/dynamix/guardian-dr.cron && update_cron`. Plugin removal does this automatically.
- **Pause:** per server; on the primary it stops replication and the config copy. Paused runs are recorded as skipped and
  do not run a line's after-success command (for example a monitoring heartbeat). Nothing resumes by itself. Flag file: `/boot/config/plugins/guardian/schedule-paused`.
- **History:** `<data_dir>/jobs.jsonl` (pool), `/var/log/guardian/jobs.jsonl` while the pool is not mounted.
- **Check:** `grep -c "run frequent " /etc/cron.d/root` must print 1 on a switched server, and no plain `replicate.sh frequent`
  line may remain.
