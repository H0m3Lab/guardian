# DR setup guide: a warm standby pair

Guardian's disaster-recovery (DR) half runs the shell scripts in [`dr-scripts/`](../dr-scripts). They keep a second
Unraid server (the **standby**) a few minutes behind the **primary** with ZFS replication, and let you promote the
standby by hand when the primary fails. This guide sets them up. The hardware monitor works without any of this.

> **Read this first.** Failover is manual: nothing here promotes, fences or powers off a server by itself. A promote
> that runs while the old primary is still serving can leave two servers writing the same data (split brain). The
> scripts check for this and refuse, but `--force` overrides the check. These scripts change IP addresses, Unraid's
> Docker and VM settings and ZFS datasets. Test the whole procedure (seed, replication, a drill) before you rely on
> it, and keep your normal backups: replication copies mistakes and deletions too.

**What has been tested:** the same script logic runs replication, the daily check and drills on the maintainer's
own pair every day, and every release goes through an integration harness (containers with real SSH, the real
scripts and a simulated `zfs`). On the real pair, promote has only been run as a dry run: **a real promote or demote
has not been run there.** Other layouts (other pool names, several pools, encrypted datasets) have not been tested.

## What you need

- Two Unraid 7 servers with a ZFS pool of the **same name** on both, holding your appdata, projects (Compose apps)
  and VMs as separate datasets, and room for a full copy on the standby.
- Each server keeps its own fixed IP address. One extra address, the **service IP**, is what clients, port
  forwards and DNS use: it moves to whichever server is primary.
- Docker Compose apps, each in `<PROJECTS>/<app>/` with a compose file (Unraid's own Docker templates are not
  started by `promote.sh`).
- A `<POOL>/system` dataset on both servers (Unraid's `system` share with `docker.img` and `libvirt.img`).
- `mbuffer`, `jq`, `sqlite3` and `zstd` on both servers (check with `command -v`).
- A network you trust between the servers and their clients. Any device on the same LAN segment that answers for the
  service IP makes the boot guard fence a primary at boot, and makes an emergency promote refuse.
- A license on the standby (a Trial key is reported as a problem).

## 1. Settings: `dr.conf`

Copy [`dr.conf.example`](../dr-scripts/dr.conf.example) to `/boot/config/guardian/dr.conf` on **both** servers
(the same file) and fill in every value. The file is read line by line and never executed. While a value is
missing, malformed or still an example (`192.0.2.x`, pool `tank`), every script stops with exit code 3 before it
changes anything (proven by `tests/dr-conf.sh`).

| Setting | Required | Meaning |
|---|---|---|
| `POOL` | yes | ZFS pool with the replicated datasets |
| `FREQ_DS` | yes | datasets replicated every 15 minutes (names under `POOL`) |
| `NIGHT_DS` | no | datasets replicated nightly |
| `SERVICE_IP` | yes | the floating address that follows the primary |
| `PREFIX` | no | prefix length of `SERVICE_IP` (default 24) |
| `LANIF` | yes | interface the service IP goes on (`br0` on most Unraid servers) |
| `SSHKEY` | no | the key the servers use for each other (default `/root/.ssh/id_ed25519_standby`) |
| `SSH_CIPHER` | no | fixed SSH cipher for replication, e.g. `aes128-gcm@openssh.com` on a direct cable |
| `APPS` | no | Compose apps in start order; `promote.sh` starts them, `demote.sh` stops them in reverse |
| `PROJECTS` | no | folder of the Compose apps (default `/mnt/<POOL>/projects`) |
| `OUT` | no | export folder for config and images; must be an empty folder of its own inside a replicated dataset (the scripts manage and clean `flash/`, `vm/` and `images/` in it; default `/mnt/<POOL>/backups/standby`) |
| `LOGDIR` | no | log folder (default `/mnt/<POOL>/backups/logs`) |
| `STANDBY_CONTAINERS` | no | containers allowed to run on the standby, e.g. `test-*` (their data must not be replicated) |
| `PROMOTE_HOOK` | no | extra script `promote.sh` runs as root after the apps start; the file and its folder must be owned by root and writable only by root |

## 2. Role and peer

```
echo primary > /boot/config/guardian/role        # on the primary
echo standby > /boot/config/guardian/role        # on the standby
echo <other server's address> > /boot/config/guardian/peer   # on both
```

## 3. SSH between the servers

Each server needs a key the other accepts as root (replication receives ZFS streams, promote demotes the peer):

```
ssh-keygen -t ed25519 -N "" -f /root/.ssh/id_ed25519_standby
```

Add the public key to the other server's `/boot/config/ssh/root/authorized_keys` and **restrict it to the
other server's address**: `from="<other server's address>",restrict ssh-ed25519 AAAA...`.
Then connect once from each side so the host key is known. Anyone who holds this key can run any command as root on
the other server: keep it on the two servers only.

## 4. Boot guard

`boot-guard.sh` runs before the array starts. It makes the service IP follow the role, and **fences** a server that
would come up as a second primary (role `fenced`, Docker and VMs off, service IP released). Copy it to
`/boot/config/guardian/boot-guard.sh` on both servers and add this line to `/boot/config/go` **before** the
`emhttp` line:

```
bash /boot/config/guardian/boot-guard.sh
```

## 5. Seed, then schedule

1. Put `dr-scripts/` on the pool at the **same path** on both servers (for example `/mnt/<POOL>/dr-scripts`), then
   `chown -R root:root`, `chmod -R go-w` and `chmod +x *.sh` in that folder. They run as root, so Guardian refuses scripts, or a
   scripts folder, that anyone but root can change. The folders above are a different matter: on Unraid the top of a pool
   is often writable for everyone, so somebody could rename your folder and put another one in its place. Guardian does
   not refuse that, but the Disaster Recovery page says so. The cure is a dataset of its own directly on the pool
   (`zfs create <POOL>/dr-scripts` **before** you copy the scripts, on both servers): a mounted folder cannot be renamed.
   A folder there is also a share: do not export it, and do not map it into a container. Such a dataset is not replicated,
   so copy a changed script to both servers.
2. On the standby, stop Docker and the VM manager (Settings), so nothing writes to the datasets that are about to
   be received.
3. On the primary: `bash /mnt/<POOL>/dr-scripts/seed.sh` (one full copy of every dataset; datasets the standby
   already has are skipped, never overwritten). It can take hours. If it is interrupted, it says which dataset is
   incomplete.

   > From now on the standby's copy of these datasets belongs to replication: every run makes it identical to the
   > primary. Snapshots and child datasets that exist only on the standby are **deleted**. Keep nothing else in them.
4. Schedule: copy [`guardian-dr.cron.example`](../dr-scripts/guardian-dr.cron.example) to
   `/boot/config/plugins/dynamix/guardian-dr.cron` on both servers, fix the paths, run `update_cron`. Or let
   Guardian run the schedule (DR page > schedule switch).
5. In Guardian's settings: DR on, scripts folder, DR folder `/boot/config/guardian`, schedule file, and the pair
   partner. The Replication page should turn green after the next replication and the daily check.

## 6. Prove it: the drill

On the standby: `standby-verify.sh` (or **Drill** on Guardian's DR page). It turns Docker on for a moment, checks
every app's compose file and images, opens every database from throwaway clones of the newest replicated snapshot,
checks SQLite files and VM disks, then removes the clones and turns Docker off again. Nothing is promoted and no app
is started. Run it after setup and after big changes.

- Docker itself starts containers with autostart or a restart policy. The drill stops them at once and reports them,
  but they run for a few seconds, on your network: keep no such containers on the standby.
- It expects the dataset names `appdata` and `vms`, and uses `<POOL>/verify` for its clones. If you have a dataset with
  that name, the drill refuses to run.
- Database passwords must be in the app's compose settings or `.env`. Passwords from secret files, and values with line
  breaks, are not read: that database is then reported as a problem although it may be fine.
- The database step has been tested with Postgres 16 and MariaDB 11 in a test container (with simulated ZFS clones).

## Promote and demote

From Guardian's DR page (preview first, then a typed confirmation) or by hand on the standby:

- `promote.sh --planned`: the primary is alive. It is demoted first (apps stopped, a final replication, service IP
  released), then this server takes over. Nothing written before the apps and VMs were stopped is lost. **All** containers
  on the primary are stopped, not only those in `APPS`. Files written to a share during the switch can be lost: stop
  using the shares first.
- `promote.sh --emergency`: the primary is down. This server takes over from the last replicated snapshot (up to
  about 15 minutes of changes are lost). It refuses while the old primary still answers.
- `--dry-run` only runs the checks; `--force` skips the "old primary still answers" check (split-brain risk).

Apps are started once by the promote. To have them start again after a reboot, give them a Docker restart policy
(`restart: unless-stopped`). Other scheduled jobs of the old primary (backups, for example) are not moved.

What the config export holds: `docker.cfg`, `domain.cfg`, the share settings, VM definitions (**including VM console
passwords**, if you set any) and app images. It is readable only by root, and stays in the replicated snapshots until they
are pruned. The `go` file, keys, user passwords and plugin settings are not copied: back up the flash drive yourself, and
keep the flash share private.

## After a failed promote or demote

The scripts stop at the first serious problem and say so in the log. **Never start apps on both servers.**

1. On both servers: `cat /boot/config/guardian/role` and `docker ps`.
2. **Demote failed, the old primary still says `primary`:** its apps may be stopped. Fix what the log names and run the
   planned promote again, or stay on the old primary: start its apps (`docker compose up -d` in each app folder) and VMs.
3. **The old primary says `standby`, the new one is not `primary` yet:** the data is safe on the new one. Fix the problem
   and run `promote.sh --emergency` there (the old one has given up the service IP).
4. **The new server says `primary`, but Docker, an app or a VM did not start:** it owns the data now. Do not go back:
   fix it there. Its earlier settings are in `/boot/config/guardian/pre-promote-<time>`.

## Failback

After an emergency promote, the repaired old primary fences itself at boot: role `fenced`, Docker and VMs off.
Leave it like that. To make it the standby: check that its datasets match what you expect, set its role to
`standby`, reseed or let replication catch up from a common snapshot, and run the drill on it. To swap the roles
back later, run a planned promote on it.

## Troubleshooting

- **A script exits with code 3:** `dr.conf` is missing a value or has a bad one; the message names it.
- **"peer role is 'unreachable'":** SSH between the servers fails: check the key, the `from=` address and the peer file.
- **"no common repl snapshot":** the newest `repl-` snapshot on the standby is not on the primary.
  Up to 0.5.0 one broken connection could cause this. List both sides (`zfs list -t snapshot -o name -s createtxg POOL/DATASET`).
  When the standby still has an older `repl-` snapshot that the primary has too, remove only the newer ones **on the standby**
  (`zfs destroy -r POOL/DATASET@repl-...`) and the next run goes on. With no shared snapshot left, seed that dataset again.
- **Logs:** `<LOGDIR>/standby-replicate.log`, `standby-sync.log`, `standby-check.log`, `standby-promote.log`;
  `/var/log/standby-verify.log` and `/var/log/boot-guard.log` on each server.
