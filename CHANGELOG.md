# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.2] - 2026-12-23

Works together with 0.5.1, so the two servers of a pair can be updated one after the other. **DR pair:** copy the new
`dr-scripts/` to both servers right after each other (DR actions are refused while they differ) and repeat the dry runs.

### Security
- **Passwords in DR output:** a password without quotes was hidden only up to the first space, comma or semicolon; now the
  rest of the line goes with it. A password at a point where a very long line was cut, a key block at the start of a long
  job output, a `.env` value with a comment behind it, and a password with an `@` in an address could be shown. The known
  passwords of your apps are now also hidden while the replication observer is off.
- Raw output that a killed DR runner left in memory is removed within a minute, not only at the next start.
- The Disaster Recovery page warns when users other than root could replace the DR scripts folder, because they can write in
  a folder above it (normal on an Unraid pool). The [DR setup guide](docs/dr-setup.md) (section 5) has the cure.
- Control characters in texts from a BMC or another server no longer reach the log.

### Fixed (DR)
- **A DR lock could stay behind on the other server** when the link broke at the wrong moment; only `OVERRIDE` or a reboot
  cleared it. It is noted now, and the daemon gives it back as soon as the other server answers.
- Image export: with a very long image name a new image kept the old file name and was never exported.
  Images with a name over 55 characters are exported once more after the update; the old files are removed.
- Drill: a test database that never got ready made the next app with the same service name fail too.
  Only containers with the drill's own label are ever removed.
- Daily check and Replication page: a standby web port that could not be read counted as fine.
- Replication page: the age of a snapshot is measured with the primary's clock. When the two clocks differed, a fresh
  copy could show as stale, or an old one as fresh.
- Replication page: a setting in `dr.conf` that could not be read was silently replaced by its default; it is named now.
- A power cut while the DR history was written no longer costs the next entry.

### Fixed (hardware and daemon)
- A disk list or ZFS pools that could not be read just disappeared; there is a warning now.
- BIOS settings that could not be read were left out for a day without a word. The gap is shown, the last known values
  stay, and the next try is after an hour.
- A full disk no longer cuts the power history or the job history.
- IPMI event logs are read every `events_s` seconds, as the setting says, and no longer at every poll.
- A BMC password that ends in a space works.
- `guardian status` and `guardian pairing` end with exit code 1 when the daemon answers with an error.
- A request in the first moment after a start could fail. Three places where two tasks used the same data at once.
- The ARP check said "someone else holds the address" also when nobody did.
- "Skipped" in the schedule table showed `&amp;` and the like for special characters.

### Changed
- `scripts/package.sh` refuses a version with a dash (`1.0.0-rc1`): Unraid would keep it installed next to the next version.

## [0.5.1] - 2026-12-22

**DR pair: update both servers together**, then copy the new `dr-scripts/` to both and repeat the dry runs.

### Fixed (DR scripts)
- **Replication could stop for good after one broken connection.** When the link dropped during a copy, or the standby could
  not mount afterwards, the new snapshot was removed on the primary but stayed on the standby, and every later run failed
  with "no common repl snapshot". A failed try is now taken back on both servers, and the next run finishes that when the
  standby could not be reached, also after a power cut. Tested on real ZFS pools with five kinds of failure (a private test);
  a real promote or demote was not tested.
- `demote.sh` went on while a container kept running, so its last changes could be missing on the new primary. It stops now,
  as it did for VMs, and says which container.
- `demote.sh` logged "Docker stopped" and "datasets read-only" even when that had failed. Problems are named now.
- A server with the VM manager switched off could not be demoted or replaced by a planned promote: its export always counted
  as failed. A setup without apps (`APPS=""`) could not be promoted.

### Fixed (page and daemon)
- Replication page: a dataset set up on the primary only was not shown. Parts of the standby that could not be read
  (containers, half-finished copies, image list) counted as fine; they are "unknown" now. No more false "Common snapshot"
  alarm right after a replication.
- Hardware: a disk that failed and was pulled out was not shown. (Tested with made-up files, not with a real pulled disk.)
- A damaged `config.json`: the DR runner, the schedule, the upgrade check and the removal now use the same saved version as
  the daemon.
- Pause was offered while plain cron runs the DR schedule, where it did nothing but say "paused".
- Preview restore refused a version with another BMC address.
- Pairing failed on a server that never had an `authorized_keys` file.
- Settings: renaming a target lost its port, profile and plain-http choice; readings of the old hardware stayed under the same
  id; notes about a failed extra copy were not shown after an import or restore, or disappeared too fast. Changing the
  telemetry folder now says that it needs a restart.
- Disaster Recovery page: refreshes no longer pile up, or replace the check that is running.
- An update waits for the old daemon to end.

### Docs

- Plain-English comments in every file, section by section. No behaviour change. The DR scripts' hashes change with them:
  update both servers of a pair together, and repeat the dry runs.

## [0.5.0] - 2026-12-22

First public release. Versions 0.1 to 0.4 were developed and run privately on three servers (read-only hardware
monitor, peer link and combined view, replication observer, DR actions from the page, DR schedule).

### Added
- Generic DR scripts in `dr-scripts/` (replicate, sync-config, standby-check, standby-verify, promote, demote,
  boot-guard, seed) with every site setting in one file, `/boot/config/guardian/dr.conf`. The scripts refuse to run
  while a setting is missing, malformed or still an example value (`tests/dr-conf.sh`).
- DR setup guide (`docs/dr-setup.md`).
- The replication observer reads `dr.conf` when it exists (older script sets: `standby-lib.sh`).
- Build and package script for others (`scripts/package.sh`); the `.plg` installs from GitHub releases.
- CI: gofmt, go vet, tests, build, ShellCheck, PHP syntax, gitleaks.

### Changed
- Name: Guardian for Unraid (plugin id `guardian`). Settings key `dr.dr_dir` replaces `dr.homelab_dir` (the old key
  is still read).

### Fixed
- Saving settings and starting DR actions from the page works on Unraid 7.4 (Unraid removes its token after checking it,
  so Guardian's own check always refused).
- A fresh install starts at once with its own disks only (it needed a settings file that nothing had written yet).
- The drill refuses to run when a dataset named `<pool>/verify` exists that it did not make (it would have deleted it), and
  stops containers that Docker starts by itself.
- VMs with spaces in their names are exported and shut down. A demote stops when a VM keeps running, or when the config
  export or the final replication did not really happen.
- A promote refuses a dataset without a complete copy (interrupted seed), and an emergency promote refuses when it cannot
  check who uses the service IP. `seed.sh` reports half-received datasets.
- `standby-check.sh` compared the boot guard with itself (the peer's copy was read through a local redirect); it now
  reads the peer's file on the peer.

### Security
Found by an independent audit before this first release:
- The config export copies only the files a promote needs, not the whole flash drive with its keys and passwords.
- A number expected from the other server is checked before the shell calculates with it (it could carry a command).
- Scheduled DR scripts are refused when anyone but root can change them or their folder; `PROMOTE_HOOK` too.
- The drill no longer puts app passwords in a readable temporary file or on a command line.
- BMC reader: no redirects, no links outside `/redfish/`, limits on long lists. An unpinned Redfish BMC no longer counts
  as proof that the other server is off.
- A paired server can no longer pose as the DR partner, cover up this server's own readings or plant a link.
- An imported settings file cannot send a saved login to another address.

[Unreleased]: https://github.com/H0m3Lab/guardian/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/H0m3Lab/guardian/releases/tag/v0.5.0
