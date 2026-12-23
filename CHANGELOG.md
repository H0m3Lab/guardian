# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
