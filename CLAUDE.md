# CLAUDE.md: Guardian for Unraid

Guide for AI coding agents (and humans) working on this repository. Organization rules:
https://github.com/H0m3Lab/.github/blob/main/STANDARDS.md
App design rules: https://github.com/H0m3Lab/.github/blob/main/APP-BLUEPRINT.md

## Purpose

A native Unraid plugin: read-only hardware health from BMCs, a combined view of paired servers, a replication
observer for a primary/standby pair, and manual, checked DR actions (drill, promote, demote) plus an optional DR
schedule. The DR work itself is done by the shell scripts in `dr-scripts/`; the plugin observes, previews, locks and
runs them, never replaces them.

## Architecture

- `cmd/guardian/`: one static Go binary. `guardian daemon` (started by `rc.guardian`) polls targets, talks to peers,
  collects DR facts and serves a root-only Unix socket (`/var/run/guardian.sock`). CLI: `status`, `pairing`,
  `poll-once`, `peer-api` (the forced SSH command peers run), `dr-run`, `run <job>` (schedule lines), `schedule-restore`,
  `dr-busy`, `unpair-all`, `version`.
- `internal/`: `config` (settings, validation, versions), `poller` + `redfish` + `ipmi` + `host` (hardware reads),
  `peer` + `cluster` (pairing, authorized_keys edits, combined view), `drobs` (read-only DR observer + comparison with
  standby-check), `dr` + `drlock` (DR action specs, script hashes, lease lock, history, redaction), `sched` (schedule
  takeover), `api`, `store`, `redact`, `model`.
- `plugin/`: `guardian.plg.in` (manifest template), `src/` (rc script, event hooks, `.page` files, `include/api.php`
  which forwards to the socket with Unraid's CSRF check, `js/guardian.js` for every page).
- `dr-scripts/`: the warm-standby scripts; settings in `/boot/config/guardian/dr.conf` (parsed, never sourced).

## Stack

- Go (version in `go.mod`), one dependency for IPMI (`github.com/bougou/go-ipmi`). CGO off, static binary.
- PHP + plain JavaScript for the Unraid pages (no build step). Bash for the DR scripts.
- Packaging: Slackware `.txz` + Unraid `.plg`, made by `scripts/package.sh` in a pinned golang container.

## Repository layout

```
cmd/guardian/        daemon + CLI
internal/            packages listed above
plugin/              manifest template, page sources, config.example.json
dr-scripts/          DR scripts, dr.conf.example, guardian-dr.cron.example
tests/dr-conf.sh     DR scripts refuse bad settings (no Unraid needed)
scripts/package.sh   build binary + txz + plg
docs/                runbook.md, dr-setup.md, status-summary-v1.md
```

## Commands

| Task | Command |
|---|---|
| Format check | `gofmt -l .` (must print nothing) |
| Vet / test | `go vet ./...` / `go test ./...` |
| Data races | `CGO_ENABLED=1 go test -race ./...` (needs a C compiler) |
| DR settings test | `bash tests/dr-conf.sh` |
| DR safety test | `sudo bash tests/dr-safety.sh` (throwaway machine or container: needs root) |
| Lint scripts | `shellcheck -S warning -x dr-scripts/*.sh tests/*.sh scripts/*.sh plugin/src/etc/rc.d/rc.guardian` |
| Package | `scripts/package.sh <version> "<note>"` (add `--local` for a manifest without GitHub URLs) |

CI (`.github/workflows/ci.yml`) runs gofmt, vet, tests (also with the race detector), build, ShellCheck, the DR settings test, `php -l` and gitleaks.
Keep it green. The tests that need root (`start_test.go`, the
ownership tests and `TestLooseParent` in `internal/dr`) run in CI too, because its Go container runs as root; run as a normal
user they are skipped. The mount part of `TestLooseParent` needs a `--privileged` container: the maintainer runs it before a release.
`.gitignore` drops files named `secrets*`: never call a test file that. CI does not run the multi-server integration harness (real SSH between containers, simulated `zfs`);
the maintainer runs it before each release.

## Configuration

Plugin settings: `config.json` fields in `internal/config/config.go`, documented in the README settings table and
`plugin/config.example.json`. DR script settings: `dr-scripts/dr.conf.example` and the table in `docs/dr-setup.md`.
When you add or change one: update the code, the table and the example together, give it a safe default, add a
CHANGELOG line. Older settings files must keep loading (see `dr.homelab_dir` → `dr.dr_dir`).

## Conventions

- Plain-English comments: file headers, section headings, and every safety check says what it stops and which test
  proves it (org STANDARDS "Code comments").
- Hardware access is read-only, always. The observer runs only allow-listed commands (`internal/drobs` `Allowed`).
- Keep dependencies few; ask before adding one. No new notification channels.
- DR script changes keep the scripts' messages stable: `internal/drobs/compare.go` matches standby-check lines.

## Data safety (do not break)

- Never automatic failover or fencing. Every DR action: fresh preview of both servers, lease lock; promote and demote also a typed
  confirmation.
- DR scripts refuse to run on missing or example settings (exit 3, nothing changed). Keep `tests/dr-conf.sh` passing.
- The config export copies a fixed list of files, never secrets, and nothing the other server answers is evaluated by
  the shell (check with `is_num` before `$(( ))`). Keep `tests/dr-safety.sh` passing.
- Scripts run as root only when root alone can change them and their folder (`internal/dr` `CheckScript`).
- Paired servers may run different versions for a while and refuse unknown fields in each other's reports: never add a
  field to `drobs.Facts`, `cluster.Report` or another peer message without a new report schema.
- The schedule switch keeps a rollback copy and writes the original back on switch-off and on plugin removal.
- Pairing edits only Guardian's own `authorized_keys` lines; every other line stays byte-identical.
- Settings changes create a version; import and restore never touch pairing or credentials.

## Security

- Never hardcode credentials or private values (real IPs, host names, domains, keys, names). Use placeholders like
  `192.0.2.10`, `tank`, `primary` / `standby` in code, tests and docs.
- Credentials (`.cred`) and the peer key stay on the flash of the server that uses them; never exported, synced,
  logged or returned by the API. DR action output is redacted.
- The pages are behind Unraid's login; every change is a POST with Unraid's CSRF token, checked by Unraid
  and again by `api.php` (sent as `ug_token` too, because Unraid 7.4 removes `csrf_token` after its check). The daemon socket is root-only.

## Releases

Semantic versioning. The version is set at build time (`-X main.version`, `scripts/package.sh <version>`); the git tag
is `v<version>`. Steps: CHANGELOG `[Unreleased]` → new version section, commit, tag `vX.Y.Z`, `scripts/package.sh`,
GitHub release with the changelog section as notes and the `.txz` + `guardian.plg` attached. Before a minor release, a
full audit by a different model (org AUDIT.md).
