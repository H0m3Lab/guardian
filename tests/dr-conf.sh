#!/bin/bash
# Proves the DR scripts fail closed on bad settings: with a missing, incomplete, malformed or example dr.conf (or a bad
# peer file) every script exits 3 before it calls zfs, zpool, ip, arping, ssh, docker or sysctl. Also proves that
# dr.conf is parsed, not executed. Runs as any user, no Unraid needed: fake commands on PATH record every call.
# usage: bash tests/dr-conf.sh
set -u
# --- Set-up: fake commands that only write down that they were called ---------------------------------------------------
D=$(cd "$(dirname "$0")/../dr-scripts" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/hl"
for c in zfs zpool ip arping ssh docker sysctl mbuffer virsh; do
  printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\nexit 0\n' "$c" "$T" > "$T/bin/$c"; chmod +x "$T/bin/$c"
done
export PATH="$T/bin:$PATH" GUARDIAN_DR_DIR="$T/hl" GUARDIAN_BOOT_LOG="$T/boot-guard.log"
FAILS=0; N=0
pass() { N=$((N+1)); }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }

# complete, valid settings; each case below breaks one thing. 198.18.0.0/15 is a range reserved for tests.
good='POOL="pool1"
FREQ_DS="appdata projects backups"
NIGHT_DS="isos"
SERVICE_IP="198.18.0.10"
LANIF="br0"
APPS="proxy web"'
echo 198.18.0.12 > "$T/hl/peer"; echo primary > "$T/hl/role"

# runs every script with these settings: exit 3, no fake command called, no file made by smuggled code
expect_refused() { # <case name> <dr.conf content or "MISSING">
  if [ "$2" = MISSING ]; then rm -f "$T/hl/dr.conf"; else printf '%s\n' "$2" > "$T/hl/dr.conf"; fi
  for s in "replicate.sh frequent" "replicate.sh nightly" sync-config.sh standby-check.sh standby-verify.sh \
           "promote.sh --planned --dry-run" "promote.sh --emergency" demote.sh seed.sh; do
    rm -f "$T/calls" "$T/pwned"
    ( cd / && bash $D/$s ) >/dev/null 2>&1; rc=$?   # from /, like the scheduler
    if [ $rc = 3 ] && [ ! -e "$T/calls" ] && [ ! -e "$T/pwned" ]; then pass
    else fail "$1: $s exit $rc, calls: $(tr '\n' ';' < "$T/calls" 2>/dev/null)$([ -e "$T/pwned" ] && echo ' CODE RAN')"; fi
  done
}

# --- Cases ---------------------------------------------------------------------------------------------------------------
expect_refused "missing file" MISSING
expect_refused "no SERVICE_IP" "$(echo "$good" | grep -v SERVICE_IP)"
expect_refused "no POOL" "$(echo "$good" | grep -v POOL)"
expect_refused "no FREQ_DS" "$(echo "$good" | grep -v FREQ_DS)"
expect_refused "bad IP" "$(echo "$good" | sed 's/198.18.0.10/198.18.0.999/')"
expect_refused "IP with extra" "$(echo "$good" | sed 's/198.18.0.10/198.18.0.10;id/')"
expect_refused "example file as-is" "$(cat $D/dr.conf.example)"
expect_refused "example address" "$(echo "$good" | sed 's/198.18.0.10/192.0.2.10/')"
expect_refused "unknown key" "$good
API_KEY=\"x\""
expect_refused "command in value" "$good
APPS=\"\$(touch $T/pwned)\""
expect_refused "command after value" "POOL=\"pool1\"; touch $T/pwned
$(echo "$good" | grep -v POOL)"
expect_refused "bad dataset name" "$(echo "$good" | sed 's/appdata projects/appdata ..\/etc/')"
expect_refused "relative path" "$good
OUT=\"backups\""
expect_refused "path with .." "$good
OUT=\"/mnt/pool1/../../etc\""
expect_refused "star in FREQ_DS" "$(echo "$good" | sed 's/appdata projects/*/')"
expect_refused "star in APPS" "$(echo "$good" | sed 's/proxy web/*/')"
expect_refused "interface that looks like an option" "$(echo "$good" | sed 's/br0/-br0/')"
expect_refused "OUT outside the replicated datasets" "$good
OUT=\"/mnt/pool1/other/standby\""
expect_refused "OUT = a whole dataset" "$good
OUT=\"/mnt/pool1/backups\""
expect_refused "OUT on the flash" "$good
OUT=\"/boot/config\""
expect_refused "bad interface" "$(echo "$good" | sed 's/br0/br0 eth1/')"
echo "198.18.0.12; id" > "$T/hl/peer"
expect_refused "bad peer file" "$good"
echo 198.18.0.12 > "$T/hl/peer"

# valid settings: a script whose role does not fit exits 0 without touching anything
printf '%s\n' "$good" > "$T/hl/dr.conf"; echo standby > "$T/hl/role"
for s in "replicate.sh frequent" sync-config.sh; do
  rm -f "$T/calls"; bash $D/$s >/dev/null 2>&1; rc=$?
  [ $rc = 0 ] && [ ! -e "$T/calls" ] && pass || fail "valid conf, wrong role: $s exit $rc"
done
# STANDBY_CONTAINERS patterns are not expanded as file names
( cd "$T" && touch test-qa-file; printf '%s\nSTANDBY_CONTAINERS="test-qa*"\n' "$good" > "$T/hl/dr.conf"
  rm -f "$T/calls"; bash $D/replicate.sh frequent >/dev/null 2>&1 ) && pass || fail "STANDBY_CONTAINERS pattern refused"

# boot-guard: invalid dr.conf on a primary never fences and never touches addresses or the peer
echo primary > "$T/hl/role"; echo 'SERVICE_IP="192.0.2.10"' > "$T/hl/dr.conf"; rm -f "$T/calls"
bash $D/boot-guard.sh; rc=$?
[ $rc = 0 ] && [ ! -e "$T/calls" ] && [ "$(cat "$T/hl/role")" = primary ] && grep -q "dr.conf missing or invalid" "$T/boot-guard.log" \
  && pass || fail "boot-guard with invalid dr.conf: exit $rc, role $(cat "$T/hl/role"), calls $(cat "$T/calls" 2>/dev/null)"

echo "$N passed, $FAILS failed"
[ $FAILS = 0 ]
