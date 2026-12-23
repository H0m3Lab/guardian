#!/bin/bash
# Daily drift check (once a day, both servers).
#  On the primary: is the standby current, healthy, and set up identically enough to take over?
#  On the standby: has replication stopped arriving (= primary may be down)?
# Notifies only when something is wrong; run by hand to see every check.
. "$(cd "$(dirname "$0")" && pwd)/standby-lib.sh"
#
# Changes no data or setting: reads ZFS, state files and the peer over SSH, writes its own log, sends notifications.
# Exit 0 = all good, 1 = at least one problem.
# Guardian compares these PROBLEM lines with its own checks (internal/drobs/compare.go): keep their wording stable.
LOG=$LOGDIR/standby-check.log; [ "$(role)" = primary ] || LOG=/var/log/standby-check.log   # standby pool is read-only
rotate_log $LOG
[ -t 1 ] && exec > >(tee -a $LOG) 2>&1 || exec >>$LOG 2>&1
P=()
bad() { P+=("$*"); log "PROBLEM: $*"; }
ok()  { log "ok: $*"; }
now=$(date +%s)
log "=== standby-check on $(hostname), role $(role)"

age_of() { # <snapshot full name> [peer] -> seconds since creation
  local c; if [ "$2" = peer ]; then c=$(peer zfs get -Hp -o value creation "$1" 2>/dev/null)
  else c=$(zfs get -Hp -o value creation "$1" 2>/dev/null); fi
  is_num "$c" && echo $(( now - c )) || echo 999999999; }   # the peer's answer is untrusted. Proven: tests/dr-safety.sh

# --- On the standby: is replication still arriving? --------------------------------------------------------------------
# limits: 1 hour for the frequent datasets, 26 hours for the nightly ones
case $(role) in
standby)
  for ds in $ALL_DS; do
    lim=$((60*60)); case " $NIGHT_DS " in *" $ds "*) lim=$((26*3600));; esac
    s=$(newest_repl $POOL/$ds); a=$(age_of "$POOL/$ds@$s")
    [ $a -le $lim ] && ok "$ds received $((a/60)) min ago" || bad "$ds: nothing received for $((a/3600)) h - is the primary down?"
  done
  ;;
primary)
  # --- On the primary: could the standby take over? ----------------------------------------------------------------------
  # without an answer from the peer, only that one problem is reported: every other check needs the peer
  prole=$(peer cat $ROLE_FILE 2>/dev/null)
  [ "$prole" = standby ] && ok "peer $PEER is standby" || bad "peer $PEER role '${prole:-unreachable}'"
  if [ -n "$prole" ]; then
    for ds in $ALL_DS; do
      lim=$((45*60)); case " $NIGHT_DS " in *" $ds "*) lim=$((26*3600));; esac
      ps=$(peer "zfs list -H -t snapshot -o name -s createtxg -d1 $POOL/$ds" 2>/dev/null | sed 's/.*@//' | grep '^repl-' | tail -1)
      a=$(age_of "$POOL/$ds@$ps" peer)
      [ $a -le $lim ] && ok "$ds on peer is $((a/60)) min old" || bad "$ds on peer is stale ($((a/3600)) h, ${ps:-none})"
      ro=$(peer zfs get -H -o value readonly $POOL/$ds 2>/dev/null)
      [ "$ro" = on ] || bad "$ds on peer is not read-only ($ro)"
    done
    tok=$(peer "zfs get -H -o name,value -r receive_resume_token $POOL" | awk '$2!="-"{print $1}')
    [ -z "$tok" ] || bad "partial receive left on peer: $tok"
    # pool health, then: same Unraid version, plugins, license and web port
    h=$(peer zpool list -H -o health,capacity $POOL)
    case "$h" in ONLINE*) ok "peer pool $h";; *) bad "peer pool: $h";; esac
    [ "$(cat /etc/unraid-version)" = "$(peer cat /etc/unraid-version)" ] && ok "same Unraid version" \
      || bad "Unraid version differs: here $(cut -d'"' -f2 /etc/unraid-version), peer $(peer cut -d'"' -f2 /etc/unraid-version)"
    a=$(cd /boot/config/plugins && ls *.plg | sort); b=$(peer 'cd /boot/config/plugins && ls *.plg' | sort)
    [ "$a" = "$b" ] && ok "same plugins" || bad "plugins differ: $(diff <(echo "$a") <(echo "$b") | grep '^[<>]' | tr '\n' ' ')"
    peer 'ls /boot/config/*.key' | grep -qv Trial.key && ok "peer has a real license" || bad "peer only has a Trial license"
    pp=$(peer "sed -n 's/^PORT=\"\(.*\)\"/\1/p' /boot/config/ident.cfg")
    # no answer is not "ok": without a PORT line Unraid uses 80. Proven: tests/dr-safety.sh
    case $pp in
      80) bad "peer GUI is on port 80 (a reverse proxy app on the promoted server needs it)";;
      '') bad "peer GUI is on port 80, or its port could not be read";;
      *) ok "peer GUI port $pp (80/443 free for a reverse proxy)";;
    esac
    # Docker and VMs must be off there: a running app would write to data that replication replaces
    pe=$(peer "grep -h '^DOCKER_ENABLED\|^SERVICE' /boot/config/docker.cfg /boot/config/domain.cfg" | tr '\n' ' ')
    if [ "$pe" = 'DOCKER_ENABLED="no" SERVICE="disable" ' ]; then ok "peer Docker/VMs off"
    elif [ "$pe" = 'DOCKER_ENABLED="yes" SERVICE="disable" ' ] && [ -n "$STANDBY_CONTAINERS" ]; then
      # Docker may run on the standby only for the containers named in STANDBY_CONTAINERS (their data must not be in a
      # replicated dataset). Any other container there is a problem: real apps must only start through promote.sh.
      read -ra GL <<< "$STANDBY_CONTAINERS"   # read -a: no filename expansion of the name* patterns
      other=""; for c in $(peer "docker ps --format '{{.Names}}'"); do
        allowed=0
        # shellcheck disable=SC2053  # $g is a name* pattern on purpose
        for g in "${GL[@]}"; do [[ $c == $g ]] && allowed=1; done
        [ $allowed = 1 ] || other="$other$c "; done
      [ -z "$other" ] && ok "peer Docker on for allowed containers only, VMs off" || bad "peer runs containers other than allowed ($STANDBY_CONTAINERS): $other"
    else bad "peer services not in standby state: $pe"; fi
    # shellcheck disable=SC2043  # list of flash files compared with the peer (one today)
    for f in boot-guard.sh; do
      # the peer's copy is read on the peer (a local "< file" redirect would compare the local file with itself)
      [ "$(md5sum < $HL/$f)" = "$(peer md5sum $HL/$f 2>/dev/null | cut -d' ' -f1)  -" ] && ok "$f same" || bad "$f differs or missing on peer"
    done
    peer grep -q boot-guard.sh /boot/config/go && ok "peer go runs boot-guard" || bad "peer go does not run boot-guard"
    peer test -f $CRON_FILE && ok "peer has standby cron" || bad "peer standby cron missing"
    # exports
    s=$(cat $STATE/sync-ok 2>/dev/null); is_num "$s" || s=0
    [ $(( now - s )) -le 7200 ] && ok "config/image export fresh" || bad "sync-config.sh has not succeeded for $(( (now-s)/3600 )) h"
    miss=$(cut -f3 $OUT/images/manifest.tsv | while read f; do peer test -s $OUT/images/$f </dev/null || echo -n "$f "; done)
    [ -z "$miss" ] && ok "all $(wc -l < $OUT/images/manifest.tsv) images on peer" || bad "images not yet on peer: $miss"
    for f in $STATE/failing-*; do [ -e "$f" ] && bad "replication $(basename $f): $(cat $f)"; done
  fi
  ;;
*) bad "role file missing or unknown ($(role))" ;;
esac

# --- Result ------------------------------------------------------------------------------------------------------------
if [ ${#P[@]} -gt 0 ]; then
  note "Standby check: ${#P[@]} problem(s)" "$(printf '%s; ' "${P[@]}")" warning
  log "=== ${#P[@]} problem(s)"; exit 1
fi
log "=== all good"
