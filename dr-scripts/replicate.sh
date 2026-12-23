#!/bin/bash
# Incremental ZFS replication primary -> standby over SSH.
#   replicate.sh frequent   (every 15 min: FREQ_DS in dr.conf)
#   replicate.sh nightly    (nightly: NIGHT_DS in dr.conf)
# Does nothing unless this server's role is "primary" and the peer's role is "standby".
. "$(cd "$(dirname "$0")" && pwd)/standby-lib.sh"

#
# Started by the DR schedule (cron or Guardian) and by demote.sh. Log: $LOGDIR/standby-replicate.log. Writes
# $STATE/<dataset> after each success and $STATE/failing-<set> while a set fails; standby-check and Guardian read them.
# KEEP = repl- snapshots kept here. WAIT = what to do while another run holds the lock: skip, or wait up to an hour.
SET=${1:-frequent}
case $SET in
  frequent) DSL=$FREQ_DS;  KEEP=8; WAIT="-n" ;;
  nightly)  DSL=$NIGHT_DS; KEEP=3; WAIT="-w 3600" ;;
  *) echo "usage: $0 frequent|nightly [--wait]"; exit 2 ;;
esac
[ "$2" = --wait ] && WAIT="-w 3600"   # demote.sh: wait for a running cron job instead of skipping

# --- Only one run at a time, only on the primary -----------------------------------------------------------------------
[ "$(role)" = primary ] || exit 0
LOG=$LOGDIR/standby-replicate.log; rotate_log $LOG
exec 9>/var/run/standby-replicate.lock
flock $WAIT 9 || { echo "$(date '+%F %T') [$SET] another replication is running, skipped" >>$LOG
  [ "$2" = --wait ] && exit 1; exit 0; }   # demote.sh must not take "skipped" for "replicated"
[ -t 1 ] && exec > >(tee -a $LOG) 2>&1 || exec >>$LOG 2>&1
mkdir -p $STATE

# --- Send every dataset of the set -------------------------------------------------------------------------------------
# one failing dataset never stops the others; all failures are reported together at the end
FAILS=""
# Before a snapshot is made, its name is noted in $STATE/undo-<dataset>; the note goes when the copy is complete. A try that
# broke off (lost connection, power cut, killed) is therefore known to the next run, which takes it back first.
# undo <dataset path> <snapshot>: remove that one snapshot on BOTH servers, the standby first. Left on one side only, it
# would end replication for good ("no common repl snapshot"). When the standby cannot be asked, or cannot let go of it (a
# drill still uses it), nothing is removed here and the note stays for the next run; the reason is in this log.
# Proven: tests/dr-safety.sh "replication: ..." with stand-ins; on real ZFS by the maintainer (not in CI).
undo() {
  local have
  have=$(peer "zfs list -H -t snapshot -o name -r $1 && echo listed") || return 1
  [ "${have##*$'\n'}" = listed ] || return 1
  if grep -q "@$2\$" <<< "$have"; then peer "zfs destroy -r $1@$2" || return 1; fi
  if zfs list -H "$1@$2" >/dev/null 2>&1; then zfs destroy -r "$1@$2" || return 1; fi
  rm -f "$STATE/undo-${1##*/}"
}
fail() { log "[$SET] FAIL: $*"; FAILS="$FAILS; $*"; }

# Stops a send to a server that is itself a primary: "recv -F" would throw away its newer data. (untested)
prole=$(peer cat $ROLE_FILE 2>/dev/null)
if [ "$prole" != standby ]; then
  fail "peer $PEER role is '${prole:-unreachable}', not standby"
else
  for ds in $DSL; do
    src=$POOL/$ds
    if ! peer zfs list -H -o name $src >/dev/null 2>&1; then fail "$ds missing on peer (needs seed)"; continue; fi
    # a try that broke off earlier. Only a note of this server counts: the notes are part of the copy, so a promoted standby
    # finds the old primary's, and those name a good snapshot
    if [ -s "$STATE/undo-$ds" ]; then
      read -r old host < "$STATE/undo-$ds"
      if [[ $old =~ ^repl-[0-9]{8}-[0-9]{6}$ ]] && [ "$host" = "$(hostname)" ]; then
        undo "$src" "$old" || { fail "$ds: could not take back the unfinished copy $old (reason above)"; continue; }
      else rm -f "$STATE/undo-$ds"; fi
    fi
    # continue from the newest repl- snapshot the peer has; it must still exist here too
    last=$(peer "zfs list -H -t snapshot -o name -s createtxg -d1 $src" | sed 's/.*@//' | grep '^repl-' | tail -1)
    if [ -z "$last" ] || ! zfs list -H "$src@$last" >/dev/null 2>&1; then fail "$ds no common repl snapshot (peer has '${last:-none}')"; continue; fi
    new=repl-$(date +%Y%m%d-%H%M%S)
    echo "$new $(hostname)" > "$STATE/undo-$ds" || { fail "$ds: cannot write to $STATE"; continue; }
    zfs snapshot -r "$src@$new" || { fail "$ds snapshot"; undo "$src" "$new"; continue; }
    t0=$(date +%s)
    # recv: -u = do not mount during the receive, -F = first undo local changes on the standby
    # pipefail: a send that fails is a failure, whatever the other end says
    if ( set -o pipefail; zfs send -R -c -I "@$last" "$src@$new" | mbuffer -q -m 512M \
         | peer "mbuffer -q -m 512M | zfs recv -u -F $src" ); then
      rm -f "$STATE/undo-$ds"
      # mounting is its own step: the copy is complete, so its snapshots must stay on both sides whatever this says
      peer "zfs mount -a" || fail "$ds copied, but the standby could not mount its datasets"
      log "[$SET] $ds $last -> $new ok ($(( $(date +%s)-t0 ))s)"
      echo "$new $(date +%s)" > $STATE/$ds
      # prune old repl snapshots here; the peer follows on the next -R -F receive
      zfs list -H -t snapshot -o name -s createtxg -d1 $src | grep '@repl-' | head -n -$KEEP \
        | while read s; do zfs destroy -r "$s"; done
    else
      fail "$ds send/recv"
      undo "$src" "$new" || log "[$SET] $ds: the failed try $new could not be taken back yet, the next run does it"
    fi
  done
fi

# --- Report: notify when a set starts failing and when it recovers, not at every run -----------------------------------
if [ -n "$FAILS" ]; then
  [ -f $STATE/failing-$SET ] || note "Standby replication failing ($SET)" "${FAILS#; }" alert
  echo "${FAILS#; }" > $STATE/failing-$SET
  exit 1
elif [ -f $STATE/failing-$SET ]; then
  rm -f $STATE/failing-$SET
  note "Standby replication recovered ($SET)" "All $SET datasets replicated to $PEER" normal
fi
exit 0
