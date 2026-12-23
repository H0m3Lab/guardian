#!/bin/bash
# One-time full seed primary -> standby. Creates the first repl- snapshot of every dataset in FREQ_DS and NIGHT_DS.
# Run on the primary after dr.conf, role, peer and the SSH key are set up on both servers. Datasets the standby
# already has are skipped (never overwritten); a half-received one is reported, not skipped. Log: $LOGDIR/standby-seed.log
. "$(cd "$(dirname "$0")" && pwd)/standby-lib.sh"
[ "$(role)" = primary ] || { echo "seed runs on the primary (role here: $(role))"; exit 1; }
[ -n "$PEER" ] || { echo "no peer address in $HL/peer"; exit 1; }
[ "$(peer cat $ROLE_FILE 2>/dev/null)" = standby ] || { echo "the peer is not a reachable standby (role file on $PEER)"; exit 1; }
mkdir -p "$LOGDIR"; LOG=$LOGDIR/standby-seed.log
exec > >(tee -a "$LOG") 2>&1
TS=$(date +%Y%m%d-%H%M%S); FAILS=""
# --- Per dataset: skip a complete copy, report an incomplete one, else send everything ---------------------------------
for ds in $ALL_DS; do
  src=$POOL/$ds
  if peer "zfs list -H $src" >/dev/null 2>&1; then
    # only a finished copy has a repl- snapshot. Proven: tests/dr-safety.sh
    if peer "zfs list -H -t snapshot -o name -d1 $src" 2>/dev/null | grep -q '@repl-'; then
      miss=""   # the top one can be complete while a child is not: an interrupted seed stops between them
      for c in $(zfs list -H -o name -r $src); do
        [ -n "$(newest_repl "$c")" ] || continue   # created here after the last snapshot: replication brings it
        peer "zfs list -H -t snapshot -o name -d1 $c" 2>/dev/null | grep -q '@repl-' || miss="$miss $c"
      done
      if [ -z "$miss" ]; then log "$ds already on peer, skipped"
      else log "$ds FAILED: incomplete on the peer:$miss. Destroy $src on the STANDBY and run seed again"; FAILS="$FAILS $ds"; fi
    else log "$ds FAILED: it exists on the peer without a finished copy (an interrupted seed, or other data). Look at it there; if it is only a leftover, destroy it on the STANDBY and run seed again"; FAILS="$FAILS $ds"; fi
    continue
  fi
  zfs snapshot -r "$src@repl-$TS" || { log "snapshot $ds FAILED"; FAILS="$FAILS $ds"; continue; }
  # dry run (-n) only to show the size in the log
  size=$(zfs send -R -c -n -P "$src@repl-$TS" 2>/dev/null | awk '/^size/{print $2}')
  log "$ds start ($(numfmt --to=iec ${size:-0}))"
  if zfs send -R -c "$src@repl-$TS" | mbuffer -q -m 1G | peer "mbuffer -q -m 1G | zfs recv -s -u -o readonly=on $src"; then
    log "$ds done"
  else
    # take back the snapshot of this failed try
    log "$ds FAILED"; FAILS="$FAILS $ds"; zfs destroy -r "$src@repl-$TS"
  fi
done
# --- Mount and show the result on the peer -----------------------------------------------------------------------------
peer "zfs mount -a; zfs list -o name,used,readonly -r $POOL"
[ -z "$FAILS" ] || { log "seed NOT complete:$FAILS"; exit 1; }
log "seed finished"
