#!/bin/bash
# Turn THIS server (the current primary) into the standby.
# Normally called by the peer's `promote.sh --planned`; can be run by hand.
#   1. stop all compose apps and shut down running VMs
#   2. final config export + final replication to the peer (only if the peer is a reachable standby)
#   3. role=standby, Docker + VM manager stopped and disabled, datasets read-only, service IP released
# Options: --no-final-sync  (skip step 2, e.g. peer unreachable and you accept losing recent changes)
. "$(cd "$(dirname "$0")" && pwd)/standby-lib.sh"
#
# Calls: sync-config.sh, replicate.sh, docker, virsh, zfs, the peer over SSH. Log: $LOGDIR/standby-promote.log.
# Every "exit 1" leaves the role of this server as it was. Once the checks
# below have passed, its apps may already be stopped (step 1 can still abort on a VM that keeps running).
# --- Checks: nothing is stopped yet ------------------------------------------------------------------------------------
FINAL=1; [ "$1" = --no-final-sync ] && FINAL=0
LOG=$LOGDIR/standby-promote.log
exec > >(tee -a $LOG) 2>&1
r=$(role); [ "$r" = primary ] || { log "role is '$r', not primary - nothing to demote"; exit 1; }
log "=== DEMOTE $(hostname) begin"
# checked before anything is stopped, so a missing standby costs no downtime
[ $FINAL = 0 ] || [ "$(peer cat $ROLE_FILE 2>/dev/null)" = standby ] || { log "peer is not a reachable standby - aborting, nothing was stopped (--no-final-sync skips this)"; exit 1; }
# a first export while everything still runs: when it cannot work, find out before stopping anything (a second, final one follows)
[ $FINAL = 0 ] || $SB/sync-config.sh --wait || { log "config export FAILED (see standby-sync.log) - aborting, nothing was stopped"; exit 1; }

# --- 1. Stop apps and VMs ----------------------------------------------------------------------------------------------
# apps stop in the reverse of their start order, so a database goes after the apps that use it
if docker info >/dev/null 2>&1; then
  for app in $(apps_order | tr ' ' '\n' | tac); do
    d=$PROJECTS/$app; [ -d "$d" ] || continue
    (cd "$d" && docker compose down --timeout 30) >/dev/null 2>&1 && log "stopped $app" || log "stop $app FAILED"
  done
  # what is left was not started by an app of the list. A container that still runs would keep writing after the last
  # snapshot, so then this stops here, like for a VM. Proven: tests/dr-safety.sh "demote stops while a container ..."
  left=$(docker ps -q) || { log "could not list the running containers - aborting, still primary (apps stopped)"; exit 1; }
  # shellcheck disable=SC2086  # one argument per container id
  [ -z "$left" ] || { log "stopping $(wc -w <<< "$left") leftover containers"; docker stop $left >/dev/null; }
  left=$(docker ps --format '{{.Names}}') || left="(could not list them)"
  [ -z "$left" ] || { log "containers still running: $(tr '\n' ' ' <<< "$left")- aborting, still primary (apps stopped)"; exit 1; }
fi
if virsh list --name >/dev/null 2>&1; then
  # ask first, wait up to 2 minutes, then force off what is left
  while IFS= read -r vm; do virsh shutdown "$vm" </dev/null >/dev/null && log "shutdown $vm"; done < <(vm_names)
  for _ in $(seq 1 60); do [ -z "$(vm_names)" ] && break; sleep 2; done
  while IFS= read -r vm; do virsh destroy "$vm" </dev/null >/dev/null && log "forced off $vm"; done < <(vm_names)
  # a VM that still runs would keep writing after the last snapshot. Proven: tests/dr-safety.sh
  [ -z "$(vm_names)" ] || { log "VMs still running: $(vm_names | tr '\n' ' ')- aborting, still primary (apps stopped)"; exit 1; }
fi

# --- 2. Final export and replication: apps and VMs are stopped, so the peer gets the last state ------------------------
if [ $FINAL = 1 ]; then
  [ "$(peer cat $ROLE_FILE 2>/dev/null)" = standby ] || { log "peer is not a reachable standby - aborting (apps are stopped; rerun or use --no-final-sync)"; exit 1; }
  $SB/sync-config.sh --wait || { log "config export FAILED (see standby-sync.log) - aborting, still primary (apps stopped)"; exit 1; }
  log "config export done"
  $SB/replicate.sh frequent --wait && $SB/replicate.sh nightly --wait || { log "final replication FAILED - aborting, still primary (apps stopped)"; exit 1; }
  log "final replication done"
fi

# --- 3. Become the standby ---------------------------------------------------------------------------------------------
# the role first: if this is cut off here, boot-guard and the scheduled scripts already treat this server as a standby
echo standby > $ROLE_FILE
services_disable
$EMCMD cmdStatus=Apply
for _ in $(seq 1 60); do pgrep -x dockerd >/dev/null || pgrep -x libvirtd >/dev/null || break; sleep 2; done
# from here on this server is the standby; what did not work is said, never logged as done
WARN=""; warn() { log "WARNING: $*"; WARN="$WARN; $*"; }
if pgrep -x dockerd >/dev/null || pgrep -x libvirtd >/dev/null; then warn "Docker or the VM manager still runs (it is off after a restart)"
else log "docker + libvirt stopped and disabled"; fi
# replication receives into these datasets: a local write would be lost at the next receive
RO=1; for ds in $ALL_DS; do zfs set readonly=on $POOL/$ds || { RO=0; warn "$ds could not be made read-only"; }; done
[ $RO = 0 ] || log "datasets read-only"
release_service_ip
if has_ip $SERVICE_IP; then warn "service IP $SERVICE_IP is still on this server"; else log "service IP released"; fi
if [ -n "$WARN" ]; then note "$(hostname) is now STANDBY, with problems" "${WARN#; }" alert
else note "$(hostname) is now STANDBY" "Demoted $(date '+%F %T')" normal; fi
log "=== DEMOTE $(hostname) done"
