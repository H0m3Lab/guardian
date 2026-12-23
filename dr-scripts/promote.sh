#!/bin/bash
# Make THIS server (the standby) the primary. Manual only.
#   promote.sh --planned     the primary is alive: it is demoted first (apps stopped, final sync, IP released)
#   promote.sh --emergency   the primary is dead/unreachable: take over from the last replicated state
#   add --force to skip the "is the old primary still answering?" safety check (split-brain risk!)
#   add --dry-run to only print the checks
. "$(cd "$(dirname "$0")" && pwd)/standby-lib.sh"
#
# Started by hand or by Guardian's DR page. Reads the replicated export in $OUT, written by the old primary.
# Log: /var/log/standby-promote.log. Exit 1 = refused or stopped (die), 2 = wrong options, 3 = bad dr.conf.
# Keep the "still answers on" text of die: Guardian looks for it. The usage text is lines 2-7 of this file, so add
# nothing above this block.
MODE=""; FORCE=0; DRY=0
for a in "$@"; do case $a in --planned) MODE=planned;; --emergency) MODE=emergency;; --force) FORCE=1;; --dry-run) DRY=1;;
  *) echo "unknown option $a"; exit 2;; esac; done
[ -n "$MODE" ] || { sed -n '2,7p' $0; exit 2; }
LOG=/var/log/standby-promote.log   # pool is read-only until step 2; copied to $LOGDIR at the end
exec > >(tee -a $LOG) 2>&1
# stop with a reason. Up to the dry-run line no data, setting or role has been changed (only this log).
die() { log "ABORT: $*"; exit 1; }
TS=$(date +%Y%m%d-%H%M%S)
F=$OUT/flash   # the old primary's /boot/config as last exported

log "=== PROMOTE $(hostname) ($MODE) begin"
r=$(role); [ "$r" = standby ] || [ "$r" = fenced ] || die "role is '$r'; only a standby/fenced server can be promoted"

# ---- 1. what is the old primary doing?
# Stops a split brain (two servers writing the same data): planned needs a primary that answers, emergency needs one
# that does not. Three signs count as alive: direct link, service IP ping, service IP ARP (a server that drops pings
# still answers ARP). Proven: it refuses when the service IP cannot be checked (tests/dr-safety.sh). Refusing because the
# old primary answers, and --force: (untested)
if [ $MODE = planned ]; then
  prole=$(peer cat $ROLE_FILE 2>/dev/null) || die "planned: peer $PEER unreachable - use --emergency if it is really down"
  [ "$prole" = primary ] || die "planned: peer role is '$prole', expected primary"
else
  alive=""
  [ -n "$PEER" ] || log "WARNING: no peer address, the direct link was not checked"
  [ -n "$PEER" ] && ping -c 2 -W 1 $PEER >/dev/null 2>&1 && alive="$alive DAC($PEER)"
  ping -c 2 -W 1 $SERVICE_IP >/dev/null 2>&1 && alive="$alive $SERVICE_IP"
  case $(service_ip_check) in
    used) alive="$alive ARP($SERVICE_IP)";;
    unknown) [ $FORCE = 1 ] || die "could not check whether another server uses $SERVICE_IP (arping failed on $LANIF). Fix LANIF, or --force after making sure the old primary is off."
             log "WARNING: --force without a check who uses $SERVICE_IP";;
  esac
  if [ -n "$alive" ]; then
    [ $FORCE = 1 ] || die "old primary still answers on:$alive. Power it off (or use --planned). --force overrides (split-brain risk)."
    log "WARNING: --force with old primary answering on:$alive"
  fi
  log "old primary not answering - emergency takeover"
fi
# is there a complete copy of the data and of the export? These run in a dry run too.
for ds in $ALL_DS; do
  zfs list -H $POOL/$ds >/dev/null 2>&1 || die "$POOL/$ds missing - was this server ever seeded?"
  for c in $(zfs list -H -o name -r $POOL/$ds); do   # children too: a seed can break off between them
    [ -n "$(newest_repl "$c")" ] || die "$c has no complete copy (no repl- snapshot) - seed it again, or destroy it here if it is a leftover"
  done
  s=$(newest_repl $POOL/$ds)   # an interrupted seed leaves a dataset without one: never start apps on that. Proven: tests/dr-safety.sh
  [ -n "$s" ] || die "$POOL/$ds has no complete copy (no repl- snapshot) - seed it first"
  log "$ds at @$s"
done
while IFS= read -r c; do zfs list -H "$c" >/dev/null 2>&1 || log "WARNING: $c was on the old primary at the last export but is MISSING here"; done \
  < <(cat $OUT/datasets.txt 2>/dev/null)
[ -s $F/domain.cfg ] || log "no VM settings in the export (VM manager never used there?): VM settings stay as they are"
# without apps in dr.conf the image list is rightly empty; it must still be there
[ -s $F/docker.cfg ] && { [ -s $OUT/images/manifest.tsv ] || { [ -z "$APPS" ] && [ -e $OUT/images/manifest.tsv ]; }; } || die "no config/image export in $OUT"
[ -s $OUT/networks.tsv ] || log "WARNING: no networks.tsv export - external Docker networks will not be recreated"
zfs list $POOL/system >/dev/null 2>&1 || die "$POOL/system missing (docker.img/libvirt.img live there)"
[ -z "$PROMOTE_HOOK" ] || root_file "$PROMOTE_HOOK" || die "PROMOTE_HOOK $PROMOTE_HOOK must be a regular file that only root can change (folder too)"
[ $DRY = 1 ] && { log "dry-run: all checks passed"; exit 0; }

if [ $MODE = planned ]; then
  log "demoting peer $PEER (stops its apps, final sync, releases $SERVICE_IP) ..."
  peer "$SB/demote.sh" || die "peer demote failed. This server was not changed, but the old primary's apps may be stopped: look at $LOGDIR/standby-promote.log there and see 'After a failed promote or demote' in the DR setup guide"
fi

# ---- 2. data: last fully received snapshot, made writable
# a half-received stream blocks the dataset; the last complete snapshot is what counts
for n in $(zfs get -H -o name,value -r receive_resume_token $POOL | awk '$2!="-"{print $1}'); do zfs recv -A "$n" && log "discarded partial receive on $n"; done
for ds in $ALL_DS; do
  zfs set readonly=off $POOL/$ds
  # children take the setting from their parent again
  zfs list -H -o name -r $POOL/$ds | tail -n +2 | while read c; do zfs inherit readonly "$c"; done
done
zfs mount -a; log "datasets writable"

# ---- 3. config from the old primary (never network/ident/disk/keys/ssh)
BK=$HL/pre-promote-$TS; mkdir -p $BK/shares
cp -a /boot/config/docker.cfg /boot/config/domain.cfg /boot/config/go $BK/ 2>/dev/null
cp -a /boot/config/shares/. $BK/shares/ 2>/dev/null
cp $F/docker.cfg /boot/config/docker.cfg || die "could not write the Docker settings (originals in $BK)"
# the export was made on a running primary, but never depend on that: switch the service on explicitly
set_cfg /boot/config/docker.cfg DOCKER_ENABLED yes
if [ -s $F/domain.cfg ]; then
  cp $F/domain.cfg /boot/config/domain.cfg || die "could not write the VM settings (originals in $BK)"
  set_cfg /boot/config/domain.cfg SERVICE enable
fi
# only shares this server does not have yet; its own share settings stay
cp -n $F/shares/*.cfg /boot/config/shares/ 2>/dev/null
log "config applied (originals in $BK)"

# role before address: boot-guard and the schedule must see a primary as soon as this server answers for the service IP
echo primary > $ROLE_FILE; rm -f $HL/FENCED.txt
rm -f $STATE/undo-*   # notes of the old primary about its own copies (replicate.sh)
take_service_ip && log "took service IP $SERVICE_IP" || log "WARNING: could not add $SERVICE_IP"

# ---- 4. Docker, images, apps
$EMCMD cmdStatus=Apply   # emhttp mounts docker.img + libvirt.img and starts both services (same as GUI Apply)
for _ in $(seq 1 90); do docker info >/dev/null 2>&1 && break; sleep 2; done
docker info >/dev/null 2>&1 || die "Docker did not start (check Settings > Docker)"
log "docker running"
# images come from the export, so apps start in the same version and without internet; an image with the right id is skipped
while IFS=$'\t' read ref id f; do
  [ "$(docker image inspect -f '{{.Id}}' "$ref" 2>/dev/null)" = "$id" ] && continue
  zstd -dc "$OUT/images/$f" | docker load -q >/dev/null && log "loaded $ref" || log "load $ref FAILED (compose will try to pull)"
done < $OUT/images/manifest.tsv
# external networks with the old primary's exact subnet (apps with fixed container IPs depend on it)
while IFS=$'\t' read n sub gw; do
  [ -n "$n" ] || continue
  cur=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$n" 2>/dev/null)
  if [ -n "$cur" ] && [ "$cur" != "$sub" ]; then log "network $n has $cur, recreating as $sub"; docker network rm "$n" >/dev/null; cur=""; fi
  [ -z "$cur" ] && { docker network create --subnet "$sub" --gateway "$gw" "$n" >/dev/null && log "created network $n $sub" || log "network $n FAILED"; }
done < $OUT/networks.tsv
# apps in APPS order; no -f, so each app's compose.override.yaml is loaded too
started=0; failed=""
for app in $(apps_order); do
  d=$PROJECTS/$app; f=$(compose_file "$d") || { log "$app: no compose file, skipped"; continue; }
  (cd "$d" && docker compose up -d --no-recreate </dev/null >/dev/null 2>&1) && started=$((started+1)) || failed="$failed $app"
done
log "apps started: $started${failed:+, FAILED:$failed}"
# checked again right before it runs as root. Proven for root_file: tests/dr-safety.sh part 3
[ -n "$PROMOTE_HOOK" ] && root_file "$PROMOTE_HOOK" && { bash "$PROMOTE_HOOK" && log "PROMOTE_HOOK $PROMOTE_HOOK done" || log "PROMOTE_HOOK $PROMOTE_HOOK FAILED"; }
log "$(docker ps -q | wc -l) containers running"

# ---- 5. VMs
for _ in $(seq 1 60); do virsh list >/dev/null 2>&1 && break; sleep 2; done
if virsh list >/dev/null 2>&1; then
  # VM firmware settings first (never over existing ones), then the definitions, then start the ones that had autostart
  mkdir -p /etc/libvirt/qemu/nvram && cp -an $OUT/vm/nvram/. /etc/libvirt/qemu/nvram/
  for x in $OUT/vm/*.xml; do [ -s "$x" ] && virsh define "$x" >/dev/null && log "defined $(basename "$x" .xml)"; done
  while IFS= read -r vm; do [ -n "$vm" ] || continue; virsh autostart "$vm" </dev/null >/dev/null; virsh start "$vm" </dev/null >/dev/null && log "started VM $vm"; done < $OUT/vm/autostart.txt
else
  log "WARNING: libvirt did not start - start VMs from the GUI"
fi

/usr/local/sbin/update_cron 2>/dev/null
# ---- 6. report
note "$(hostname) is now PRIMARY" "Promoted ($MODE) $(date '+%F %T'); serving $SERVICE_IP" alert
[ -z "$failed" ] || log "WARNING: these apps did not start:$failed"
log "=== PROMOTE $(hostname) done. Check your apps, VMs and anything that uses $SERVICE_IP."
[ $MODE = emergency ] && log "When the old primary is repaired it will fence itself at boot (Docker/VMs off). See the Failback section of the DR setup guide."
cat $LOG >> $LOGDIR/standby-promote.log 2>/dev/null
exit 0
