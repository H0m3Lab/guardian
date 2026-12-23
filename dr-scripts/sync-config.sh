#!/bin/bash
# Export what ZFS replication doesn't cover, into backups/standby/ (which replicates):
#   flash/   docker.cfg, domain.cfg and shares/*.cfg from /boot/config: what promote.sh and the drill read, nothing
#            else (never keys, credentials, the go file or plugin settings). Proven: tests/dr-safety.sh
#   vm/      libvirt XMLs (they can hold VM console passwords), autostart list, OVMF nvram files
#   images/  docker save of every image the compose apps use (only re-saved when the image ID changes)
#   datasets.txt  every replicated dataset that has a copy to send (promote.sh warns when one is missing)
#   info.txt Unraid version + plugin list
# Hourly from cron; run by hand after a deploy to push a new image right away.
# --wait: wait for a running export and fail if it does not end (demote.sh needs a fresh export, not a skipped one).
. "$(cd "$(dirname "$0")" && pwd)/standby-lib.sh"
#
# Log: $LOGDIR/standby-sync.log. Success writes the time to $STATE/sync-ok, which standby-check.sh reads. Exit 1 = some
# part failed (ERR); the other parts are still exported.
# --- Only one export at a time, only on the primary ---------------------------------------------------------------------
[ "$(role)" = primary ] || exit 0
mkdir -p $LOGDIR; LOG=$LOGDIR/standby-sync.log; rotate_log $LOG
exec 9>/var/run/standby-sync.lock
if [ "$1" = --wait ]; then flock -w 3600 9 || { log "another export did not finish" >>$LOG; exit 1; }; else flock -n 9 || exit 0; fi
[ -t 1 ] && exec > >(tee -a $LOG) 2>&1 || exec >>$LOG 2>&1
umask 077   # exports are for root only (VM definitions can hold console passwords)
mkdir -p $OUT/flash $OUT/vm/nvram $OUT/images $STATE
ERR=0

# flash
chmod 700 $OUT $OUT/flash
# only the listed files are copied, and anything else already in the export is deleted
rsync -a --delete --delete-excluded --include=/docker.cfg --include=/domain.cfg --include=/shares/ \
  --include='/shares/*.cfg' --exclude='*' "$FLASH/" $OUT/flash/ || { log "flash rsync FAILED"; ERR=1; }

# VMs
if virsh list --all >/dev/null 2>&1; then
  # into a new folder first: a VM that cannot be read keeps its last good file and makes this export count as failed
  rm -rf $OUT/vm/new; mkdir -p $OUT/vm/new
  while IFS= read -r d; do
    if virsh dumpxml --inactive --security-info "$d" </dev/null > "$OUT/vm/new/$d.xml" && [ -s "$OUT/vm/new/$d.xml" ]; then continue; fi
    log "VM $d: export FAILED"; ERR=1; rm -f "$OUT/vm/new/$d.xml"
    [ -f "$OUT/vm/$d.xml" ] && cp -p "$OUT/vm/$d.xml" $OUT/vm/new/
  done < <(vm_names --all)
  rm -f $OUT/vm/*.xml; find $OUT/vm/new -name '*.xml' -exec mv {} $OUT/vm/ \;; rm -rf $OUT/vm/new
  # which VMs promote.sh starts, and their firmware settings
  virsh list --all --autostart --name | sed '/^$/d' > $OUT/vm/autostart.txt
  rsync -a --delete /etc/libvirt/qemu/nvram/ $OUT/vm/nvram/
elif grep -qs '^SERVICE="\?disable' "$FLASH/domain.cfg" || [ ! -e "$FLASH/domain.cfg" ]; then
  # switched off (or never used) on this server: nothing to export, and no VM for promote.sh to start
  log "VM manager is off here, no VMs to export"; : > $OUT/vm/autostart.txt
else
  log "libvirt not running, VM export skipped"; ERR=1
fi

# images
if docker info >/dev/null 2>&1; then
  # manifest: image name, image id, file name. Built as .new and swapped in at the end, so readers never see half of it.
  M=$OUT/images/manifest.tsv; : > $M.new; rm -f $M.failed
  for app in $(apps_order); do
    d=$PROJECTS/$app
    [ -d "$d" ] || continue
    (cd "$d" && docker compose config --images 2>/dev/null)
  done | sort -u | while read ref; do
    id=$(docker image inspect -f '{{.Id}}' "$ref" 2>/dev/null) || { log "image $ref not present locally"; continue; }
    # the image id is part of the file name: a new image gets a new file, an unchanged one is not saved again.
    # A long image name is cut (never the id) and gets a short hash of the whole name, so two of them never share a file.
    # Proven: tests/dr-safety.sh "a new image with a very long name"
    r=$(echo "$ref" | tr '/:' '__'); [ ${#r} -le 55 ] || r="${r:0:42}_$(echo "$ref" | sha256sum | cut -c1-12)"
    f="${r}_${id#sha256:}"; f="${f:0:120}.tar.zst"
    if [ ! -s "$OUT/images/$f" ]; then
      # save under .partial first: a broken save must not look like a finished file
      if docker save "$ref" | zstd -T0 -3 -q > "$OUT/images/$f.partial"; then
        mv "$OUT/images/$f.partial" "$OUT/images/$f"; log "saved $ref"
      else rm -f "$OUT/images/$f.partial"; log "save $ref FAILED"; touch $M.failed; continue; fi
    fi
    printf '%s\t%s\t%s\n' "$ref" "$id" "$f" >> $M.new
  done
  mv $M.new $M; [ -e $M.failed ] && { ERR=1; rm -f $M.failed; }
  # delete saved images that no app uses any more
  for f in $OUT/images/*.tar.zst; do
    [ -e "$f" ] || continue
    grep -q "$(basename "$f")\$" $M || { rm -f "$f"; log "removed old $(basename "$f")"; }
  done
else
  log "docker not running, image export skipped"; ERR=1
fi

# external docker networks (compose "external: true"), with subnet/gateway: fixed container IPs depend on them
if docker info >/dev/null 2>&1; then
  for n in $(docker network ls --filter driver=bridge --format '{{.Name}}' | grep -v '^bridge$'); do
    [ -n "$(docker network inspect -f '{{index .Labels "com.docker.compose.project"}}' $n)" ] && continue   # compose-made: recreated by compose
    printf '%s\t%s\n' "$n" "$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}	{{.Gateway}}{{end}}' $n)"
  done > $OUT/networks.tsv
fi

# list of datasets with a copy to send, and a short description of this export
for r in $ALL_DS; do for c in $(zfs list -H -o name -r $POOL/$r 2>/dev/null); do [ -n "$(newest_repl "$c")" ] && echo "$c"; done; done > $OUT/datasets.txt
{ echo "exported=$(date '+%F %T')"; echo "host=$(hostname)"; cat /etc/unraid-version
  echo "plugins=$(cd /boot/config/plugins && ls *.plg | tr '\n' ' ')"; } > $OUT/info.txt
# only a complete export counts as a success
[ $ERR = 0 ] && date +%s > $STATE/sync-ok
exit $ERR
