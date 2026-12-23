#!/bin/bash
# Failover drill: run ON THE STANDBY. Proves a promote would work, without promoting.
#  - temporarily enables Docker. No app is started; containers that Docker starts by itself (autostart, restart policy)
#    are stopped at once and reported, but they run for a moment: keep none on the standby
#  - every app: compose file valid, .env present, every image present
#  - throwaway ZFS clones of the newest replicated snapshot of appdata + vms
#  - every Postgres/MariaDB opened from the clone (--network none): integrity check + table/row counts
#  - every SQLite file: PRAGMA integrity_check; NPM certificates: expiry; VMs: XML, nvram, qcow2 check
#  - removes the clones, disables Docker again
# Usage: standby-verify.sh            (report: /var/log/standby-verify.log)
. "$(cd "$(dirname "$0")" && pwd)/standby-lib.sh"
[ "$(role)" = standby ] || { echo "only runs on the standby (role here: $(role))"; exit 1; }
# --- Set-up: log, clone names, private temp folder ---------------------------------------------------------------------
LOG=/var/log/standby-verify.log; : > $LOG
exec > >(tee -a $LOG) 2>&1
V=$POOL/verify; VM=/mnt/verify
P=0; problem() { echo "  PROBLEM: $*"; P=$((P+1)); }
TMP=$(mktemp -d /tmp/standby-verify.XXXXXX) || exit 1   # private (0700): holds app settings with passwords; removed at the end
SAVED_CFG=$TMP/docker.cfg

# our own clones carry a mark: a dataset with this name that somebody else made is never destroyed. Proven: tests/dr-safety.sh
ours() { [ "$(zfs get -H -o value -s local guardian:drill $V 2>/dev/null)" = 1 ]; }
if zfs list -H $V >/dev/null 2>&1 && ! ours; then
  problem "$V exists and was not made by a drill. The drill needs that name: rename yours, or destroy it if it is a leftover of an older drill"
  rm -rf "$TMP"; exit 1
fi
strays() { # stop every running container that is not a drill database (allowed ones: STANDBY_CONTAINERS)
  local n g ok; local -a gl; read -ra gl <<< "$STANDBY_CONTAINERS"
  while IFS= read -r n; do
    ok=0; for g in "${gl[@]}"; do
      # shellcheck disable=SC2053  # the right side is a pattern on purpose
      [[ $n == $g ]] && ok=1; done
    [ $ok = 1 ] && continue
    docker stop "$n" </dev/null >/dev/null 2>&1; problem "container $n was started by Docker on the standby: stopped. Turn off its autostart, or remove it here"
  done < <(docker ps --format '{{.Names}}\t{{.Label "guardian.drill"}}' | awk -F'\t' '$2!="1"{print $1}'); }

# always runs at the end, also after an error: test databases and clones away, Docker settings back as they were
cleanup() {
  docker ps -aq --filter label=guardian.drill=1 2>/dev/null | xargs -r docker rm -f >/dev/null 2>&1
  ours && zfs destroy -r $V
  if [ -f $SAVED_CFG ]; then
    cp $SAVED_CFG /boot/config/docker.cfg; rm -f $SAVED_CFG
    $EMCMD cmdStatus=Apply
    for _ in $(seq 1 30); do pgrep -x dockerd >/dev/null || break; sleep 2; done
  fi
  rm -rf "$TMP"
  echo "cleanup: clones removed, Docker $(pgrep -x dockerd >/dev/null && echo STILL RUNNING || echo stopped), $(grep ^DOCKER_ENABLED /boot/config/docker.cfg)"
}
trap cleanup EXIT

log "=== failover drill on $(hostname)"

# ---- Docker on (temporary)
# the primary's Docker settings, as promote.sh would use them
cp /boot/config/docker.cfg $SAVED_CFG
cp $OUT/flash/docker.cfg /boot/config/docker.cfg; set_cfg /boot/config/docker.cfg DOCKER_ENABLED yes
$EMCMD cmdStatus=Apply
for _ in $(seq 1 90); do docker info >/dev/null 2>&1 && break; sleep 2; done
docker info >/dev/null 2>&1 || { problem "Docker would not start"; exit 1; }
log "Docker started (test only)"
sleep 5; strays
# load the exported images now: a broken export must show up here and not during a promote
while IFS=$'\t' read ref id f; do
  [ "$(docker image inspect -f '{{.Id}}' "$ref" 2>/dev/null)" = "$id" ] && continue
  zstd -dc "$OUT/images/$f" | docker load -q >/dev/null && log "loaded newer image $ref" || problem "image $ref failed to load"
done < $OUT/images/manifest.tsv

# ---- apps
log "--- apps"
for app in $(apps_order); do
  d=$PROJECTS/$app
  f=$(compose_file $d) || { problem "$app: no compose file"; continue; }
  grep -q '\${' $f && [ ! -f $d/.env ] && { problem "$app: uses \${VARS} but .env missing"; continue; }
  (cd $d && docker compose config -q </dev/null 2>$TMP/cc.err) || { problem "$app: compose config invalid: $(head -2 $TMP/cc.err)"; continue; }
  miss=""; for img in $(cd $d && docker compose config --images </dev/null 2>/dev/null); do
    docker image inspect "$img" >/dev/null 2>&1 || miss="$miss $img"; done
  [ -z "$miss" ] && echo "  ok $app" || problem "$app: image(s) missing:$miss"
done

# ---- clones of the newest replicated state
log "--- cloning newest snapshots"
strays   # again: slow starters
ours && zfs destroy -r $V   # left by a drill that was cut off
zfs create -o guardian:drill=1 -o mountpoint=$VM -o canmount=on $V || { problem "could not create $V"; exit 1; }
for root in appdata vms; do
  zfs list -H $POOL/$root >/dev/null 2>&1 || { [ $root = vms ] && echo "  no $POOL/vms, VM disks not checked" || problem "no $POOL/appdata: databases cannot be checked (the drill expects that name)"; continue; }
  for d in $(zfs list -H -o name -r $POOL/$root); do
    s=$(newest_repl $d); [ -n "$s" ] || { problem "$d has no repl snapshot"; continue; }
    rel=${d#$POOL/}
    zfs clone -o mountpoint=$VM/$rel -o readonly=off "$d@$s" "$V/$rel" || problem "clone $d@$s failed"
  done
done
log "appdata at @$(newest_repl $POOL/appdata), vms at @$(newest_repl $POOL/vms)"

# ---- databases (opened from the clones, no network)
log "--- databases"
for app in $(apps_order); do
  d=$PROJECTS/$app; compose_file $d >/dev/null || continue
  J=$TMP/cfg.json
  (cd $d && docker compose config --format json </dev/null 2>/dev/null) > $J || continue
  for svc in $(jq -r '.services | to_entries[] | select((.value.image // "")|test("postgres|mariadb|mysql")) | .key' $J); do
    [[ $svc =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || { problem "$app: unexpected service name"; continue; }
    img=$(jq -r --arg s "$svc" '.services[$s].image' $J)
    [[ $img =~ ^[A-Za-z0-9] ]] || { problem "$svc: unexpected image name"; continue; }
    # only the database's own settings, in a private file: never on the command line, no other options can slip in
    jq -r --arg s "$svc" '.services[$s].environment // {} | to_entries[] | select(.key|test("^(POSTGRES|PG|MYSQL|MARIADB)[A-Z_]*$"))
      | select(.value != null) | select((.value|tostring)|test("[\r\n]")|not) | "\(.key)=\(.value)"' $J > $TMP/env
    # data folders come from the clones; files under PROJECTS are mounted read-only; anything else on the host is left out
    args=(); data=0
    while IFS=$'\t' read -r src tgt; do
      [[ $src =~ ^/[^:,]*$ ]] && [[ $tgt =~ ^/[^:,]*$ ]] && [[ $src/ != */../* ]] || { echo "  $svc: mount left out: $src"; continue; }
      case $src in
        /mnt/$POOL/appdata/*) args+=(-v "$VM/appdata/${src#/mnt/$POOL/appdata/}:$tgt"); data=1;;
        "$PROJECTS"/*) args+=(-v "$src:$tgt:ro");;
        *) echo "  $svc: mount left out: $src";;
      esac
    done < <(jq -r --arg s "$svc" '.services[$s].volumes[]? | select(.type=="bind") | [.source,.target] | @tsv' $J)
    [ $data = 1 ] || { problem "$svc: data not under appdata"; continue; }
    # one that never got ready is still there: another app with the same service name must not fail on it
    # only one with the drill's own label: your own container of that name stays, and the drill then says so
    docker ps -aq --filter "name=^verify-$svc\$" --filter label=guardian.drill=1 | xargs -r docker rm -f >/dev/null 2>&1
    docker run -d --name verify-$svc --label guardian.drill=1 --network none --env-file $TMP/env "${args[@]}" "$img" >/dev/null 2>$TMP/run.err \
      || { problem "$svc: container would not start: $(head -1 $TMP/run.err)"; continue; }
    E() { docker exec verify-$svc sh -c "$1" </dev/null 2>&1; }
    case $img in
      *postgres*)
        for _ in $(seq 1 60); do E 'pg_isready -q -U "$POSTGRES_USER"' >/dev/null && break; sleep 2; done
        E 'pg_isready -q -U "$POSTGRES_USER"' >/dev/null || { problem "$svc: Postgres did not become ready: $(docker logs --tail 3 verify-$svc 2>&1 | tr '\n' ' ')"; continue; }
        r=$(E 'export PGUSER="$POSTGRES_USER" PGDATABASE="${POSTGRES_DB:-$POSTGRES_USER}";
               t=0; n=0; for tb in $(psql -Atc "select quote_ident(schemaname)||'"'"'.'"'"'||quote_ident(tablename) from pg_tables where schemaname not in ('"'"'pg_catalog'"'"','"'"'information_schema'"'"')"); do
               c=$(psql -Atc "select count(*) from $tb") || exit 1; t=$((t+c)); n=$((n+1)); done; echo "$n tables, $t rows"')
        [ $? = 0 ] && echo "  ok $svc (Postgres): $r" || problem "$svc: query failed: $r" ;;
      *)
        for _ in $(seq 1 60); do E 'export MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"; mariadb-admin -uroot ping' 2>/dev/null | grep -q alive && break; sleep 2; done
        bad=$(E 'export MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"; mariadb-check -uroot --all-databases --silent')
        r=$(E 'export MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"; mariadb -uroot -N -e "select count(*), coalesce(sum(table_rows),0) from information_schema.tables where table_schema not in (\"mysql\",\"sys\",\"performance_schema\",\"information_schema\")"' | tr '\t' ' ')
        case "$r" in [0-9]*) [ -z "$bad" ] && echo "  ok $svc (MariaDB): $(echo $r | awk '{print $1" tables, ~"$2" rows"}'), all tables check OK" \
                                       || problem "$svc: mariadb-check: $bad";;
                     *) problem "$svc: MariaDB did not open: $r $(docker logs --tail 3 verify-$svc 2>&1 | tr '\n' ' ')";; esac ;;
    esac
    docker rm -f verify-$svc >/dev/null
  done
done

# ---- SQLite files
log "--- SQLite"
n=0
# only files that really start with the SQLite header; other .db files are skipped
while read f; do
  head -c 16 "$f" 2>/dev/null | grep -q "SQLite format 3" || continue
  r=$(sqlite3 "$f" "PRAGMA integrity_check;" </dev/null 2>&1 | head -1); n=$((n+1))
  [ "$r" = ok ] && echo "  ok ${f#$VM/}" || problem "${f#$VM/}: $r"
done < <(find $VM/appdata -type f \( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \) -size +0 2>/dev/null)
echo "  $n SQLite databases checked"

# ---- certificates (Nginx Proxy Manager, only when its appdata folder exists)
log "--- certificates"
soon=""; cnt=0
if [ ! -d $VM/appdata/nginx-proxy-manager ]; then echo "  no nginx-proxy-manager appdata, certificate check skipped"; else
# shellcheck disable=SC2044  # certificate paths have no spaces (NPM layout)
for c in $(find $VM/appdata/nginx-proxy-manager -path "*live*" -name cert.pem 2>/dev/null); do
  cnt=$((cnt+1)); openssl x509 -checkend $((14*86400)) -noout -in "$c" >/dev/null || soon="$soon $(basename "$(dirname "$c")")"
done
[ $cnt -gt 0 ] && [ -z "$soon" ] && echo "  ok $cnt certificates, none expire within 14 days" || { [ $cnt = 0 ] && problem "no NPM certificates found" || problem "certificates expiring within 14 days:$soon"; }
fi

# ---- VMs
log "--- VMs"
for x in $OUT/vm/*.xml; do
  [ -e "$x" ] || continue
  vm=$(basename "$x" .xml)
  nv=$(sed -n "s#.*<nvram[^>]*>\(.*\)</nvram>.*#\1#p" "$x"); [ -z "$nv" ] || [ -f "$OUT/vm/nvram/$(basename "$nv")" ] || problem "$vm: nvram file missing"
  while IFS= read -r disk; do
    case $disk in *.iso) continue;; esac
    [ -f "$disk" ] || { problem "$vm: disk $disk missing"; continue; }
    case $disk in /mnt/$POOL/vms/*.qcow2)
      qemu-img check -q "$VM/vms/${disk#/mnt/$POOL/vms/}" >/dev/null 2>&1 && echo "  ok $vm: qcow2 check clean" || problem "$vm: qemu-img check reports errors";;
      *) echo "  ok $vm: disk present ($(du -h --apparent-size "$disk" | cut -f1))";; esac
  done < <(sed -n "s#.*<source file='\([^']*\)'.*#\1#p" "$x")
done
echo "  autostart on promote: $(tr '\n' ' ' < $OUT/vm/autostart.txt)"

strays
log "=== drill finished: $P problem(s)"
[ $P = 0 ]
