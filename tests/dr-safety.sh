#!/bin/bash
# Proves four safety claims of the DR scripts with fake commands (no Unraid, no ZFS):
#  1. an answer from the other server that hides a command (in a place where a number is expected) is never run;
#  2. the config export holds only the files promote.sh needs: no passwords, keys, credentials or plugin settings.
#  3. PROMOTE_HOOK must be a file only root can change.
#  4. whole scripts with fake zfs/virsh/docker: nothing of the user's is destroyed, no VM or failed step is overlooked.
# Parts 3 and 4 need root and write under /mnt/pool1: for CI or a throwaway container, never an Unraid server. usage: bash tests/dr-safety.sh   (needs rsync)
set -u
[ ! -e /etc/unraid-version ] && [ ! -e /boot/config ] || { echo "do not run this on an Unraid server"; exit 1; }
# --- Set-up: temp folders for the settings and the flash, valid dr.conf --------------------------------------------------
D=$(cd "$(dirname "$0")/../dr-scripts" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/hl" "$T/flash"
FAILS=0; ok() { echo "PASS  $*"; }; fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
command -v rsync >/dev/null || { echo "rsync is needed for this test"; exit 1; }
export PATH="$T/bin:$PATH" GUARDIAN_DR_DIR="$T/hl" GUARDIAN_FLASH_DIR="$T/flash"
echo 198.18.0.12 > "$T/hl/peer"; echo primary > "$T/hl/role"
printf 'POOL="pool1"\nFREQ_DS="appdata backups"\nSERVICE_IP="198.18.0.10"\nLANIF="br0"\n' > "$T/hl/dr.conf"

# --- 1. hostile answers ---------------------------------------------------------------------------------------------
# the real functions are used: everything up to the role switch, then age_of on a hostile "creation" value
printf '#!/bin/sh\necho "x[\\$(touch %s/pwned)]"\n' "$T" > "$T/bin/ssh"; chmod +x "$T/bin/ssh"
[ "$("$T/bin/ssh")" = "x[\$(touch $T/pwned)]" ] || fail "test set-up: hostile answer"
r=$(bash -c '. "$1/standby-lib.sh"; now=$(date +%s); eval "$(sed -n "/^age_of()/,/^  is_num/p" "$1/standby-check.sh")"; age_of pool1/appdata@x peer' _ "$D" 2>&1)
[ "$r" = 999999999 ] && [ ! -e "$T/pwned" ] && ok "hostile snapshot time from the peer is not run (counts as stale)" || fail "hostile snapshot time: '$r' $(ls "$T/pwned" 2>/dev/null)"
r=$(bash -c '. "$1/standby-lib.sh"; is_num "$2" && echo yes || echo no' _ "$D" "x[\$(touch $T/pwned)]")
[ "$r" = no ] && [ ! -e "$T/pwned" ] && ok "is_num refuses it" || fail "is_num"
# every $(( )) on a value from a file or the peer must have been checked first
grep -q 'sync-ok 2>/dev/null); is_num "$s" || s=0' "$D/standby-check.sh" && ok "sync-ok is checked" || fail "sync-ok not checked"

# --- 2. what the config export copies ---------------------------------------------------------------------------------
F=$T/flash; mkdir -p "$F/shares" "$F/ssh/root" "$F/plugins/guardian/peer" "$F/wireguard" "$T/out"
for f in docker.cfg domain.cfg shares/appdata.cfg; do echo keep > "$F/$f"; done
for f in go shadow passwd smbpasswd Pro.key ssh/ssh_host_ed25519_key ssh/root/authorized_keys plugins/guardian/bmc.cred \
         plugins/guardian/peer/id_ed25519 plugins/x.plg wireguard/wg0.conf shares/notes.txt; do echo SECRET > "$F/$f"; done
mkdir -p "$T/out/flash/ssh"; echo OLD-SECRET > "$T/out/flash/ssh/ssh_host_ed25519_key"   # left by an earlier export
cmd=$(sed -n '/^rsync -a --delete/,/"\$FLASH\/"/p' "$D/sync-config.sh" | sed 's/ ||.*//')
OUT=$T/out FLASH=$F bash -c "$cmd" || fail "export command failed"
got=$(cd "$T/out/flash" && find . -type f | sort | tr '\n' ' ')
[ "$got" = "./docker.cfg ./domain.cfg ./shares/appdata.cfg " ] && ok "export holds only docker.cfg, domain.cfg, shares/*.cfg (older leftovers removed)" || fail "export holds: $got"

# --- 3. PROMOTE_HOOK ----------------------------------------------------------------------------------------------------
if [ "$(id -u)" = 0 ]; then
  mkdir -m 755 "$T/hook"; echo true > "$T/hook/h.sh"; chmod 755 "$T/hook/h.sh"
  t() { bash -c '. "$1/standby-lib.sh"; root_file "$2" && echo yes || echo no' _ "$D" "$1"; }
  [ "$(t "$T/hook/h.sh")" = yes ] && ok "hook only root can change: accepted" || fail "good hook refused"
  chmod 775 "$T/hook/h.sh"; [ "$(t "$T/hook/h.sh")" = no ] && ok "group-writable hook refused" || fail "writable hook accepted"
  chmod 755 "$T/hook/h.sh"; chmod 777 "$T/hook"; [ "$(t "$T/hook/h.sh")" = no ] && ok "hook in a writable folder refused" || fail "writable folder accepted"
  chmod 755 "$T/hook"; ln -s "$T/hook/h.sh" "$T/hook/l.sh"; [ "$(t "$T/hook/l.sh")" = no ] && ok "linked hook refused" || fail "link accepted"
else echo "SKIP  PROMOTE_HOOK checks need root"; fi
# --- 4. whole scripts ---------------------------------------------------------------------------------------------------
if [ "$(id -u)" = 0 ] && [ ! -e /mnt/pool1 ]; then
  trap 'rm -rf "$T" /mnt/pool1' EXIT
  B=$T/bin; C=$T/calls; mkdir -p /mnt/pool1/backups "$T/ds"
  # fake <command> <body>: a stand-in on PATH; the zfs and virsh ones also log every call in $C
  fake() { printf '#!/bin/bash\n%s\n' "$2" > "$B/$1"; chmod +x "$B/$1"; }
  for c in sleep ip sysctl arping ping mbuffer pgrep qemu-img numfmt; do fake $c 'exit 1'; done
  fake arping "exit \$(cat $T/arping 2>/dev/null || echo 0)"
  # zfs: a dataset exists when $T/ds/<name with _> exists; the file may hold "mark" (drill) and "snap" (finished copy)
  fake zfs "echo \"zfs \$*\" >> $C; l=\${@: -1}; f=$T/ds/\${l//\//_}
case \"\$*\" in
  *'-t snapshot'*) grep -qs snap \$f && echo \"\$l@repl-1\"; exit 0;;
  list*' -r '*) (cd $T/ds && ls -d \${l//\//_} \${l//\//_}_* 2>/dev/null | tr _ /); exit 0;;
  list*) [ -e \$f ]; exit;;
  *guardian:drill\ *) grep -qs mark \$f && echo 1; exit 0;;
esac; exit 0"
  fake ssh "case \"\$*\" in *'cat '*) cat $T/peer-role;; *zfs*) shift \$((\$#-1)); bash -c \"\$1\";; *) exit 1;; esac"
  # docker: off unless $T/docker-on exists; $T/containers = names that keep running after "docker stop"
  fake docker "[ -e $T/docker-on ] || exit 1; echo \"docker \$*\" >> $C; case \$1 in ps) cat $T/containers;; esac; exit 0"
  fake virsh "echo \"virsh|\$1|\${@: -1}\" >> $C
case \$1 in list) [ -e $T/vms-off ] || cat $T/vms;; dumpxml) [ \"\${@: -1}\" = Broken ] && exit 1; echo '<domain/>';; destroy) [ -e $T/vm-stuck ] || touch $T/vms-off;; esac; exit 0"
  # run <script> [options]: sets $out (its output) and $rc (its exit code); role <this server> <peer>: sets both roles
  run() { : > "$C"; out=$(bash "$D/$1" "${@:2}" 2>&1); rc=$?; }
  role() { echo "$1" > "$T/hl/role"; echo "$2" > "$T/peer-role"; }
  O=/mnt/pool1/backups/standby

  # the drill: only its own clone dataset may be destroyed
  role standby primary; touch "$T/ds/pool1_verify"
  run standby-verify.sh
  [ $rc != 0 ] && ! grep -q "zfs destroy" "$C" && ok "drill leaves a dataset named verify that is not its own" || fail "drill and foreign verify dataset: rc=$rc $(grep destroy "$C")"
  mkdir -p /boot/config && touch /boot/config/docker.cfg && mkdir -p $O/flash && touch $O/flash/docker.cfg
  echo mark > "$T/ds/pool1_verify"; run standby-verify.sh
  grep -q "zfs destroy -r pool1/verify" "$C" && ok "drill removes its own leftover" || fail "own leftover kept"
  # two apps whose database service has the same name; the first database never gets ready
  cp "$T/hl/dr.conf" "$T/conf.keep"; echo 'APPS="app1 app2"' >> "$T/hl/dr.conf"; cp "$B/docker" "$T/docker.keep"
  mkdir -p /mnt/pool1/projects/app1 /mnt/pool1/projects/app2 $O/images "$T/ctr"; touch /mnt/pool1/projects/app{1,2}/compose.yaml $O/images/manifest.tsv
  echo mark > "$T/ds/pool1_verify"; rm -rf "$T/ds/pool1_appdata"
  fake jq "case \"\$*\" in *to_entries*select*test*postgres*) echo db;; *'.image'*) echo postgres:16;; *volumes*) printf '/mnt/pool1/appdata/x\\t/data\\n';; esac"
  fake docker "case \$1 in run) n=\$4; [ -e $T/ctr/\$n ] && { echo 'name already in use' >&2; exit 1; }; echo drill > $T/ctr/\$n; echo \"docker run \$n\" >> $C;;
  ps) [[ \"\$*\" == *'label=guardian.drill=1'* ]] || exit 0; case \"\$*\" in *'name=^verify-db\$'*) cd $T/ctr; grep -sl drill verify-db;; esac;;
  rm) rm -f $T/ctr/\${@: -1}; echo \"docker rm \${@: -1}\" >> $C;; exec) exit 1;; esac; exit 0"
  run standby-verify.sh
  [ "$(grep -c "docker run verify-db" "$C")" = 2 ] && [ "$(grep -c "db: Postgres did not become ready" <<< "$out")" = 2 ] && ! grep -q "would not start" <<< "$out" \
    && ok "drill: a database that never got ready does not block the next app" || fail "same service name twice: $(grep 'db' <<< "$out")"
  echo mine > "$T/ctr/verify-db"; echo mark > "$T/ds/pool1_verify"; run standby-verify.sh
  ! grep -q "docker rm" "$C" && [ "$(cat "$T/ctr/verify-db")" = mine ] && grep -q "db: container would not start" <<< "$out" \
    && ok "drill: a container of yours with that name is never removed" || fail "foreign container verify-db: $(grep 'docker r' "$C")"
  mv "$T/docker.keep" "$B/docker"; mv "$T/conf.keep" "$T/hl/dr.conf"; rm -rf "$B/jq" /mnt/pool1/projects $O/images
  rm -rf /boot/config "$T/ds/pool1_verify"

  # the config export: VM names with spaces, a VM that cannot be read
  role primary standby; printf 'Win 10\nBroken\n' > "$T/vms"; mkdir -p $O/vm; echo last-good > $O/vm/Broken.xml; echo x > $O/vm/Gone.xml
  mkdir -p /etc/libvirt/qemu/nvram; run sync-config.sh
  [ -s "$O/vm/Win 10.xml" ] && [ ! -e $O/vm/Win.xml ] && ok "VM name with a space exported" || fail "VM export: $(ls $O/vm)"
  [ $rc != 0 ] && [ "$(cat $O/vm/Broken.xml)" = last-good ] && [ ! -e $O/vm/Gone.xml ] && [ ! -e $O/state/sync-ok ] && ok "failed VM export: last good copy kept, export counts as failed" || fail "failed VM export overlooked: rc=$rc $(ls $O/vm)"

  # a server that does not use VMs exports no VMs, and that is no failure (demote and a planned promote need the export)
  cp "$B/virsh" "$T/virsh.keep"; fake virsh 'exit 1'; : > "$T/containers"; touch "$T/docker-on"
  mkdir -p "$T/flash"; echo 'SERVICE="disable"' > "$T/flash/domain.cfg"; GUARDIAN_FLASH_DIR=$T/flash run sync-config.sh
  [ $rc = 0 ] && [ -e $O/state/sync-ok ] && [ -e $O/vm/autostart.txt ] && [ ! -s $O/vm/autostart.txt ] && ok "VM manager switched off: the export is complete" || fail "VM-less export: rc=$rc $(tail -3 /mnt/pool1/backups/logs/standby-sync.log)"
  rm -f $O/state/sync-ok; echo 'SERVICE="enable"' > "$T/flash/domain.cfg"; GUARDIAN_FLASH_DIR=$T/flash run sync-config.sh
  [ $rc != 0 ] && [ ! -e $O/state/sync-ok ] && ok "VM manager on but not answering: still a failure" || fail "dead libvirt overlooked"
  rm -f "$T/docker-on"; mv "$T/virsh.keep" "$B/virsh"; rm -f "$T/flash/domain.cfg"

  # the image export: with a very long image name the id must still be in the file name, or a new image keeps the old file
  cp "$T/hl/dr.conf" "$T/conf.keep"; echo 'APPS="app1"' >> "$T/hl/dr.conf"; mkdir -p /mnt/pool1/projects/app1; cp "$B/docker" "$T/docker.keep"; fake zstd cat
  long=registry.example.org/$(printf 'a%.0s' $(seq 1 110)); printf '%s\n' "$long:1" "$long:2" short:1 > "$T/refs"
  fake docker "case \"\$1 \$2\" in 'compose config') cat $T/refs;; 'image inspect') cat $T/image-id;; save*) echo \"\$2 \$(cat $T/image-id)\";; esac; exit 0"
  files() { cut -f3 $O/images/manifest.tsv | sort | tr '\n' ' '; }
  echo "sha256:$(printf '1%.0s' $(seq 1 64))" > "$T/image-id"; run sync-config.sh; a=$(files)
  echo "sha256:$(printf '2%.0s' $(seq 1 64))" > "$T/image-id"; run sync-config.sh; b=$(files)
  [ "$(wc -w <<< "$a")" = 3 ] && [ "$(tr ' ' '\n' <<< "$a$b" | sed '/^$/d' | sort -u | wc -l)" = 6 ] && ok "a new image with a very long name gets a new file" || fail "image files: $a/ $b"
  [ -z "$(tr ' ' '\n' <<< "$b" | awk 'length > 128')" ] && [[ $b == *"short_1_$(printf '2%.0s' $(seq 1 64)).tar.zst"* ]] && ok "short image names keep the file name they had" || fail "image file names: $b"
  mv "$T/docker.keep" "$B/docker"; mv "$T/conf.keep" "$T/hl/dr.conf"; rm -rf "$B/zstd" /mnt/pool1/projects

  # the daily check: no answer about the web port is a problem, not "ok"
  run standby-check.sh; L=/mnt/pool1/backups/logs/standby-check.log
  grep -q "PROBLEM: peer GUI is on port 80, or" $L && ! grep -q "ok: peer GUI port" $L && ok "daily check: an unreadable web port is not ok" || fail "web port: $(grep GUI $L)"

  # demote: stops nothing when it cannot finish, and never goes on while a VM still runs
  run demote.sh
  [ $rc != 0 ] && [ "$(cat "$T/hl/role")" = primary ] && grep -q "config export FAILED" <<< "$out" && ! grep -q "virsh|shutdown" "$C" && ok "demote with a broken config export stops nothing" || fail "demote went on: rc=$rc"
  rm -f "$T/vms-off"; touch "$T/vm-stuck"; run demote.sh --no-final-sync
  grep -q 'virsh|shutdown|Win 10' "$C" && grep -q 'virsh|destroy|Win 10' "$C" && ok "demote shuts down a VM with a space in its name" || fail "demote: VM not stopped"
  [ $rc != 0 ] && [ "$(cat "$T/hl/role")" = primary ] && ok "demote stops while a VM keeps running" || fail "demote with a running VM: rc=$rc"
  rm -f "$T/vm-stuck"; touch "$T/vms-off" "$T/docker-on"; echo stubborn > "$T/containers"; run demote.sh --no-final-sync
  [ $rc != 0 ] && [ "$(cat "$T/hl/role")" = primary ] && grep -q "still running: stubborn" <<< "$out" && ok "demote stops while a container keeps running" || fail "demote with a running container: rc=$rc $out"
  # it becomes the standby, and says what did not work instead of logging it as done
  : > "$T/containers"; mkdir -p /boot/config; touch /boot/config/docker.cfg /boot/config/domain.cfg; cp "$B/zfs" "$T/zfs.keep"; cp "$B/pgrep" "$T/pgrep.keep"
  fake pgrep 'exit 0'; fake zfs 'case "$1" in set) exit 1;; esac; exit 0'; run demote.sh --no-final-sync
  [ "$(cat "$T/hl/role")" = standby ] && grep -q "WARNING: Docker or the VM manager still runs" <<< "$out" && grep -q "WARNING: .*read-only" <<< "$out" \
    && ! grep -q "stopped and disabled\|datasets read-only" <<< "$out" && ok "demote names every step that did not work" || fail "demote hides failed steps: $out"
  mv "$T/zfs.keep" "$B/zfs"; mv "$T/pgrep.keep" "$B/pgrep"; rm -rf /boot/config "$T/docker-on"
  role primary fenced; run demote.sh
  [ $rc != 0 ] && ! grep -q "virsh|shutdown" "$C" && ok "demote without a standby stops nothing" || fail "demote stopped things first"

  # replication: "skipped" is fine for the schedule, not for demote.sh
  role primary standby; fake flock 'exit 1'
  run replicate.sh frequent --wait; [ $rc != 0 ] && ok "a final replication that could not start counts as failed" || fail "skipped replication reported as done"
  run replicate.sh frequent; [ $rc = 0 ] && ok "a scheduled one is just skipped" || fail "scheduled run: rc=$rc"
  rm "$B/flock"

  # replication: a copy that broke off is taken back on both sides, and nothing else is ever destroyed.
  # $T/peer-has = the snapshot of the broken try as both sides show it; $T/recv-fails, $T/gone = the peer breaks off / is gone
  cp "$B/zfs" "$T/zfs.keep"; cp "$B/ssh" "$T/ssh.keep"; cp "$B/mbuffer" "$T/mbuffer.keep"; fake mbuffer 'cat >/dev/null'
  fake zfs "echo \"zfs \$*\" >> $C; l=\${@: -1}
case \"\$*\" in
  *'-t snapshot'*' -r '*) echo \"\$l@repl-1\"; [ -e $T/peer-has ] && echo \"\$l@\$(cat $T/peer-has)\";;
  *'-t snapshot'*) echo \"\$l@repl-1\";;
  recv*) [ -e $T/recv-fails ] && { touch $T/gone; exit 1; };;
esac; exit 0"
  fake ssh "case \"\$*\" in *'cat '*) cat $T/peer-role;; *) [ -e $T/gone ] && [[ \"\$*\" != *'-o name pool1/'* || \"\$*\" == *'-t snapshot'* ]] && exit 255; while [[ \$1 != root@* ]]; do shift; done; shift; bash -c \"\$*\";; esac"
  role primary standby; mkdir -p $O/state; rm -f $O/state/undo-*
  run replicate.sh frequent
  [ $rc = 0 ] && ! grep -q "zfs destroy" "$C" && ! ls $O/state/undo-* >/dev/null 2>&1 && ok "replication: a good run leaves no note" || fail "good run: rc=$rc $(tail -3 /mnt/pool1/backups/logs/standby-replicate.log)"
  touch "$T/recv-fails"; run replicate.sh frequent
  n=$O/state/undo-appdata; s=$(cut -d' ' -f1 $n 2>/dev/null)
  [ $rc != 0 ] && [[ $s == repl-20* ]] && ! grep -q "zfs destroy" "$C" && ok "replication: standby gone, so nothing is removed and the note stays" || fail "broken copy: rc=$rc note=$(cat $n) $(grep destroy "$C")"
  rm "$T/recv-fails" "$T/gone"; rm -f $O/state/undo-backups; echo "$s" > "$T/peer-has"; run replicate.sh frequent
  [ $rc = 0 ] && [ "$(grep -c 'zfs destroy' "$C")" = 2 ] && [ "$(grep -c "^zfs destroy -r pool1/appdata@$s\$" "$C")" = 2 ] && [ ! -e $n ] \
    && ok "replication: the next run takes exactly that snapshot back on both sides" || fail "undo: rc=$rc $(grep destroy "$C")"
  rm "$T/peer-has"
  for bad in "repl-20260101-000000 another-server" "repl-1 $(hostname)" "repl-20260101-000000;reboot $(hostname)" "-r $(hostname)"; do
    echo "$bad" > $n; run replicate.sh frequent
    [ $rc = 0 ] && ! grep -q "zfs destroy" "$C" && [ ! -e $n ] && ok "replication: the note '$bad' destroys nothing" || fail "note '$bad': rc=$rc $(grep destroy "$C")"
  done
  mv "$T/zfs.keep" "$B/zfs"; mv "$T/ssh.keep" "$B/ssh"; mv "$T/mbuffer.keep" "$B/mbuffer"

  # promote: only on complete copies, and only when the service IP can be checked
  role standby primary; for d in appdata backups system; do echo snap > "$T/ds/pool1_$d"; done
  mkdir -p $O/images; for f in $O/flash/docker.cfg $O/flash/domain.cfg $O/images/manifest.tsv; do echo x > $f; done
  run promote.sh --emergency --dry-run; [ $rc = 0 ] && ok "emergency dry run passes on a complete copy" || fail "dry run: $out"
  : > "$T/ds/pool1_appdata"; run promote.sh --emergency --dry-run
  [ $rc != 0 ] && grep -q "no complete copy" <<< "$out" && ok "promote refuses a half-received dataset" || fail "half-received: rc=$rc"
  echo snap > "$T/ds/pool1_appdata"; : > "$T/ds/pool1_appdata_app1"; run promote.sh --emergency --dry-run
  [ $rc != 0 ] && grep -q "pool1/appdata/app1 has no complete copy" <<< "$out" && ok "promote refuses a half-received child dataset" || fail "half-received child: rc=$rc"
  rm "$T/ds/pool1_appdata_app1"; printf 'pool1/appdata\npool1/appdata/app2\n' > $O/datasets.txt; run promote.sh --emergency --dry-run
  grep -q "app2 was on the old primary.*MISSING" <<< "$out" && ok "promote names a dataset that never arrived" || fail "missing child not named"
  rm $O/flash/domain.cfg; run promote.sh --emergency --dry-run; [ $rc = 0 ] && ok "a server without VM settings can still be promoted" || fail "no domain.cfg: $out"
  echo 2 > "$T/arping"; run promote.sh --emergency --dry-run
  [ $rc != 0 ] && grep -q "could not check" <<< "$out" && ok "promote refuses when the service IP cannot be checked" || fail "arping broken: rc=$rc"

  # seed: an incomplete copy on the peer is reported, never skipped or destroyed
  role primary standby; : > "$T/ds/pool1_appdata"; run seed.sh
  [ $rc != 0 ] && grep -q "appdata FAILED" <<< "$out" && ! grep -q "zfs snapshot\|zfs destroy" "$C" && ok "seed reports a half-received dataset and touches nothing" || fail "seed: rc=$rc"
  # one dataset whose child exists here with a copy but not on the peer
  echo snap > "$T/ds/pool1_appdata"; echo snap > "$T/ds/pool1_appdata_app1"
  fake ssh "case \"\$*\" in *'cat '*) cat $T/peer-role;; *app1*) exit 1;; *zfs*) shift \$((\$#-1)); bash -c \"\$1\";; *) exit 1;; esac"
  run seed.sh; [ $rc != 0 ] && grep -q "incomplete on the peer: pool1/appdata/app1" <<< "$out" && ok "seed reports a child dataset that never arrived" || fail "seed child: rc=$rc $out"
else echo "SKIP  whole-script checks need root and no /mnt/pool1"; fi
[ $FAILS = 0 ] && echo "all passed" || { echo "$FAILS failed"; exit 1; }
