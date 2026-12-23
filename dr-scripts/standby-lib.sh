#!/bin/bash
# shellcheck disable=SC2034  # settings are used by the scripts that source this file
# Shared settings and helpers for the Guardian DR scripts (primary <-> standby pair).
# Sourced by replicate.sh, sync-config.sh, standby-check.sh, standby-verify.sh, promote.sh, demote.sh, seed.sh.
# Same file on both servers; behaviour is driven by $HL/role (primary | standby | fenced).
#
# Reads:  $HL/dr.conf (KEY=value settings, see dr.conf.example), $HL/role, $HL/peer.
# Writes: nothing by itself; the helpers below change IP addresses, Unraid service settings and ZFS when called.
# Untrusted input: dr.conf and the peer file are parsed, never executed (`source` would run any code in them).

# --- Fixed paths ----------------------------------------------------------------------------------------------------
HL=${GUARDIAN_DR_DIR:-/boot/config/guardian}   # DR settings (GUARDIAN_DR_DIR: tests only), role and peer files live on the flash (boot-guard runs before the pool)
CONF=$HL/dr.conf
FLASH=${GUARDIAN_FLASH_DIR:-/boot/config}   # GUARDIAN_FLASH_DIR: tests only
ROLE_FILE=$HL/role                  # primary | standby | fenced
CRON_FILE=/boot/config/plugins/dynamix/guardian-dr.cron   # the DR schedule (Guardian setting dr.cron_file points here)
SB=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)   # this folder: the DR scripts
NOTIFY=/usr/local/emhttp/webGui/scripts/notify
EMCMD=/usr/local/emhttp/plugins/dynamix/scripts/emcmd   # "cmdStatus=Apply" = GUI Apply: (un)mounts docker.img/libvirt.img, starts/stops services per cfg

# --- Settings: parse dr.conf, validate every value, refuse placeholders --------------------------------------------
# Stops the calling script (exit 3) before it does anything when the file is missing, a required key is empty, a value
# has the wrong shape, or an example placeholder is still there. Proven: tests/dr-conf.sh (zero zfs/ip/ssh calls).
conf_fail() { echo "$(date '+%F %T') dr.conf: $* - nothing was changed" >&2; exit 3; }
load_conf() {
  # defaults first; the empty ones are required or filled in below
  [ -f "$CONF" ] || conf_fail "$CONF missing (copy dr.conf.example and fill it in)"
  local line k v
  POOL=""; FREQ_DS=""; NIGHT_DS=""; SERVICE_IP=""; PREFIX=24; LANIF=""; SSHKEY=/root/.ssh/id_ed25519_standby
  APPS=""; PROJECTS=""; OUT=""; LOGDIR=""; STANDBY_CONTAINERS=""; SSH_CIPHER=""; PROMOTE_HOOK=""
  # read line by line: KEY="value" or KEY=value, with an optional # comment. A value with a quote, $ or ` is refused, so
  # nothing in the file can run as code. Proven: tests/dr-conf.sh "command in value" and "command after value"
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%$'\r'}
    case $line in ''|'#'*) continue;; esac
    if [[ $line =~ ^([A-Z_]+)=\"([^\"\$\`]*)\"[[:space:]]*(#.*)?$ ]] || \
       [[ $line =~ ^([A-Z_]+)=([^[:space:]\"\'#\$\`]*)[[:space:]]*(#.*)?$ ]]; then
      k=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}
    else conf_fail "bad line (use KEY=\"value\"): $line"; fi
    case $k in
      POOL|FREQ_DS|NIGHT_DS|SERVICE_IP|PREFIX|LANIF|SSHKEY|APPS|PROJECTS|OUT|LOGDIR|STANDBY_CONTAINERS|SSH_CIPHER|PROMOTE_HOOK)
        printf -v "$k" '%s' "$v";;
      *) conf_fail "unknown setting $k";;
    esac
  done < "$CONF"
  # check every value: it ends up in zfs, ip and ssh commands that run as root
  local name='^[A-Za-z0-9][A-Za-z0-9_.-]*$' path='^/[A-Za-z0-9_./-]+$' w
  [[ $POOL =~ $name ]] || conf_fail "POOL must be a ZFS pool name"
  [ "$POOL" != tank ] || conf_fail "POOL is still the example value 'tank'"
  [ -n "$FREQ_DS" ] || conf_fail "FREQ_DS is empty"
  # whole lists first: these are split on spaces later, so a * or ? would expand to file names. Proven: tests/dr-conf.sh
  for w in "$FREQ_DS" "$NIGHT_DS" "$APPS"; do [[ $w =~ ^[A-Za-z0-9_.\ -]*$ ]] || conf_fail "'$w' may hold only names separated by spaces"; done
  for w in $FREQ_DS $NIGHT_DS $APPS; do [[ $w =~ $name ]] || conf_fail "'$w' is not a valid dataset/app name"; done
  valid_ip "$SERVICE_IP" || conf_fail "SERVICE_IP must be an IPv4 address"
  case $SERVICE_IP in 192.0.2.*|198.51.100.*|203.0.113.*) conf_fail "SERVICE_IP is still an example address";; esac
  [[ $PREFIX =~ ^[0-9]+$ ]] && [ "$PREFIX" -ge 8 ] && [ "$PREFIX" -le 30 ] || conf_fail "PREFIX must be 8-30"
  [[ $LANIF =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ ]] || conf_fail "LANIF must be an interface name (e.g. br0)"
  [ -z "$SSH_CIPHER" ] || [[ $SSH_CIPHER =~ ^[a-z0-9@.-]+$ ]] || conf_fail "SSH_CIPHER has unexpected characters"
  PROJECTS=${PROJECTS:-/mnt/$POOL/projects}
  OUT=${OUT:-/mnt/$POOL/backups/standby}   # exported config/images (keep it inside a replicated dataset)
  LOGDIR=${LOGDIR:-/mnt/$POOL/backups/logs}
  for w in "$SSHKEY" "$PROJECTS" "$OUT" "$LOGDIR" ${PROMOTE_HOOK:+"$PROMOTE_HOOK"}; do [[ $w =~ $path ]] && [[ $w != *..* ]] || conf_fail "'$w' must be an absolute path"; done
  # read -ra splits the list without turning name* into file names (untested; that such entries are accepted: tests/dr-conf.sh)
  local -a gl; read -ra gl <<< "$STANDBY_CONTAINERS"
  for w in "${gl[@]}"; do [[ $w =~ ^[A-Za-z0-9_.-]+\*?$ ]] || conf_fail "STANDBY_CONTAINERS entry '$w' (name or name*)"; done
  ALL_DS="$FREQ_DS $NIGHT_DS"
  # OUT is cleaned with rsync --delete and has to reach the standby: only inside a replicated dataset
  w=${OUT#/mnt/$POOL/}; [ "$w" != "$OUT" ] && [[ $w == */* ]] && [[ " $ALL_DS " == *" ${w%%/*} "* ]] \
    || conf_fail "OUT must be a folder inside a replicated dataset (/mnt/$POOL/<dataset>/<folder>)"
  STATE=$OUT/state
  # optional file: scripts that need the other server fail later in peer() when it is missing
  PEER=""
  if [ -f $HL/peer ]; then
    PEER=$(tr -d ' \r\n' < $HL/peer)
    valid_ip "$PEER" || conf_fail "$HL/peer must hold the other server's IPv4 address"
  fi
}
# --- Small helpers: role, peer, log, notification -------------------------------------------------------------------
valid_ip() { # strict dotted quad, each part 0-255
  local IFS=. o; [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  for o in $1; do [ "$o" -le 255 ] || return 1; done
}
load_conf

# role: this server's role, "unknown" without a role file (every script then refuses to change anything)
role() { cat $ROLE_FILE 2>/dev/null || echo unknown; }
# peer <command>: run it as root on the other server. Only a known host key is accepted, and it never asks for a
# password, so a changed or unreachable server is an error and not a hang (untested). 255 = no peer address.
peer() { [ -n "$PEER" ] || { echo "no peer address in $HL/peer" >&2; return 255; }
         ssh -i $SSHKEY -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no -o ForwardX11=no \
             -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 \
             ${SSH_CIPHER:+-c $SSH_CIPHER} root@$PEER "$@"; }
log()  { echo "$(date '+%F %T') $*"; }
# note <subject> <text> [level]: an Unraid notification; a failure to send it is ignored
note() { $NOTIFY -e "Standby" -s "$1" -d "$2" -i "${3:-warning}" >/dev/null 2>&1; }
# rotate_log <file>: above 5 MB the log becomes <file>.1 (one old copy is kept)
rotate_log() { [ -f "$1" ] && [ "$(stat -c %s "$1")" -gt 5242880 ] && mv -f "$1" "$1.1"; }

# --- Safety checks used before a value or a file is trusted ---------------------------------------------------------
# Proven for both: tests/dr-safety.sh parts 1 and 3 (needs root). root_file does not check the folders further up.
is_num() { [[ $1 =~ ^[0-9]{1,18}$ ]]; }   # check before $(( )): bash runs code hidden in a non-number there
root_file() { # a regular file that only root can change (file and its folder), else it must not be run as root
  local f=$1 d; d=$(dirname "$f")
  [ -f "$f" ] && [ ! -L "$f" ] && [ ! -L "$d" ] && [ "$(stat -c %u "$f")" = 0 ] && [ "$(stat -c %u "$d")" = 0 ] \
    && [ $(( 0$(stat -c %a "$f") & 022 )) = 0 ] && [ $(( 0$(stat -c %a "$d") & 022 )) = 0 ]; }

# --- Apps and snapshots ---------------------------------------------------------------------------------------------
# compose app start order (APPS in dr.conf; stop order is the reverse)
apps_order() { echo "$APPS"; }
compose_file() { # <app dir> -> first compose file, same names and order as docker compose
  local c; for c in compose.yaml compose.yml docker-compose.yml docker-compose.yaml; do [ -f "$1/$c" ] && { echo "$1/$c"; return 0; }; done; return 1; }

newest_repl() { # <dataset> -> newest repl-* snapshot name of that dataset (local)
  zfs list -H -t snapshot -o name -s createtxg -d1 "$1" 2>/dev/null | sed 's/.*@//' | grep '^repl-' | tail -1; }

# --- Service IP: the one address that follows the primary -----------------------------------------------------------
# has_ip <address>: is it on this server's LAN interface?
has_ip() { ip -4 addr show dev $LANIF | grep -q "inet $1/"; }

# add the service IP here and tell the network (arping -U), so clients stop using the old server's hardware address
take_service_ip() {
  has_ip $SERVICE_IP && return 0
  ip addr add $SERVICE_IP/$PREFIX dev $LANIF || return 1
  arping -U -c 3 -I $LANIF -s $SERVICE_IP $SERVICE_IP >/dev/null 2>&1
  /etc/rc.d/rc.nginx reload >/dev/null 2>&1   # Unraid's GUI binds per IP
  return 0
}

release_service_ip() { # drop the service IP; the server keeps its own fixed IP ($HL/fallback-ip: optional extra address)
  has_ip $SERVICE_IP || return 0
  local gw fb
  gw=$(ip route show default | awk '/default/{print $3; exit}')
  fb=$(tr -d ' \r\n' < $HL/fallback-ip 2>/dev/null); valid_ip "$fb" || fb=""
  # without this, removing the first address of an interface also removes the others in the same network
  sysctl -qw net.ipv4.conf.$LANIF.promote_secondaries=1
  [ -n "$fb" ] && ! has_ip $fb && ip addr add $fb/$PREFIX dev $LANIF
  ip addr del $SERVICE_IP/$PREFIX dev $LANIF
  # removing the address can take the default route with it: put it back
  [ -n "$gw" ] && ip route replace default via $gw dev $LANIF
  [ -n "$fb" ] && arping -U -c 3 -I $LANIF -s $fb $fb >/dev/null 2>&1
  /etc/rc.d/rc.nginx reload >/dev/null 2>&1
  return 0
}

service_ip_check() { # prints free | used | unknown: does someone ELSE answer for the service IP on the LAN?
  arping -D -q -c 3 -w 4 -I $LANIF $SERVICE_IP >/dev/null 2>&1   # 0 = nobody, 1 = somebody; anything else = could not check
  case $? in 0) echo free;; 1) echo used;; *) echo unknown;; esac; }
# --- VMs and Unraid service settings --------------------------------------------------------------------------------
vm_names() { virsh list --name "$@" | sed '/^$/d'; }   # one per line: read with "while IFS= read -r" (names may hold spaces)

set_cfg() { # <file> <KEY> <value>  (KEY="value" lines, Unraid style)
  if grep -q "^$2=" "$1" 2>/dev/null; then sed -i "s|^$2=.*|$2=\"$3\"|" "$1"; else echo "$2=\"$3\"" >> "$1"; fi; }

services_disable() { # standby state: Docker + VM manager off at boot
  set_cfg /boot/config/docker.cfg DOCKER_ENABLED no
  set_cfg /boot/config/domain.cfg SERVICE disable
}
