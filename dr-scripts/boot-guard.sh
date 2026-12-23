#!/bin/bash
# Runs from /boot/config/go on BOTH servers, before emhttp (so before the array, Docker and VMs start).
# Makes the service IP follow the role, and fences a server that would come up as a second primary.
# Lives on the flash: /boot/config/guardian/boot-guard.sh (must not depend on the pool, so it does not use standby-lib.sh).
#
# Reads:  /boot/config/guardian/{role,peer,dr.conf,fallback-ip}; asks the peer for its role over SSH.
# Writes: role (fenced), FENCED.txt, docker.cfg / domain.cfg (services off), the LAN interface's addresses.
# A missing or invalid dr.conf never fences and never touches addresses: it logs and still keeps Docker/VMs off on a
# standby or fenced server (the safe side). Proven for a primary: tests/dr-conf.sh; standby and fenced: (untested).
# --- Settings and small helpers (copies of the ones in standby-lib.sh, which may not be readable this early) -----------
# no role file counts as primary: a server that was never set up for DR keeps its Docker and VMs (without a valid
# dr.conf nothing else happens either)
HL=${GUARDIAN_DR_DIR:-/boot/config/guardian}   # GUARDIAN_DR_DIR: tests only
ROLE=$(cat $HL/role 2>/dev/null || echo primary)
LOG=${GUARDIAN_BOOT_LOG:-/var/log/boot-guard.log}   # GUARDIAN_BOOT_LOG: tests only
exec >>$LOG 2>&1
log() { echo "$(date '+%F %T') $*"; }
set_cfg() { if grep -q "^$2=" "$1"; then sed -i "s|^$2=.*|$2=\"$3\"|" "$1"; else echo "$2=\"$3\"" >> "$1"; fi; }
valid_ip() { local IFS=. o; [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1; for o in $1; do [ "$o" -le 255 ] || return 1; done; }

# --- the few settings boot-guard needs, parsed (never sourced) from dr.conf -----------------------------------------
# conf_get <KEY>: the last value of that key; a line with an unexpected shape gives nothing.
# SERVICE_IP and LANIF then fail the checks below; PREFIX and SSHKEY keep their defaults
SIP=""; PREFIX=24; IF=""; SSHKEY=/root/.ssh/id_ed25519_standby; CONF_OK=1
conf_get() { sed -n "s/^$1=\"\{0,1\}\([^\"# ]*\)\"\{0,1\}[[:space:]]*\(#.*\)\{0,1\}$/\1/p" $HL/dr.conf 2>/dev/null | tail -1; }
SIP=$(conf_get SERVICE_IP); v=$(conf_get PREFIX); [ -n "$v" ] && PREFIX=$v; IF=$(conf_get LANIF); v=$(conf_get SSHKEY); [ -n "$v" ] && SSHKEY=$v
valid_ip "$SIP" || CONF_OK=0
case $SIP in 192.0.2.*|198.51.100.*|203.0.113.*) CONF_OK=0;; esac
[[ $PREFIX =~ ^[0-9]+$ ]] && [ "$PREFIX" -ge 8 ] && [ "$PREFIX" -le 30 ] || CONF_OK=0
[[ $IF =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ ]] || CONF_OK=0
[[ $SSHKEY =~ ^/[A-Za-z0-9_./-]+$ ]] && [[ $SSHKEY != *..* ]] || CONF_OK=0
# a bad peer address counts as "no peer": the check who uses the service IP still runs
PEER=$(tr -d ' \r\n' < $HL/peer 2>/dev/null); valid_ip "$PEER" || PEER=""

# --- Actions ---------------------------------------------------------------------------------------------------------
has_ip() { ip -4 addr show dev $IF | grep -q "inet $1/"; }

# take the service IP off this server; the same steps as release_service_ip in standby-lib.sh
release_ip() {
  [ $CONF_OK = 1 ] || return 0
  has_ip $SIP || return 0
  gw=$(ip route show default | awk '/default/{print $3; exit}')
  fb=$(tr -d ' \r\n' < $HL/fallback-ip 2>/dev/null); valid_ip "$fb" || fb=""
  sysctl -qw net.ipv4.conf.$IF.promote_secondaries=1
  [ -n "$fb" ] && ! has_ip $fb && ip addr add $fb/$PREFIX dev $IF
  ip addr del $SIP/$PREFIX dev $IF
  [ -n "$gw" ] && ip route replace default via $gw dev $IF
  log "released $SIP${fb:+, using $fb}"
}
# stop this server from acting as a second primary: role fenced, Docker and VMs off, service IP released. FENCED.txt
# tells the owner why. Only a person ends it (promote.sh, or the Failback steps in the DR setup guide).
fence() {
  log "FENCING: $*"
  echo fenced > $HL/role
  { echo "Fenced at boot $(date '+%F %T'): $*"; echo "Docker and VMs disabled, $SIP released."
    echo "See the Failback section of the DR setup guide before changing anything."; } > $HL/FENCED.txt
  set_cfg /boot/config/docker.cfg DOCKER_ENABLED no
  set_cfg /boot/config/domain.cfg SERVICE disable
  release_ip
}

# --- Run --------------------------------------------------------------------------------------------------------------
log "boot-guard start, role=$ROLE"
[ $CONF_OK = 1 ] || log "dr.conf missing or invalid: service IP not managed, no fencing check"
# wait up to 30 s for the LAN interface: checking before the link is up would find nobody
[ $CONF_OK = 1 ] && for _ in $(seq 1 30); do ip -4 addr show dev $IF | grep -q inet && ip link show $IF | grep -q LOWER_UP && break; sleep 1; done

case $ROLE in
primary)
  [ $CONF_OK = 1 ] || { log "boot-guard end, role=primary (unchecked)"; exit 0; }
  # Stops two primaries at once: a server that comes back after its standby was promoted must not serve again. It asks
  # the peer first, then the network. (untested: the repository's test covers only the invalid-settings case)
  prole=""
  if [ -n "$PEER" ]; then
    for _ in 1 2 3; do
      prole=$(ssh -i $SSHKEY -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no -o BatchMode=yes -o ConnectTimeout=5 root@$PEER cat $HL/role 2>/dev/null) && break
      sleep 5
    done
  fi
  log "peer $PEER role: ${prole:-unreachable}"
  if [ "$prole" = primary ]; then
    fence "peer $PEER is already primary"
  else
    # does anyone else answer for the service IP? (arping -D exits 1 on a duplicate)
    arping -D -q -c 3 -w 4 -I $IF $SIP; dad=$?
    if [ $dad -eq 1 ]; then
      fence "another host already answers for $SIP"
    elif [ $dad -ne 0 ]; then
      log "could not check who uses $SIP (arping exit $dad on $IF): address left as it is"
    elif ! has_ip $SIP; then
      ip addr add $SIP/$PREFIX dev $IF && arping -U -c 3 -I $IF -s $SIP $SIP >/dev/null 2>&1
      log "took service IP $SIP"
    else
      log "service IP $SIP is ours"
    fi
  fi
  ;;
standby|fenced)
  # a standby must not hold the service IP, and must not start apps on data that replication still changes
  release_ip
  set_cfg /boot/config/docker.cfg DOCKER_ENABLED no
  set_cfg /boot/config/domain.cfg SERVICE disable
  log "$ROLE: Docker/VMs kept off"
  ;;
esac
log "boot-guard end, role=$(cat $HL/role 2>/dev/null)"
exit 0
