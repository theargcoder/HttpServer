#!/bin/bash
# test-ns.sh — realistic-network test harness
# DB and loadgen in isolated namespaces with veth + netem; http_server on host.
set -euo pipefail

# ==== Config ====
DB_NS="ns-db"
LG_NS="ns-lg"
DB_SUBNET="10.20.0"
LG_SUBNET="10.30.0"
VETH_DB_H="veth-db-h"
VETH_DB_NS="veth-db-ns"
VETH_LG_H="veth-lg-h"
VETH_LG_NS="veth-lg-ns"

ONE_WAY_DELAY="${ONE_WAY_DELAY:-2ms}" # per direction → RTT ≈ 2×this
DELAY_JITTER="${DELAY_JITTER:-0.2ms}"
LOSS_PCT="${LOSS_PCT:-0%}" # 0% = latency only; 0.01% = harsh

PG_UNIX="/run/postgresql/.s.PGSQL.5432"
DB_PORT="${DB_PORT:-5432}"
HTTP_PORT="${HTTP_PORT:-8000}"
HTTP_EXTRA="${HTTP_EXTRA_PORT:-8001}"

# ==== Helpers ====
log() { echo -e "\033[1;34m[test-ns]\033[0m $*"; }
die() {
  echo -e "\033[1;31m[test-ns] ERROR:\033[0m $*" >&2
  exit 1
}
need() { command -v "$1" >/dev/null || die "missing: $1 (pacman -S $1)"; }

need ip
need tc
need socat
need sudo

# ==== Cleanup ====
cleanup() {
  log "cleaning up namespaces + links"
  sudo pkill -9 -f "socat TCP-LISTEN" 2>/dev/null || true
  for ns in "$DB_NS" "$LG_NS"; do
    if sudo ip netns list 2>/dev/null | grep -q "^$ns"; then
      for pid in $(sudo ip netns pids "$ns" 2>/dev/null); do
        sudo kill -9 "$pid" 2>/dev/null || true
      done
      sudo ip netns del "$ns" 2>/dev/null || true
    fi
  done
  sudo ip link del "$VETH_DB_H" 2>/dev/null || true
  sudo ip link del "$VETH_LG_H" 2>/dev/null || true
}

SETUP_DONE=0
on_exit() { [[ $SETUP_DONE -eq 0 ]] && cleanup "setup aborted, cleaning up"; }
trap on_exit EXIT

case "${1:-}" in
cleanup)
  SETUP_DONE=1
  cleanup
  exit 0
  ;;
status)
  echo "=== namespaces ==="
  sudo ip netns list
  echo "=== qdiscs ==="
  for dev in "$VETH_DB_H" "$VETH_LG_H"; do
    echo "-- $dev --"
    sudo tc -s qdisc show dev "$dev" 2>/dev/null || echo "  (missing)"
  done
  exit 0
  ;;
esac

cleanup

# ==== Sanity: postgres must be up on the host ====
[[ -S "$PG_UNIX" ]] || die "postgres unix socket missing: $PG_UNIX"

# ==== Create namespaces + veth pairs ====
log "creating $DB_NS, $LG_NS"

sudo ip netns add "$DB_NS"
sudo ip netns add "$LG_NS"

# DB side
sudo ip link add "$VETH_DB_H" type veth peer name "$VETH_DB_NS"
sudo ip link set "$VETH_DB_NS" netns "$DB_NS"
sudo ip addr add "$DB_SUBNET.1/24" dev "$VETH_DB_H"
sudo ip link set "$VETH_DB_H" up
sudo ip netns exec "$DB_NS" ip addr add "$DB_SUBNET.2/24" dev "$VETH_DB_NS"
sudo ip netns exec "$DB_NS" ip link set "$VETH_DB_NS" up
sudo ip netns exec "$DB_NS" ip link set lo up
sudo ip netns exec "$DB_NS" ip route add default via "$DB_SUBNET.1"

# Loadgen side
sudo ip link add "$VETH_LG_H" type veth peer name "$VETH_LG_NS"
sudo ip link set "$VETH_LG_NS" netns "$LG_NS"
sudo ip addr add "$LG_SUBNET.1/24" dev "$VETH_LG_H"
sudo ip link set "$VETH_LG_H" up
sudo ip netns exec "$LG_NS" ip addr add "$LG_SUBNET.2/24" dev "$VETH_LG_NS"
sudo ip netns exec "$LG_NS" ip link set "$VETH_LG_NS" up
sudo ip netns exec "$LG_NS" ip link set lo up
sudo ip netns exec "$LG_NS" ip route add default via "$LG_SUBNET.1"

# ==== netem: delay+loss on both ends of each veth ====
log "applying netem: delay=$ONE_WAY_DELAY jitter=$DELAY_JITTER loss=$LOSS_PCT"

for dev in "$VETH_DB_H" "$VETH_LG_H"; do
  sudo tc qdisc add dev "$dev" root netem \
    delay "$ONE_WAY_DELAY" "$DELAY_JITTER" distribution normal \
    loss "$LOSS_PCT"
done
for dev in "$VETH_DB_NS" "$VETH_LG_NS"; do
  ns=""
  [[ "$dev" == "$VETH_DB_NS" ]] && ns="$DB_NS"
  [[ "$dev" == "$VETH_LG_NS" ]] && ns="$LG_NS"
  sudo ip netns exec "$ns" tc qdisc add dev "$dev" root netem \
    delay "$ONE_WAY_DELAY" "$DELAY_JITTER" distribution normal \
    loss "$LOSS_PCT"
done

# ==== Connectivity checks ====
log "ping tests"
sudo ip netns exec "$DB_NS" ping -c1 -W1 "$DB_SUBNET.1" >/dev/null || die "ns-db → host ping failed"
sudo ip netns exec "$LG_NS" ping -c1 -W1 "$LG_SUBNET.1" >/dev/null || die "ns-lg → host ping failed"
log "  namespaces can reach host ✓"

# ==== Start socat as lucca inside ns-db ====
log "starting socat (pid: $(id -un) in $DB_NS)"
LUID=$(id -u)
LGID=$(id -g)
sudo ip netns exec "$DB_NS" \
  setpriv --reuid="$LUID" --regid="$LGID" --init-groups \
  socat "TCP-LISTEN:$DB_PORT,fork,reuseaddr,bind=$DB_SUBNET.2" \
  "UNIX-CONNECT:$PG_UNIX" \
  >/dev/null 2>&1 &
SOCAT_PID=$!
sleep 0.5
kill -0 "$SOCAT_PID" 2>/dev/null || die "socat died immediately (check perms on $PG_UNIX)"

# ==== End-to-end DB check through the veth ====
log "verifying DB reachability via socat on $DB_SUBNET.2:$DB_PORT"
if ! psql "postgres://$(id -un)@$DB_SUBNET.2/feed_seed" -c 'SELECT 1' >/dev/null 2>&1; then
  die "psql via proxy failed — socat up? peer auth? DATABASE_URL format?"
fi
log "  postgres reachable via proxy, peer auth OK ✓"

# ==== Done ====
SETUP_DONE=1
REPO_ROOT=$(pwd)
cat <<EOF

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Setup complete. HTTP server stays on HOST; DB + loadgen are isolated.

 RTT added: ~$(echo "$ONE_WAY_DELAY * 2" | bc 2>/dev/null || echo "4ms") per hop (both DB and loadgen)

 HTTP server settings for this test:

   cd $REPO_ROOT/submissions/cpp-iouring-theargcoder/build
   export DATABASE_URL="postgres://$(id -un)@$DB_SUBNET.2/feed_seed?sslmode=disable"
   export JWT_SECRET="million-users-challenge"
   export HOST="0.0.0.0"
   export PORT="$HTTP_PORT"
   export EXTRA_PORT="$HTTP_EXTRA"
   ./http_server

 Loadgen (from $LG_NS, in another terminal at repo root):

   sudo ip netns exec $LG_NS ./bench/mload/mload \\
       -target $LG_SUBNET.1 -ports $HTTP_PORT,$HTTP_EXTRA \\
       -users 20000 -ramp 5s -hold 120s -think-scale 0.1 \\
       -tokens seed/tokens.json

 Watch qdisc drop/backlog counters live:

   $0 status

 Tear everything down when done:

   $0 cleanup

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EOF
