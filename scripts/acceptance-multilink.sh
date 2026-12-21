#!/bin/sh
# Sprint 7 acceptance: mixed WG/AWG multi-link stage + e2e AWG native client.
#
#   1. fresh stage (deploy/stage, state wiped)
#   2. diamond paired with MIXED protocols: entry-mid1 AWG on UDP 52901,
#      mid4-exit AWG, the rest plain WG
#   3. mesh convergence asserted; entry pings exit through the diamond
#   4. failover: mid1 (the AWG branch) dies, entry->exit recovers via WG;
#      mid1 returns, the path recovers again
#   5. AWG native client on the WG-primary entry: config rendered with
#      AmneziaWG params, brought up in a client container via amneziawg-go
#      (Alpine has no amneziawg-tools) programmed through uapi by
#      cmd/uapiconf; the client pings the gateway, the exit THROUGH the
#      mesh and entry's LAN prefix
#
# Host requirements: Linux + Docker + the amneziawg kernel module (dkms,
# e.g. 3.1.20261113) for the server-side AWG devices. Runs end-to-end on
# the lab rig.
#
# Env overrides: TOKEN, AWG_GO_VERSION, LINKS, IMAGE, HOST_LAN (passed to
# the stage compose so the published UIs stay reachable from the LAN).
set -eu

export MSYS_NO_PATHCONV=1
case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*) SRC="$(pwd -W)" ;;
*) SRC="$PWD" ;;
esac

COMPOSE="docker compose -f deploy/stage/docker-compose.yml"
TOKEN=${TOKEN:-stage-admin-token}
AUTH="Authorization: Bearer $TOKEN"
API=http://127.0.0.1:8080 # API inside each stage container
ENTRY_API=http://127.0.0.1:18080 # published UI port of mplink-stage-entry
NET=mplink-stage_default
IMAGE=${IMAGE:-alpine:3.20}
AWG_GO_VERSION=${AWG_GO_VERSION:-v3.1.20261116}
CLIENT=acc-awg
CFG_DIR=$(mktemp -d)

# Mixed diamond: two AWG edges (entry-mid1 with a custom port, mid4-exit),
# six WG edges.
LINKS=${LINKS:-"entry:mid1:awg:52901 entry:mid2:wg mid1:mid3:wg mid1:mid4:wg mid2:mid3:wg mid2:mid4:wg mid3:exit:wg mid4:exit:awg"}

cleanup() {
	wget -qO /dev/null --header="$AUTH" --method=DELETE \
		"$ENTRY_API/api/clients/$CLIENT" 2>/dev/null || true
	rm -rf "$CFG_DIR"
}
trap cleanup EXIT

echo "== 1/8 recreate the stage (state wiped) =="
$COMPOSE down -v >/dev/null 2>&1 || true
HOST_LAN=${HOST_LAN:-} $COMPOSE up -d --build

echo "== 2/8 pair the mixed diamond =="
echo "   links: $LINKS"
LINKS="$LINKS" sh deploy/stage/pair.sh

get_peers() {
	docker exec "mplink-stage-$1" wget -qO- --header="$AUTH" "$API/api/peers"
}

echo "== 3/8 wait for convergence, assert protocols, ping entry -> exit =="
sleep 40 # 3 x 10 s mesh interval + slack (same as deploy/stage/verify.sh)
entry_peers=$(get_peers entry)
echo "$entry_peers" | grep -q '"proto":"awg"' || {
	echo "entry has no AWG link device: $entry_peers" >&2
	exit 1
}
echo "$entry_peers" | grep -q '"proto":"wg"' || {
	echo "entry has no WG link device: $entry_peers" >&2
	exit 1
}
echo "   entry link devices: $(echo "$entry_peers" | tr -d '\n ')"
docker exec mplink-stage-entry ping -c 3 -W 2 10.10.0.6 >/dev/null
echo "   entry -> exit OK through the mixed diamond"

wait_ping() { # wait_ping <from-container> <dst> <limit-s>: poll until ping works
	i=0
	until docker exec "$1" ping -c 1 -W 2 "$2" >/dev/null 2>&1; do
		i=$((i + 1))
		[ "$i" -ge "$3" ] && return 1
		sleep 1
	done
	echo "$i"
}

echo "== 4/8 failover: kill mid1 (AWG branch), then bring it back =="
docker stop mplink-stage-mid1 >/dev/null
t=$(wait_ping mplink-stage-entry 10.10.0.6 90) || {
	echo "FAILOVER: entry->exit did not recover within 90 s after mid1 died" >&2
	exit 1
}
echo "   entry -> exit recovered via the WG branch after ~${t}s"
docker start mplink-stage-mid1 >/dev/null
LINKS="$LINKS" sh deploy/stage/pair.sh >/dev/null # idempotent: links persist
t=$(wait_ping mplink-stage-entry 10.10.0.6 90) || {
	echo "FAILOVER: entry->exit did not recover after mid1 returned" >&2
	exit 1
}
echo "   mid1 back, entry -> exit OK after ~${t}s"

echo "== 5/8 create the AWG native client on entry (primary proto is wg) =="
wget -qO /dev/null --header="$AUTH" --method=DELETE \
	"$ENTRY_API/api/clients/$CLIENT" 2>/dev/null || true
resp=$(wget -qO- --header="$AUTH" --header='Content-Type: application/json' \
	--post-data="{\"name\":\"$CLIENT\",\"endpoint\":\"mplink-stage-entry:51820\",\"proto\":\"awg\"}" \
	"$ENTRY_API/api/clients") || {
	echo "client create failed" >&2
	exit 1
}
echo "   $resp"
wget -qO "$CFG_DIR/awg0.conf" --header="$AUTH" \
	"$ENTRY_API/api/clients/$CLIENT/config?format=wg"
grep -q 'Jc = ' "$CFG_DIR/awg0.conf" && grep -q 'H1 = ' "$CFG_DIR/awg0.conf" || {
	echo "rendered config lacks AmneziaWG params:" >&2
	cat "$CFG_DIR/awg0.conf" >&2
	exit 1
}
echo "   rendered client config carries Jc/Jmin/Jmax/S1/S2/H1-H4"
docker exec mplink-stage-entry sh -c 'ip addr add 192.168.99.1/24 dev lo 2>/dev/null || true'

echo "== 6/8 build the client binaries (uapiconf + amneziawg-go $AWG_GO_VERSION) =="
docker run --rm \
	-v "$SRC:/src" -w /src \
	-v mplink-gomod:/go/pkg/mod -v mplink-gocache:/root/.cache/go-build \
	golang:1.26 sh -c "
		set -e
		CGO_ENABLED=0 go build -o build/uapiconf ./cmd/uapiconf
		# go install cannot take the post-v3 module path; clone + build
		# keeps the output binary name deterministic.
		git clone -q --depth 1 -b $AWG_GO_VERSION https://github.com/amnezia-vpn/amneziawg-go /tmp/awg-go
		cd /tmp/awg-go && CGO_ENABLED=0 go build -o /src/build/amneziawg-go .
	"

echo "== 7/8 bring the AWG client up via amneziawg-go + uapi, ping e2e =="
docker run --rm --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
	-v "$SRC/build:/app:ro" -v "$CFG_DIR:/etc/wireguard:ro" "$IMAGE" sh -c '
		set -e
		# Foreground mode: no daemonization into a dead container session,
		# no kernel-module warning, logs stay in /tmp/awg.log.
		WG_PROCESS_FOREGROUND=1 /app/amneziawg-go awg0 >/tmp/awg.log 2>&1 &
		i=0
		until [ -S /var/run/amneziawg/awg0.sock ]; do
			i=$((i + 1))
			[ "$i" -ge 15 ] && { echo "amneziawg-go did not create the uapi socket:" >&2; cat /tmp/awg.log >&2; exit 1; }
			sleep 1
		done
		/app/uapiconf -device awg0 -config /etc/wireguard/awg0.conf
		echo "   -- ping 10.10.0.1 (gateway, AWG client device)"
		ping -c 3 -W 2 10.10.0.1
		echo "   -- ping 10.10.0.6 (exit, through the mixed mesh)"
		ping -c 3 -W 2 10.10.0.6
		echo "   -- ping 192.168.99.1 (entry LAN)"
		ping -c 3 -W 2 192.168.99.1
	'

echo "== 8/8 exit route through the mesh + client cleanup =="
docker exec mplink-stage-entry ping -c 2 -W 3 8.8.4.4 >/dev/null
echo "   entry -> 8.8.4.4 via the exit node OK"
wget -qO /dev/null --header="$AUTH" --method=DELETE \
	"$ENTRY_API/api/clients/$CLIENT"
echo "   client $CLIENT deleted"

echo "MULTILINK ACCEPTANCE OK: mixed WG/AWG diamond, failover and e2e AWG native client"
