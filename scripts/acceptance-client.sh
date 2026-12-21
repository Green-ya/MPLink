#!/bin/sh
# Sprint 6 acceptance: a native third-party client joins the stage via a
# generated wg-quick config and reaches the mesh through the gateway.
#
# Prerequisites: the stage is up and paired (deploy/stage, entry runs with
# -client-subnet 10.10.1.0/24). Runs on a Linux Docker host.
#
# Checks, from a fresh alpine+wireguard-tools container on the stage network:
#   1. ping 10.10.0.1   — the gateway (entry) over the new tunnel
#   2. ping 10.10.0.6   — the exit node THROUGH the mesh (client -> entry ->
#                         IPIP transit -> exit and back)
#   3. ping 192.168.99.1 — entry's served LAN prefix through the tunnel
set -eu

export MSYS_NO_PATHCONV=1
TOKEN=${TOKEN:-stage-admin-token}
API=${API:-http://127.0.0.1:18080} # published UI port of mplink-stage-entry
CLIENT=acc-client
IMG=${IMAGE:-alpine:3.20}
NET=${NETWORK:-mplink-stage_default}
CFG_DIR=$(mktemp -d)
ENDPOINT=${ENDPOINT:-mplink-stage-entry:51820}

cleanup() {
	wget -qO /dev/null --header="Authorization: Bearer $TOKEN" \
		--method=DELETE "$API/api/clients/$CLIENT" 2>/dev/null || true
	rm -rf "$CFG_DIR"
}
trap cleanup EXIT

echo "== 1/5 create client $CLIENT on entry =="
# Idempotent: drop a leftover from a previous run.
wget -qO /dev/null --header="Authorization: Bearer $TOKEN" \
	--method=DELETE "$API/api/clients/$CLIENT" 2>/dev/null || true
resp=$(wget -qO- --header="Authorization: Bearer $TOKEN" \
	--header='Content-Type: application/json' \
	--post-data="{\"name\":\"$CLIENT\",\"endpoint\":\"$ENDPOINT\"}" \
	"$API/api/clients") || { echo "client create failed" >&2; exit 1; }
echo "$resp"

echo "== 2/5 fetch rendered wg-quick config =="
wget -qO "$CFG_DIR/wg0.conf" --header="Authorization: Bearer $TOKEN" \
	"$API/api/clients/$CLIENT/config?format=wg"
cat "$CFG_DIR/wg0.conf"

echo "== 3/5 give entry a LAN address to ping =="
docker exec mplink-stage-entry sh -c 'ip addr add 192.168.99.1/24 dev lo 2>/dev/null || true'

echo "== 4/5 bring the client tunnel up =="
echo "== 5/5 ping through the tunnel and the mesh =="
docker run --rm --network "$NET" --cap-add NET_ADMIN \
	-v "$CFG_DIR:/etc/wireguard" "$IMG" sh -c '
		set -e
		apk add -q wireguard-tools >/dev/null
		wg-quick up /etc/wireguard/wg0.conf
		echo "-- ping 10.10.0.1 (gateway)"
		ping -c 3 -W 2 10.10.0.1
		echo "-- ping 10.10.0.6 (exit, through the mesh)"
		ping -c 3 -W 2 10.10.0.6
		echo "-- ping 192.168.99.1 (entry LAN)"
		ping -c 3 -W 2 192.168.99.1
	' && echo "ACCEPTANCE OK: native client reaches gateway, mesh and LAN" || {
	echo "ACCEPTANCE FAIL" >&2
	exit 1
}
