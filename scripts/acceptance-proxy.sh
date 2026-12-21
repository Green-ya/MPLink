#!/bin/sh
# Sprint 8c acceptance: the exit proxy on `entry` forwards SOCKS5 and HTTP
# CONNECT traffic through the mesh's exit node (multi-hop), and restores the
# previous proxy configuration on exit.
#
# Prerequisites: stage up and converged (deploy/stage, exit advertises
# 0.0.0.0/0) with outbound internet access on the host. Runs on Linux.
set -eu

TOKEN=${TOKEN:-stage-admin-token}
PORT_A=${PORT_A:-18080}
AUTH="Authorization: Bearer $TOKEN"
API="http://127.0.0.1:$PORT_A"
NET=${NETWORK:-mplink-stage_default}

jget() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

PREV=$(curl -sf -H "$AUTH" "$API/api/proxy")
restore() {
	echo "$PREV" | python3 -c '
import sys, json
cfg = json.load(sys.stdin)["config"]
cfg["password"] = ""
print(json.dumps(cfg))' | curl -sf -X PUT -H "$AUTH" -H 'Content-Type: application/json' -d @- "$API/api/proxy" >/dev/null || true
}
trap restore EXIT

echo "== 1/4 wait for exit node discovery =="
i=0
while [ "$i" -lt 30 ]; do
	EXIT_ID=$(curl -sf -H "$AUTH" "$API/api/proxy" | jget 'next((e["node_id"] for e in (d["exits"] or []) if e.get("name") == "exit"), "")')
	[ -n "$EXIT_ID" ] && break
	i=$((i + 1))
	sleep 2
done
[ -n "$EXIT_ID" ] || { echo "exit node not discovered on entry" >&2; exit 1; }
echo "discovered exit: $EXIT_ID"

echo "== 2/4 enable proxy on entry via exit =="
curl -sf -X PUT -H "$AUTH" -H 'Content-Type: application/json' \
	-d "{\"enabled\":true,\"listen\":\"0.0.0.0:1080\",\"exit_node_id\":\"$EXIT_ID\",\"username\":\"acc\",\"password\":\"accpass\"}" \
	"$API/api/proxy" >/dev/null

echo "== 3/4 curl via SOCKS5 and HTTP CONNECT =="
DIRECT=$(docker exec mplink-stage-exit wget -qO- -T 10 http://ifconfig.me)
docker run --rm --network "$NET" alpine:3.20 sh -c '
	apk add -q curl >/dev/null
	s5=$(curl -sf --max-time 15 -x socks5h://acc:accpass@mplink-stage-entry:1080 https://ifconfig.me)
	hc=$(curl -sf --max-time 15 -x http://acc:accpass@mplink-stage-entry:1080 https://ifconfig.me)
	bad=$(curl -s -o /dev/null -w "%{http_code}" --max-time 10 -x http://acc:wrong@mplink-stage-entry:1080 https://ifconfig.me)
	[ "$s5" = "'"$DIRECT"'" ] && [ "$hc" = "'"$DIRECT"'" ] && [ "$bad" = "000" ] || {
		echo "mismatch: direct='"$DIRECT"' socks5=$s5 connect=$hc bad=$bad" >&2; exit 1;
	}
'
echo "== 4/4 verified external IP $DIRECT for SOCKS5 + HTTP CONNECT =="
trap - EXIT
restore
echo "ACCEPTANCE OK: exit proxy pins traffic to the selected exit node"
