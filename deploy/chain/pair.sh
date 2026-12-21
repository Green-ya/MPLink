#!/bin/sh
# Pair entry <-> mid <-> exit for deploy/chain/ using the same two-step
# token exchange as the Web UI. Endpoints default to the custom UDP ports
# (39100 / 39200 / 39300).
#
# Usage (single host):
#   MPLINK_ADMIN_TOKEN=... sh deploy/chain/pair.sh 127.0.0.1 127.0.0.1 127.0.0.1
# Usage (three hosts, with local SSH tunnels to each node's UI port):
#   MPLINK_ADMIN_TOKEN=... sh deploy/chain/pair.sh <entry-ip> <mid-ip> <exit-ip>
set -eu

ENTRY_IP=${1:-127.0.0.1}
MID_IP=${2:-127.0.0.1}
EXIT_IP=${3:-127.0.0.1}

ENTRY_API=${ENTRY_API:-http://127.0.0.1:8080}
MID_API=${MID_API:-http://127.0.0.1:8081}
EXIT_API=${EXIT_API:-http://127.0.0.1:8082}
TOKEN=${TOKEN:-${MPLINK_ADMIN_TOKEN:-}}
AUTH="Authorization: Bearer $TOKEN"

jget() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
post() { curl -sf -X POST -H "$AUTH" -H 'Content-Type: application/json' -d "$2" "$1"; }

wait_api() {
	i=0
	while [ "$i" -lt 30 ]; do
		if curl -sf -H "$AUTH" "$1/api/node" >/dev/null 2>&1; then return 0; fi
		i=$((i + 1))
		sleep 1
	done
	echo "API $1 did not become ready" >&2
	return 1
}
for api in "$ENTRY_API" "$MID_API" "$EXIT_API"; do wait_api "$api"; done
has_peer() {
	curl -sf -H "$AUTH" "$1/api/node" | python3 -c \
		"import sys,json; sys.exit(0 if any(d.get('peer_name') == '$2' for d in json.load(sys.stdin).get('devices', [])) else 1)"
}

pair_link() { # pair_link <apiA> <nameA> <ipA> <portA> <apiB> <nameB> <ipB> <portB>
	if has_peer "$1" "$6" && has_peer "$5" "$2"; then
		echo "already paired $2 <-> $6"
		return 0
	fi
	proto=${PROTO:-awg}
	a_ep="\"$3:$4\""
	[ "$3" = "nat" ] && a_ep='""'
	b_ep="\"$7:$8\""
	[ "$7" = "nat" ] && b_ep='""'
	resp=$(post "$1/api/pair/generate" \
		"{\"name\":\"$2\",\"endpoint\":$a_ep,\"proto\":\"$proto\"}")
	tok=$(echo "$resp" | jget 'd["token"]')
	nat=false
	[ "$7" = "nat" ] && nat=true
	resp=$(post "$5/api/pair/apply" "{\"token\":\"$tok\",\"endpoint\":$b_ep,\"nat\":$nat}")
	ans=$(echo "$resp" | jget 'd["answer_token"]')
	post "$1/api/pair/apply" "{\"token\":\"$ans\"}" >/dev/null
	echo "paired $2 <-> $6 ($proto)"
}

pair_link "$ENTRY_API" entry "$ENTRY_IP" "${ENTRY_WG_PORT:-39100}" \
	"$MID_API" mid "$MID_IP" "${MID_WG_PORT:-39200}"
pair_link "$MID_API" mid "$MID_IP" "${MID_WG_PORT:-39200}" \
	"$EXIT_API" exit "$EXIT_IP" "${EXIT_WG_PORT:-39300}"
echo "CHAIN PAIRED"
