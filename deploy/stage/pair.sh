#!/bin/sh
# Pair every stage link (deploy/stage/docker-compose.yml), both directions,
# via the same REST calls the Web UI makes. Each link gets its own tunnel
# device on both nodes (Sprint 7): the generate call picks the protocol per
# link, the answer token reuses the same link ID.
#
# Usage:
#   sh deploy/stage/pair.sh [wg|awg]     # one protocol for all links
#   LINKS="entry:mid1:awg entry:mid2:wg ..." sh deploy/stage/pair.sh
#                                        # per-link protocols (host needs the
#                                        # amneziawg module for awg links)
#   LINKS="entry:mid1:awg:52901 ..."     # optional 4th field: custom listen
#                                        # port on the generating side
# Idempotent: links that already have a peer on both ends are skipped, so
# re-running against the volume-backed stage state does not leak devices.
set -eu

API=http://127.0.0.1:8080
TOKEN=${TOKEN:-stage-admin-token}
AUTH="Authorization: Bearer $TOKEN"

# Default wiring: 8 links, all on $1 (default wg).
DEFAULT_LINKS="entry:mid1 entry:mid2 mid1:mid3 mid1:mid4 mid2:mid3 mid2:mid4 mid3:exit mid4:exit"
LINKS=${LINKS:-}
PROTO=${1:-wg}

ip_of() {
	case "$1" in
	entry) echo 10.10.0.1 ;;
	mid1) echo 10.10.0.2 ;;
	mid2) echo 10.10.0.3 ;;
	mid3) echo 10.10.0.4 ;;
	mid4) echo 10.10.0.5 ;;
	exit) echo 10.10.0.6 ;;
	*) echo "unknown node $1" >&2; return 1 ;;
	esac
}

post() { # post <node> <path> <json>
	docker exec "mplink-stage-$1" wget -qO- \
		--header='Content-Type: application/json' --header="$AUTH" \
		--post-data="$3" "$API$2"
}

get_token() { sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
get_link() { sed -n 's/.*"link":"\([^"]*\)".*/\1/p'; }

has_peer() { # has_peer <node> <peer-name>
	docker exec "mplink-stage-$1" wget -qO- --header="$AUTH" "$API/api/node" |
		sed 's/},{/}\n{/g' | grep -F "\"peer_name\":\"$2\"" >/dev/null
}

pair_link() { # pair_link <a> <b> <proto> [listen-port]
	if has_peer "$1" "$2" && has_peer "$2" "$1"; then
		echo "already paired $1 <-> $2 ($3${4:+:$4})"
		return 0
	fi
	portjson=""
	if [ -n "${4:-}" ]; then portjson=",\"listen_port\":$4"; fi
	resp=$(post "$1" /api/pair/generate \
		"{\"name\":\"$1\",\"endpoint\":\"mplink-stage-$1:${4:-51820}\",\"proto\":\"$3\"$portjson}")
	token=$(echo "$resp" | get_token)
	link=$(echo "$resp" | get_link)
	[ -n "$token" ] && [ -n "$link" ] || { echo "no token/link from $1: $resp" >&2; exit 1; }
	post "$2" /api/pair/apply "{\"token\":\"$token\"}" >/dev/null

	resp=$(post "$2" /api/pair/generate \
		"{\"name\":\"$2\",\"endpoint\":\"mplink-stage-$2:${4:-51820}\",\"proto\":\"$3\",\"link\":\"$link\"}")
	token=$(echo "$resp" | get_token)
	[ -n "$token" ] || { echo "no answer token from $2: $resp" >&2; exit 1; }
	post "$1" /api/pair/apply "{\"token\":\"$token\"}" >/dev/null
	echo "paired $1 <-> $2 ($3${4:+:$4})"
}

wait_api() {
	i=0
	while [ "$i" -lt 30 ]; do
		if docker exec "mplink-stage-$1" wget -qO /dev/null --header="$AUTH" "$API/api/peers" 2>/dev/null; then
			return 0
		fi
		i=$((i + 1))
		sleep 1
	done
	echo "node $1 API did not come up" >&2
	docker logs "mplink-stage-$1" >&2 || true
	return 1
}

for n in entry mid1 mid2 mid3 mid4 exit; do
	wait_api "$n"
done

if [ -z "$LINKS" ]; then
	LINKS=""
	for l in $DEFAULT_LINKS; do
		LINKS="$LINKS $l:$PROTO"
	done
fi

for spec in $LINKS; do
	a=${spec%%:*}
	rest=${spec#*:}
	b=${rest%%:*}
	rest2=${rest#*:}
	p=${rest2%%:*}
	port=""
	case "$rest2" in *:*) port=${rest2#*:} ;; esac
	pair_link "$a" "$b" "$p" "$port"
done

echo "ALL LINKS PAIRED"
