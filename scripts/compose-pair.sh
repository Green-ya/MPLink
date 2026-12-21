#!/bin/sh
# One-shot pairing for the root docker-compose.yml: links a--b and b--c via
# the same REST calls the Web UI makes. Waits for the node APIs, pairs both
# directions of each link, then exits 0.
set -eu

TOKEN=${ADMIN_TOKEN:-dev-admin-token}

ip_of() { # ip_of <node>
	case "$1" in
	a) echo 10.10.0.1 ;;
	b) echo 10.10.0.2 ;;
	c) echo 10.10.0.3 ;;
	esac
}

post() { # post <node> <path> <json>
	wget -qO- --header='Content-Type: application/json' \
		--header="Authorization: Bearer $TOKEN" \
		--post-data="$3" "http://$1:8080$2"
}

get_token() { sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }

pair_dir() { # pair_dir <from> <to>
	token=$(post "$1" /api/pair/generate \
		"{\"name\":\"$1\",\"endpoint\":\"$1:51820\",\"address\":\"$(ip_of "$1")/32\",\"proto\":\"wg\"}" | get_token)
	[ -n "$token" ] || { echo "no token from $1" >&2; exit 1; }
	post "$2" /api/pair/apply "{\"token\":\"$token\"}" >/dev/null
}

pair_link() { # pair_link <a> <b>
	pair_dir "$1" "$2"
	pair_dir "$2" "$1"
	echo "paired $1 <-> $2"
}

wait_api() {
	i=0
	while [ "$i" -lt 60 ]; do
		if wget -qO /dev/null --header="Authorization: Bearer $TOKEN" \
			"http://$1:8080/api/peers" 2>/dev/null; then
			return 0
		fi
		i=$((i + 1))
		sleep 2
	done
	echo "node $1 API did not come up" >&2
	return 1
}

for n in a b c; do
	wait_api "$n"
done

pair_link a b
pair_link b c

echo "ALL LINKS PAIRED"
