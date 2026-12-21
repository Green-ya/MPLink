#!/bin/sh
# Run INSIDE the stage network (one `docker run --network ... -v ...:/s`),
# pairing all links via plain HTTP. Workaround for a flaky Docker Desktop
# engine on Windows that 500s under docker-exec bursts.
set -eu

PROTO=${1:-wg}
# Must match MPLINK_ADMIN_TOKEN the stage runs with (compose default below).
TOKEN=${TOKEN:-stage-admin-token}

ip_of() { # ip_of <node>
	case "$1" in
	entry) echo 10.10.0.1 ;;
	mid1) echo 10.10.0.2 ;;
	mid2) echo 10.10.0.3 ;;
	mid3) echo 10.10.0.4 ;;
	mid4) echo 10.10.0.5 ;;
	exit) echo 10.10.0.6 ;;
	esac
}

post() { # post <node> <path> <json>
	wget -qO- --header='Content-Type: application/json' \
		--header="Authorization: Bearer $TOKEN" \
		--post-data="$3" "http://mplink-stage-$1:8080$2"
}

get_token() { sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }

pair_dir() { # pair_dir <from> <to>
	token=$(post "$1" /api/pair/generate \
		"{\"name\":\"$1\",\"endpoint\":\"mplink-stage-$1:51820\",\"address\":\"$(ip_of "$1")/32\",\"proto\":\"$PROTO\"}" | get_token)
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
			"http://mplink-stage-$1:8080/api/peers" 2>/dev/null; then
			return 0
		fi
		i=$((i + 1))
		sleep 2
	done
	echo "node $1 API did not come up" >&2
	return 1
}

for n in entry mid1 mid2 mid3 mid4 exit; do
	wait_api "$n"
done

pair_link entry mid1
pair_link entry mid2
pair_link mid1 mid3
pair_link mid1 mid4
pair_link mid2 mid3
pair_link mid2 mid4
pair_link mid3 exit
pair_link mid4 exit

echo "ALL LINKS PAIRED (proto $PROTO, in-network)"
