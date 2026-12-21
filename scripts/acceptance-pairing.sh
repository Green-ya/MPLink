#!/bin/sh
# Acceptance check for Sprint 2: two containers pair via token copy-paste
# (REST, the same calls the Web UI makes), then ping each other through the
# WireGuard tunnel.
#
# Runs on Linux and on Windows Git Bash (Docker Desktop). Requires the
# wireguard kernel module on the Docker host and grants the containers only
# CAP_NET_ADMIN.
set -eu

# Git Bash mangles /src-style arguments; stop it (harmless elsewhere) and use
# a native path for the bind mount on Windows.
export MSYS_NO_PATHCONV=1
case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*) SRC="$(pwd -W)" ;;
*) SRC="$PWD" ;;
esac

NET=mplink-acc
A=mplink-acc-a
B=mplink-acc-b
IMAGE=${IMAGE:-alpine:3.20}
# Tunnel protocol under test: wg (default) or awg. awg requires the amneziawg
# kernel module on the Docker host.
PROTO=${PROTO:-wg}
# Optional host port publishing for the Web UI (e.g. PORT_A=18080 PORT_B=18081).
# Off by default so the script can run alongside long-lived stage containers.
PORT_A=${PORT_A:-}
PORT_B=${PORT_B:-}
PUB_A=""
PUB_B=""
[ -n "$PORT_A" ] && PUB_A="-p $PORT_A:8080"
[ -n "$PORT_B" ] && PUB_B="-p $PORT_B:8080"

cleanup() {
	docker rm -f "$A" "$B" >/dev/null 2>&1 || true
	docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

echo "== 1/5 build node binary =="
docker run --rm \
	-v "$SRC:/src" -w /src \
	-v mplink-gomod:/go/pkg/mod -v mplink-gocache:/root/.cache/go-build \
	golang:1.26 sh -c 'CGO_ENABLED=0 go build -buildvcs=false -o build/node ./cmd/node'
# The build container runs as root; hand build/ back to the invoking user so
# local rebuilds and cleanup do not hit permission errors (no-op on Windows).
if [ "$(id -u)" != "0" ]; then
	docker run --rm -v "$SRC:/src" "$IMAGE" \
		chown -R "$(id -u):$(id -g)" /src/build
fi

echo "== 2/5 start two nodes =="
docker network create "$NET" >/dev/null
# shellcheck disable=SC2086 # PUB_* intentionally word-split
docker run -d --name "$A" --network "$NET" --cap-add=NET_ADMIN \
	$PUB_A -v "$SRC/build:/app" "$IMAGE" \
	/app/node -node-name node-a -proto "$PROTO" -iface wg0 -state /tmp/a.db \
	-tunnel-addr 10.0.0.1/24 -listen-port 51820 -api-listen :8080 >/dev/null
# shellcheck disable=SC2086
docker run -d --name "$B" --network "$NET" --cap-add=NET_ADMIN \
	$PUB_B -v "$SRC/build:/app" "$IMAGE" \
	/app/node -node-name node-b -proto "$PROTO" -iface wg0 -state /tmp/b.db \
	-tunnel-addr 10.0.0.2/24 -listen-port 51820 -api-listen :8080 >/dev/null

A_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$A")
B_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$B")
UI_A="(UI not published; set PORT_A/PORT_B)"
UI_B="(UI not published; set PORT_A/PORT_B)"
[ -n "$PORT_A" ] && UI_A="(UI http://localhost:$PORT_A/)"
[ -n "$PORT_B" ] && UI_B="(UI http://localhost:$PORT_B/)"
echo "node A: $A_IP $UI_A, node B: $B_IP $UI_B"

wait_api() {
	i=0
	while [ "$i" -lt 30 ]; do
		if docker exec "$1" wget -qO /dev/null http://127.0.0.1:8080/api/peers 2>/dev/null; then
			return 0
		fi
		i=$((i + 1))
		sleep 1
	done
	echo "node $1 API did not come up" >&2
	docker logs "$1" >&2 || true
	return 1
}
wait_api "$A"
wait_api "$B"

post() { # post <container> <path> <json>
	docker exec "$1" wget -qO- --header='Content-Type: application/json' \
		--post-data="$3" "http://127.0.0.1:8080$2"
}
get_token() { sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }

echo "== 3/5 pair A -> B (proto $PROTO) =="
TOKEN_A=$(post "$A" /api/pair/generate \
	"{\"name\":\"node-a\",\"endpoint\":\"$A_IP:51820\",\"address\":\"10.0.0.1/32\",\"proto\":\"$PROTO\"}" | get_token)
[ -n "$TOKEN_A" ] || { echo "no token from A" >&2; exit 1; }
post "$B" /api/pair/apply "{\"token\":\"$TOKEN_A\"}"
echo

echo "== 4/5 pair B -> A (proto $PROTO) =="
TOKEN_B=$(post "$B" /api/pair/generate \
	"{\"name\":\"node-b\",\"endpoint\":\"$B_IP:51820\",\"address\":\"10.0.0.2/32\",\"proto\":\"$PROTO\"}" | get_token)
[ -n "$TOKEN_B" ] || { echo "no token from B" >&2; exit 1; }
post "$A" /api/pair/apply "{\"token\":\"$TOKEN_B\"}"
echo

echo "== 5/5 ping through the tunnel =="
i=0
until docker exec "$A" ping -c 1 -W 2 10.0.0.2 >/dev/null 2>&1; do
	i=$((i + 1))
	[ "$i" -ge 10 ] && { echo "PING FAILED" >&2; exit 1; }
	sleep 1
done
docker exec "$A" ping -c 3 -W 2 10.0.0.2

echo "ACCEPTANCE OK: two containers paired via token copy-paste, tunnel pings"
