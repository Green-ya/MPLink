#!/bin/sh
# Acceptance check for Sprint 4 (mesh router): a diamond topology
#
#         ┌── r1 ──┐
#     a ──┤        ├── b
#         └── r2 ──┘
#
# a and b are NOT paired directly. Each side advertises a LAN prefix
# (gateway role: a -> 10.1.0.0/24, b -> 10.2.0.0/24). The mesh must route
# between the LANs through the better relay, then fail over to the other
# relay in under 30 seconds when the active one dies.
set -eu

export MSYS_NO_PATHCONV=1
case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*) SRC="$(pwd -W)" ;;
*) SRC="$PWD" ;;
esac

NET=mplink-mesh
NODES="a r1 r2 b"
IMAGE=${IMAGE:-alpine:3.20}
INTERVAL=${INTERVAL:-5s}
FAILOVER_LIMIT=${FAILOVER_LIMIT:-29} # seconds, spec: < 30 s

cleanup() {
	for n in $NODES; do docker rm -f "mplink-mesh-$n" >/dev/null 2>&1 || true; done
	docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

echo "== 1/7 build node binary =="
docker run --rm \
	-v "$SRC:/src" -w /src \
	-v mplink-gomod:/go/pkg/mod -v mplink-gocache:/root/.cache/go-build \
	golang:1.26 sh -c 'CGO_ENABLED=0 go build -o build/node ./cmd/node'

echo "== 2/7 start diamond nodes =="
docker network create "$NET" >/dev/null

start_node() { # start_node <name> <tunnel-ip> [extra args...]
	name=$1
	ip=$2
	shift 2
	docker run -d --name "mplink-mesh-$name" --network "$NET" \
		--cap-add=NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
		-v "$SRC/build:/app" "$IMAGE" \
		/app/node -node-name "$name" -iface wg0 -state "/tmp/$name.db" \
		-tunnel-addr "$ip/24" -listen-port 51820 -api-listen :8080 \
		-mesh -mesh-interval "$INTERVAL" "$@" >/dev/null
}

start_node a  10.0.0.1 -advertise-prefix 10.1.0.0/24
start_node r1 10.0.0.2
start_node r2 10.0.0.3
start_node b  10.0.0.4 -advertise-prefix 10.2.0.0/24

# LAN addresses to ping on the loopbacks of the gateways.
docker exec mplink-mesh-a ip addr add 10.1.0.1/24 dev lo
docker exec mplink-mesh-b ip addr add 10.2.0.1/24 dev lo

ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "mplink-mesh-$1"; }

post() { # post <node> <path> <json>
	docker exec "mplink-mesh-$1" wget -qO- --header='Content-Type: application/json' \
		--post-data="$3" "http://127.0.0.1:8080$2"
}
get() { docker exec "mplink-mesh-$1" wget -qO- "http://127.0.0.1:8080$2"; }
get_token() { sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }

wait_api() {
	i=0
	while [ "$i" -lt 30 ]; do
		if get "$1" /api/node >/dev/null 2>&1; then return 0; fi
		i=$((i + 1)); sleep 1
	done
	echo "node $1 API did not come up" >&2
	docker logs "mplink-mesh-$1" >&2 || true
	return 1
}
for n in $NODES; do wait_api "$n"; done

# pair <x> <x_tunnel_ip> <y> <y_tunnel_ip>: full two-way token exchange.
pair() {
	x=$1; xip=$2; y=$3; yip=$4
	xu=$(ip_of "$x"); yu=$(ip_of "$y")
	tx=$(post "$x" /api/pair/generate \
		"{\"name\":\"$x\",\"endpoint\":\"$xu:51820\",\"address\":\"$xip/32\",\"proto\":\"wg\"}" | get_token)
	ty=$(post "$y" /api/pair/generate \
		"{\"name\":\"$y\",\"endpoint\":\"$yu:51820\",\"address\":\"$yip/32\",\"proto\":\"wg\"}" | get_token)
	[ -n "$tx" ] && [ -n "$ty" ] || { echo "pair $x-$y: missing token" >&2; exit 1; }
	post "$y" /api/pair/apply "{\"token\":\"$tx\"}" >/dev/null
	post "$x" /api/pair/apply "{\"token\":\"$ty\"}" >/dev/null
	echo "  paired $x <-> $y"
}

echo "== 3/7 pair the diamond edges =="
pair a  10.0.0.1 r1 10.0.0.2
pair a  10.0.0.1 r2 10.0.0.3
pair b  10.0.0.4 r1 10.0.0.2
pair b  10.0.0.4 r2 10.0.0.3

# wait_route <node> <prefix> <timeout-s>: poll /api/routes for the prefix.
wait_route() {
	i=0
	while [ "$i" -lt "$3" ]; do
		if get "$1" /api/routes | grep -q "\"prefix\":\"$2\""; then return 0; fi
		i=$((i + 1)); sleep 1
	done
	echo "route $2 did not appear on $1 within $3 s" >&2
	get "$1" /api/routes >&2 || true
	return 1
}

echo "== 4/7 wait for convergence =="
wait_route a 10.2.0.0/24 60
wait_route b 10.1.0.0/24 60
wait_route r1 10.1.0.0/24 30
wait_route r2 10.2.0.0/24 30
echo "  routes converged:"
echo "  a:  $(get a /api/routes | tr -d '\n ')"
echo "  b:  $(get b /api/routes | tr -d '\n ')"

echo "== 5/7 ping across the mesh =="
i=0
until docker exec mplink-mesh-a ping -c 1 -W 2 10.2.0.1 >/dev/null 2>&1; do
	i=$((i + 1))
	[ "$i" -ge 15 ] && { echo "PING FAILED (initial)" >&2; exit 1; }
	sleep 1
done
docker exec mplink-mesh-a ping -c 2 -W 2 10.2.0.1

active_relay() { # which relay carries a's route to b's LAN
	route_json=$(get a /api/routes)
	r1_pub=$(get r1 /api/node | sed -n 's/.*"public_key":"\([^"]*\)".*/\1/p')
	case "$route_json" in
	*"\"prefix\":\"10.2.0.0/24\""*"\"next_hop\":\"$r1_pub\""*) echo r1 ;;
	*) echo r2 ;;
	esac
}

VICTIM=$(active_relay)
echo "== 6/7 kill the active relay ($VICTIM), measure failover =="
docker stop "mplink-mesh-$VICTIM" >/dev/null

i=0
until [ "$(active_relay)" != "$VICTIM" ]; do
	i=$((i + 1))
	if [ "$i" -ge "$FAILOVER_LIMIT" ]; then
		echo "FAILOVER exceeded ${FAILOVER_LIMIT}s" >&2
		exit 1
	fi
	sleep 1
done
echo "  failover took ~${i}s (limit ${FAILOVER_LIMIT}s)"

echo "== 7/7 ping again through the surviving relay =="
i=0
until docker exec mplink-mesh-a ping -c 1 -W 2 10.2.0.1 >/dev/null 2>&1; do
	i=$((i + 1))
	[ "$i" -ge 15 ] && { echo "PING FAILED (after failover)" >&2; exit 1; }
	sleep 1
done
docker exec mplink-mesh-a ping -c 2 -W 2 10.2.0.1

echo "MESH ACCEPTANCE OK: diamond routed 10.1.0.0/24 <-> 10.2.0.0/24, failover ~${i}s after kill"
