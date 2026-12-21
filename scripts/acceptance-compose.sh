#!/bin/sh
# Sprint 5 acceptance: `docker compose up` raises a 3-node mesh (a -- b -- c),
# then a reaches c's LAN prefix through b. Tears the stack down at the end.
#
# Run on a Linux Docker host (the mesh dataplane needs kernel IPIP/policy
# routing; Docker Desktop on Windows is not supported for live mesh).
set -eu

export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."

CONVERGENCE=${CONVERGENCE:-25} # seconds; interval 5 s, TTL 3x

down() { docker compose down -v >/dev/null 2>&1 || true; }
trap down EXIT
down

echo "== 1/4 docker compose up --build =="
docker compose up -d --build

echo "== 2/4 wait for the pair service =="
rc=$(docker wait mplink-pair)
docker logs mplink-pair
if [ "$rc" != "0" ]; then
	echo "ACCEPTANCE FAIL: pair service exited with $rc" >&2
	exit 1
fi

echo "== 3/4 wait for mesh convergence (${CONVERGENCE}s) =="
sleep "$CONVERGENCE"

echo "== 4/4 ping a -> 10.2.0.1 (c's LAN) through the mesh =="
if docker exec mplink-a ping -c 3 -W 2 10.2.0.1; then
	echo "ACCEPTANCE OK: a reaches c through b"
else
	echo "ACCEPTANCE FAIL: a cannot reach c" >&2
	exit 1
fi
