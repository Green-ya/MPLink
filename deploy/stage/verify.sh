#!/bin/sh
# Verify the stage (deploy/stage/docker-compose.yml): wait for mesh
# convergence, then print each node's route table and ping entry -> exit
# through the diamond.
set -eu

API=http://127.0.0.1:8080
# Must match MPLINK_ADMIN_TOKEN the stage runs with (compose default below).
TOKEN=${TOKEN:-stage-admin-token}

echo "== waiting for mesh convergence (3 x 10 s interval + slack) =="
sleep 40

echo "== routes per node =="
for n in entry mid1 mid2 mid3 mid4 exit; do
	echo "--- $n"
	docker exec "mplink-stage-$n" wget -qO- --header="Authorization: Bearer $TOKEN" "$API/api/routes"
	echo
done

echo "== ping entry -> exit (10.10.0.6) through the mesh =="
if docker exec mplink-stage-entry ping -c 3 -W 2 10.10.0.6; then
	echo "STAGE OK: entry reaches exit through the diamond"
else
	echo "STAGE FAIL: entry cannot reach exit" >&2
	exit 1
fi
