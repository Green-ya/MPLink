#!/bin/sh
# End-to-end internet-exit test for the stage: entry sends traffic to
# 8.8.4.4, the mesh carries it through the diamond to the exit node, and
# the exit forwards it (in the stage the Docker bridge NATs it to the
# host's internet). mtr, run in a sidecar sharing entry's network
# namespace, shows which mesh nodes participate in the path.
#
# Prereqs: stage up + paired (docker-compose.yml, pair.sh), mesh converged.
set -eu

echo "== route to 8.8.4.4 on entry (expect via an mpl-* tunnel) =="
docker exec mplink-stage-entry ip route get 8.8.4.4 || true

echo "== ping 8.8.4.4 from entry through the exit node =="
if docker exec mplink-stage-entry ping -c 3 -W 3 8.8.4.4; then
	echo "EXIT ROUTE OK: entry reaches the internet through the mesh"
else
	echo "EXIT ROUTE FAIL" >&2
	exit 1
fi

echo "== mtr entry -> 8.8.4.4 (mesh nodes show up as hops) =="
docker run --rm --net=container:mplink-stage-entry --cap-add NET_RAW \
	alpine:3.20 sh -c \
	'apk add -q mtr >/dev/null 2>&1 && mtr -n -c 3 -r 8.8.4.4 || echo "mtr unavailable"'
