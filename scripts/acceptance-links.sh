#!/bin/sh
# Sprint 8a acceptance: link management (peer endpoint edit, wg -> awg
# protocol/port reconfigure with token re-issue, and link deletion) against
# the running stage. Creates and removes a scratch link between entry and
# mid2 without touching the stage's diamond links.
#
# Prerequisites: stage up (deploy/stage). Runs on the stage Docker host.
set -eu

TOKEN=${TOKEN:-stage-admin-token}
PORT_A=${PORT_A:-18080}
PORT_B=${PORT_B:-18082}
AUTH="Authorization: Bearer $TOKEN"
API_A="http://127.0.0.1:$PORT_A"
API_B="http://127.0.0.1:$PORT_B"

jget() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
post() { curl -sf -X POST -H "$AUTH" -H 'Content-Type: application/json' -d "$2" "$1"; }

cleanup() {
	curl -s -X DELETE -H "$AUTH" "$API_A/api/links/$LINK" >/dev/null || true
	curl -s -X DELETE -H "$AUTH" "$API_B/api/links/$LINK" >/dev/null || true
}
trap cleanup EXIT

echo "== 1/5 create scratch wg link entry <-> mid2 =="
GEN=$(post "$API_A/api/pair/generate" \
	'{"name":"entry","endpoint":"mplink-stage-entry:51821","proto":"wg"}')
LINK=$(echo "$GEN" | jget 'd["link"]')
TOK=$(echo "$GEN" | jget 'd["token"]')
post "$API_B/api/pair/apply" "{\"token\":\"$TOK\"}" >/dev/null
GEN_B=$(post "$API_B/api/pair/generate" \
	"{\"name\":\"mid2\",\"endpoint\":\"mplink-stage-mid2:51821\",\"proto\":\"wg\",\"link\":\"$LINK\"}")
post "$API_A/api/pair/apply" "{\"token\":\"$(echo "$GEN_B" | jget 'd["token"]')\"}" >/dev/null
echo "link $LINK up on both ends"

echo "== 2/5 edit remote peer endpoint =="
EP=$(curl -sf -X PATCH -H "$AUTH" -H 'Content-Type: application/json' \
	-d '{"peer_endpoint":"mplink-stage-mid2:51821"}' "$API_A/api/links/$LINK" | jget 'd["peer"]["endpoint"]')
[ "$EP" = "mplink-stage-mid2:51821" ] || { echo "unexpected endpoint: $EP" >&2; exit 1; }

echo "== 3/5 reconfigure link to awg on UDP 52915 with token re-issue =="
GEN=$(post "$API_A/api/pair/generate" \
	"{\"name\":\"entry\",\"endpoint\":\"mplink-stage-entry:52915\",\"proto\":\"awg\",\"link\":\"$LINK\",\"listen_port\":52915}")
TOK=$(echo "$GEN" | jget 'd["token"]')
ANS=$(post "$API_B/api/pair/apply" "{\"token\":\"$TOK\",\"endpoint\":\"mplink-stage-mid2:51821\"}")
ANS_TOK=$(echo "$ANS" | jget 'd["answer_token"]')
[ "$(echo "$ANS" | jget 'd["peer"]["proto"]')" = "awg" ] || { echo "mid2 did not switch to awg" >&2; exit 1; }
post "$API_A/api/pair/apply" "{\"token\":\"$ANS_TOK\"}" >/dev/null
sleep 12
docker exec mplink-stage-entry ping -c 2 -W 2 10.10.0.3 >/dev/null

echo "== 4/5 delete link on both ends =="
curl -sf -X DELETE -H "$AUTH" "$API_A/api/links/$LINK" >/dev/null
curl -sf -X DELETE -H "$AUTH" "$API_B/api/links/$LINK" >/dev/null
for p in $PORT_A $PORT_B; do
	if curl -s -H "$AUTH" "http://127.0.0.1:$p/api/node" | grep -q "$LINK"; then
		echo "deleted link $LINK still present on port $p" >&2
		exit 1
	fi
done

echo "== 5/5 second delete returns 404 =="
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "$AUTH" "$API_A/api/links/$LINK")
[ "$code" = "404" ] || { echo "want 404, got $code" >&2; exit 1; }
trap - EXIT
echo "ACCEPTANCE OK: link edit, wg->awg re-issue and delete"
