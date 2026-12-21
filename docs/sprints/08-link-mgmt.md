# Sprint 8 — Link management + client routes + exit proxy (DONE, 2026-12-18)

Owner requests 2026-12-15 / 2026-12-18. Planned in order: 8a → 8b → 8c.

## 8a. Link management — DONE

- Delete a link (`DELETE /api/links/{link}` + UI): removes the netlink
  interface (`TunnelDriver.DeleteDevice`), its peers/routes, and the bbolt
  record; the mesh engine withdraws routes and IPIP transit on the next tick.
  Stale smoke-test links on `mplink-stage-mid1` cleaned up on the dev box.
- Edit the remote peer endpoint on a live link (`PATCH /api/links/{link}`
  `{"peer_endpoint": "host:port"}`; empty clears it to dial-in mode).
- Change own `listen_port` and/or protocol (`wg` ↔ `awg`) via
  `POST /api/pair/generate` with `link` + new `proto`/`listen_port`:
  recreates the interface in place (keeping keys/address, with rollback on
  failure) and returns a re-issued token. Applying it on the peer switches
  the peer's link device too. `NetlinkDataplane` tracks the link `ifindex`
  so the direct `/32` route is re-installed after interface recreation.
- UI: Edit/Delete actions in the Devices panel + Manage link form.
- Verified live on the dev box: `sh scripts/acceptance-links.sh` (plus manual
  `wg ↔ awg:52902` switch and ping with zero packet loss).

## 8b. Per-client route list — DONE

- `POST /api/clients` accepts an optional explicit `routes` (`[]CIDR`) for the
  rendered config instead of the automatic "tunnel /24 + gateway prefix (+
  0.0.0.0/0 when the gateway is exit)". Prefixes are validated, masked and
  deduplicated (max 64), persisted in `ClientRecord.Routes` (backward
  compatible, `BackupVersion` stays 1) and validated on backup restore.
- UI: "Custom routes (AllowedIPs)" toggle with checkboxes over prefixes
  currently known to the mesh (this node's originated prefixes pre-checked)
  plus free-form comma-separated CIDR entries; clients list marks custom
  route sets.
- Verified on the stage: custom client renders `AllowedIPs = 10.10.0.6/32,
  10.10.0.1/32`; default client keeps automatic routes.
- Motivation: several exit nodes with different networks behind each;
  internet behind a third one that the proxy should point at.
- Design note: client config `AllowedIPs` is the steering mechanism; pinning
  a flow to a SPECIFIC exit when several advertise `0.0.0.0/0` is mesh-level
  policy and requires a separate route-preference design.

## 8c. Exit proxy port — DONE

- Local SOCKS5 + HTTP-CONNECT listener on one port (`internal/proxy`, stdlib
  only — sing-box's GPL-3.0 avoided). Config persisted in bbolt
  (`enabled`, `listen`, `exit_node_id`, `username`, `password`).
- Exit discovery: mesh advertisements carry optional `role`/`name`;
  `Engine.ExitNodes()` resolves every reachable `0.0.0.0/0` origin to its
  originated tunnel `/32` (works across multiple hops).
- Dial path: the local proxy opens an authenticated
  `CONNECT /api/proxy/dial?target=...` over the mesh to the chosen exit
  node's API, which dials the target from its own underlay default route and
  pipes bytes. Pins traffic to the chosen exit even when several exits
  advertise `0.0.0.0/0` or the local node has its own internet uplink.
- Security baseline: disabled by default; non-loopback listen addresses
  require username/password (SOCKS5 user/pass + HTTP Basic proxy auth);
  `/api/proxy/dial` is guarded by the admin Bearer token.
- Verified live on the dev box (`scripts/acceptance-proxy.sh`): SOCKS5 and
  HTTPS-over-CONNECT from a peer container return the exit node's external
  IP; wrong credentials are rejected.

## Acceptance

- Unit + mock tests for all new endpoints; `go build`, `go test`, `go vet`,
  `gofmt` clean.
- Live stage verification on Linux: delete stale links, edit endpoint/port,
  switch a link `wg ↔ awg` with token re-issue, client with custom routes,
  proxied request through a chosen exit node.
