# Sprint 9 — Diagnostics & NAT pairing (DONE, 2026-12-18)

Owner report: pairing tokens succeed across hosts, but links stay `down`
with no explanation; NATed nodes without a public IP could not issue an
answer token.

## Scope & changes

- **NAT pairing (endpoint-less answer tokens):**
  - `pairing.Token` allows an empty `ep` field.
  - `POST /api/pair/apply` accepts `nat: true`: returns an answer token for
    the same link with `ep: ""`, so the public side configures an
    endpoint-less peer and learns the NAT mapping on the first incoming
    handshake (WireGuard roaming).
  - Empty endpoint on token generation now stays `""` instead of `":port"`.
  - UI: "No public IP (behind NAT)" checkbox in the Apply form;
    `deploy/chain/pair.sh` accepts `nat` as a node IP.
- **Telemetry:**
  - `tunnel.Status` / `tunnel.Peer` expose kernel `ListenPort`,
    `LastHandshake`, `ReceiveBytes`, `TransmitBytes`.
  - `GET /api/peers` returns `last_handshake`, `rx_bytes`, `tx_bytes`.
  - `mesh.Engine` records the last probe failure per neighbor (`error` in
    `GET /api/routes` — e.g. `HTTP 401` token mismatch, dial timeout).
- **Diagnostics:**
  - `GET /api/diagnostics` inspects every device and classifies common
    failures: UDP blocked/misrouted (tx > 0, rx = 0), waiting for NAT dial-in,
    stale handshake (> 3 min), kernel/state listen-port drift, pending
    pairing, and mesh API probe failures (with an admin-token hint when the
    tunnel handshake itself succeeds).
  - Embedded UI: "Link diagnostics" panel under Devices + probe error tooltips
    on down Mesh links.

## Verification

- Unit tests for NAT pairing, `classifyLink` and `/api/diagnostics`.
- Live check on the owner's `mplink-entry` pinpointed the stalled AWG link
  (`tx > 0, rx = 0` to the remote endpoint) and a pending unpaired device.
