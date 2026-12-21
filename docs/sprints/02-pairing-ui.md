# Sprint 2 — Pairing + UI (DONE)

- `internal/pairing`: `MESH1-<base64url(JSON)>` token encode/decode + validation.
- `internal/api`: `POST /api/pair/generate`, `POST /api/pair/apply`,
  `GET /api/peers`, `GET /api/node`.
- Embedded SPA (`internal/api/ui`): peer list, pairing forms, node identity
  with name-derived color theme.

Acceptance PASSED (wg): `scripts/acceptance-pairing.sh` (optional UI ports
`PORT_A=18080 PORT_B=18081`).
