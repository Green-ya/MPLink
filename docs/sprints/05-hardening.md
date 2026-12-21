# Sprint 5 — Hardening v1.0 (DONE)

- API auth: single admin bearer token (`-admin-token` / `MPLINK_ADMIN_TOKEN`;
  empty = dev mode with warning); constant-time middleware guards `/api/*` and
  `/metrics`; UI login overlay stores the token in localStorage; mesh
  HTTPTransport authenticates with the same token.
- Graceful-stop withdrawal: `Engine.Stop` broadcasts INF retractions for
  originated + re-advertised routes (request-seqno deliberately skipped).
- Topology view: link probe carries neighbor name/role; SVG star in the UI.
- `/metrics` in Prometheus text format.
- Multi-stage root `Dockerfile` (Alpine 3.20, ~17 MB), root `docker-compose.yml`
  with 3 nodes + one-shot pairing.

Acceptance PASSED on the lab rig: `scripts/acceptance-compose.sh`.
