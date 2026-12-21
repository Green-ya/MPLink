# Sprint 10 — Security audit & hardening (PLANNED)

Owner request 2026-12-18, scheduled right after Sprint 8. Runs after the
proxy and link-editing surface lands so the audit covers the full codebase.

## Scope

- **HTTP server resilience:** `http.ListenAndServe` in `cmd/node/main.go`
  currently has no timeouts — add `ReadHeaderTimeout`, `ReadTimeout`,
  `WriteTimeout`, `IdleTimeout` (Slowloris mitigation) and request rate
  limits on sensitive endpoints.
- **Auth & tokens:** pairing token expiry / replay protection (`ts` field is
  currently not checked for age), admin token handling, audit of private-key
  exposure paths (QR PNG, backup JSON, logs, error messages).
- **Input validation & fuzzing:** fuzz `pairing.Decode`, backup restore and
  config renderers; check path traversal, CIDR/endpoint edge cases and
  resource exhaustion.
- **Dependency & secret scanning:** `govulncheck`, git history secret scan,
  verify license compatibility (no copyleft deps).
- **Concurrency & container:** `go test -race` on core packages (test-only
  `CGO_ENABLED=1`), container hardening (`CAP_NET_ADMIN` scope, read-only
  rootfs where feasible, non-root API user evaluation).
- **Threat model:** document unauthenticated vs bearer-gated endpoints, mesh
  trust assumptions (compromised neighbor), UDP amplification posture, and
  proxy abuse prevention.

## Deliverables

- Findings list with severity; fixes for confirmed issues; automated tests
  covering each fix; updated security notes in `README.md`.
