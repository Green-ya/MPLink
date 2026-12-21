# Sprint 7 — Multi-protocol links (DONE, accepted 2026-12-18)

- Per-link devices (`internal/node.Manager`): mixed WG/AWG links on one node;
  stable node ID; each end takes a `/32` from its own `/24` slice of
  `-link-pool` (default `10.200.0.0/16`, by crc32(nodeID)); main-table `/32`
  routes, no policy routing.
- Per-protocol native clients on dedicated devices (`EnsureClientDevice`,
  `POST /api/clients` `proto`, per-client `/32` routes, startup re-apply).
- Custom `listen_port` for link and client devices (`node.ErrPort` → 400).
- UI: Devices panel, proto badges (peers/links/topology), proto and port
  selectors; node backup/restore (`GET`/`POST /api/backup`, `?force=1` to
  overwrite non-empty state).
- Manual two-node pairing: `POST /api/pair/apply` with `endpoint` returns
  `answer_token` for the same `link`; Generate can target an existing
  pending/re-share link; unresolvable peer endpoint
  (`tunnel.ErrResolveEndpoint`) falls back to an endpoint-less peer with a
  non-fatal warning (v0.1.1, NATed stage ↔ public VPS).
- Stage state in per-node named volumes `/var/lib/mplink` (survives rebuilds,
  wiped by `down -v`); idempotent `pair.sh`; entry publishes UDP 51820–51830
  for external native clients; standalone VPS compose in `deploy/node/`.
- Images `yaroslavgreen/mplink:0.1.0`, `:0.1.1`, `:latest` (~18.4 MB) pushed;
  git tags `v0.1.0`, `v0.1.1`.

Acceptance PASSED on the lab rig (amneziawg DKMS 3.1.20261113):
`HOST_LAN=<lan> sh scripts/acceptance-multilink.sh` — fresh stage, mixed
diamond (entry-mid1 AWG:52901 + mid4-exit AWG, rest WG), convergence,
mid1 kill/recover, then an e2e AWG native client: rendered config (Jc/H1-H4)
brought up in Alpine via `amneziawg-go` v3.1.20261116 (foreground; uapi
socket dir `/var/run/amneziawg`) configured by `cmd/uapiconf` through the
forked awgctrl-go. External native client test from the owner's Windows
machine also passed (tracert through the mesh).
