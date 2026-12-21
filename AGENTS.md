# AGENTS.md

MPLink — Multi-Protocol P2P Mesh & VPN Gateway. Minimal Go VPN gateway: one
static binary + embedded SPA + Alpine Docker image. No external DBs, brokers,
or routing daemons.

## Workflow

- Sprints strictly in order; **stop after each sprint**, report, wait for
  confirmation. Never start Sprint N+1 unprompted.
- Sprint specs live in `docs/sprints/`: load **only the active sprint file**
  into context. Completed sprints (`01`–`07`) are an on-demand archive.
- Each step = working increment: `go build ./...` green + a test or a manual
  smoke scenario.
- Small files per package: `internal/tunnel`, `internal/pairing`,
  `internal/node`, `internal/clients`, `internal/mesh`, `internal/api`
  (SPA under `internal/api/ui`), `internal/store`, `cmd/node`, `cmd/uapiconf`.
- Interfaces + mock tests first, then implementations.
- No `TODO: implement` in delivered code; unfinished work goes to an explicit
  issues list.
- One atomic commit per logical change, meaningful message.
- Adding a dependency requires justification (why stdlib is not enough).
- Public interfaces get English godoc.

## Toolchain

- **Go 1.26**, `CGO_ENABLED=0` everywhere. No cgo, no `unsafe`.
  (awgctrl-go v1.3.2 requires >= 1.26; do not downgrade.)
- Module: `mplink` (local path; no owner fixed yet).
- On hosts without local Go (Windows, the dev box) run checks in Docker
  (`-buildvcs=false` avoids `.git` ownership errors on Linux mounts):

  ```sh
  docker run --rm -v "$PWD":/src -w /src \
    -v mplink-gomod:/go/pkg/mod -v mplink-gocache:/root/.cache/go-build \
    golang:1.26 sh -c 'CGO_ENABLED=0 go build -buildvcs=false ./... && CGO_ENABLED=0 go test -buildvcs=false ./... && go vet -buildvcs=false ./... && test -z "$(gofmt -l .)"'
  ```

- `.gitattributes` forces LF (`* text=auto eol=lf`); do not remove it.
- `-race` needs `CGO_ENABLED=1` (test only); shipped binaries stay 0.

## Dependencies (justified)

- `github.com/advanced-wg/awgctrl-go` — **forked** into `third_party/awgctrl-go`
  (replace directive): upstream v1.3.2 only speaks AWG netlink v2, the 3.x
  kernel module speaks v3 (H1-H4 = packed u32 ranges as u64, u32 keepalive).
  See `third_party/awgctrl-go/FORK.md`. Context API: `wgctrl.New()`,
  `Device(ctx, name)`, `ConfigureDevice(ctx, name, wgtypes.Config)`, `Close()`.
  Obfuscation is device-wide in the 3.x kernel module.
- **awgctrl cannot create interfaces.** Use `netlink.LinkAdd`:
  `&netlink.Wireguard{}` for wg, `&netlink.GenericLink{LinkType: "amneziawg"}`
  for AWG. Userspace AWG (`amneziawg-go`, uapi socket `/var/run/amneziawg`)
  is driven by `cmd/uapiconf`. All need root or `CAP_NET_ADMIN`.
- `github.com/vishvananda/netlink` — links + FIB.
- `go.etcd.io/bbolt` — state only. HTTP, embedding, JSON: stdlib.
- `github.com/skip2/go-qrcode` — pure-Go QR PNGs for client config import.

## Architecture

- `tunnel.TunnelDriver`: `CreateDevice`, `AssignAddress`, `ConfigurePeer`,
  `RemovePeer`, `DeviceStatus`, `PublicKey`, `Close` (`WGDriver`, `AWGDriver`).
  `ErrResolveEndpoint` lets pairing fall back to an endpoint-less peer.
- `pairing.Token` (`MESH1-...`): `{v,n,pub,ep,addr,proto,nid,link,awg,ts}`;
  REST `/api/pair/generate` (re-issues tokens for an existing `link`) and
  `/api/pair/apply` (returns `answer_token` when `endpoint` is set).
- `node.Manager`: primary device + per-link devices (each end takes a `/32`
  from its own `/24` slice of `-link-pool` `10.200.0.0/16` by crc32(nodeID))
  + dedicated per-protocol client devices (`EnsureClientDevice`). Persisted
  in bbolt and restored on startup. Link management: `DeleteLink`,
  `UpdatePeerEndpoint`, `ReconfigureLink` (`DELETE`/`PATCH /api/links/{link}`,
  `POST /api/pair/generate` with an existing `link` + new `proto`/`listen_port`).
- `mesh.Engine`: distance-vector `{prefix, src, seqno, metric, role, name}`
  with `ewma_rtt_us + hops*10000`, split horizon, `3*interval` expiry,
  graceful INF withdrawal; per-neighbor IPIP transit + netlink FIB diff.
  Direct `/32` routes track the link `ifindex` so link recreation
  re-installs them. `Engine.ExitNodes()` discovers reachable exits from the
  selected `0.0.0.0/0` and the origin's tunnel `/32`.
- Native clients (`/api/clients`): static `/32` tunnel peers, not mesh
  members; gateway originates the client subnet. Optional `routes` (`[]CIDR`)
  overrides the rendered `AllowedIPs`.
- `proxy` (`internal/proxy`): optional local SOCKS5 + HTTP-CONNECT listener
  on one port (credentials required on non-loopback binds). Dials the
  selected exit via authenticated `CONNECT /api/proxy/dial` over the mesh
  API, pinning traffic to that exit without iptables/TPROXY. Config in bbolt.
- Embedded SPA (`internal/api/ui`), Bearer auth on `/api/*` and `/metrics`.

## Current sprint

- **Sprint 9 — DONE (v0.2.1)**: diagnostics & NAT pairing. `GET
  /api/diagnostics` + UI panel classify link failures (UDP blocked rx=0,
  NAT dial-in wait, port drift, mesh probe errors). NATed nodes issue
  endpoint-less answer tokens (`POST /api/pair/apply` `nat: true`; `nat` in
  `deploy/chain/pair.sh`). `GET /api/routes` exposes per-link probe `error`.
  Details: `docs/sprints/09-diagnostics.md`.
- **Sprint 10 — PLANNED (next)**: full security audit & hardening (HTTP
  timeouts/rate limits, token expiry/replay, fuzzing, vuln/secret scan,
  `-race`, container hardening). Spec: `docs/sprints/10-security.md`.
- **Archive**: Sprints 1–8 are DONE (2026-12-18); details in
  `docs/sprints/01-foundation.md` … `08-link-mgmt.md`.
