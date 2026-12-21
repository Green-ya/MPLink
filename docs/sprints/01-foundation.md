# Sprint 1 — Foundation (DONE)

- Go module `mplink` (Go >= 1.26, `CGO_ENABLED=0`), dependencies wired
  (`awgctrl-go`, `vishvananda/netlink`, `bbolt`, `skip2/go-qrcode`).
- `cmd/node` flags: `-iface`, `-state`, `-listen-port`, `-peer-pubkey`,
  `-peer-allowed-ip`.
- `internal/store`: bbolt DB with automatic state directory creation.
- `internal/tunnel`: `TunnelDriver` interface, `WGDriver` with key generation
  and `LinkSetUp`; mock unit tests and root-gated acceptance test.

Acceptance PASSED: device created and up, peer visible via `DeviceStatus`
(`wg show` equivalent) under root; mock unit tests green.
