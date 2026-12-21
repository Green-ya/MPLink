# Sprint 3 — AmneziaWG (DONE)

- `AWGDriver` with Amnezia obfuscation params; `-proto wg|awg` branching in
  `cmd/node`; `-node-name`; `GET /api/node`.
- AWG params adopted from pairing tokens on apply (`AWGParamSetter`).
- Forked `awgctrl-go` (`third_party/awgctrl-go`, see `FORK.md`): upstream
  v1.3.2 speaks only AWG 2.0 netlink v2, while the 3.x kernel module requires
  netlink v3 (H1-H4 packed u32 ranges as u64, u32 keepalive).

Acceptance PASSED on Linux with `amneziawg` 3.1 DKMS module:
`PROTO=awg sh scripts/acceptance-pairing.sh` pairs two containers and pings.
Root test `TestAWGDriverRoot` green in a `CAP_NET_ADMIN` container.
