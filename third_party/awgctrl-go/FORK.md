# awgctrl-go (MPLink fork)

Fork of [`github.com/advanced-wg/awgctrl-go`](https://github.com/advanced-wg/awgctrl-go)
v1.3.2, vendored via a `replace` directive in the root `go.mod`, because
upstream v1.3.2 (2026-10-16) only speaks the **AmneziaWG 2.0** netlink
protocol while current `amneziawg-linux-kernel-module` (3.x, e.g.
3.1.20261113) speaks **genetlink version 3**.

## Divergences from upstream

- `internal/wglinux/client_linux.go`: `amneziaGenlVersion = 3` (was 2).
- `internal/wglinux/configure_linux.go`:
  - `configAttrs`/`encodePeer` take an `amnezia` flag (family-dependent wire
    format).
  - H1-H4 encode as the kernel's packed u32 range: the u64 attribute is
    `hi<<32 | lo` (`encodeMagicHeader`). Upstream sent a string (2.x); sending
    the bare value would yield the inverted range `[N, 0]` — receivers then
    drop every packet (`u32_range_contains`) and senders randomize headers
    (`u32_range_pick_one`).
  - Peer keepalive interval encodes as u32 for the amnezia family (2.x was
    u16), matching the 3.x `NLA_U32` policy.
- `internal/wglinux/parse_linux.go`:
  - H1-H4 parse the packed u32 range back into `"N"` / `"N-M"` (length-based
    detection keeps 2.x string devices readable).
  - Peer keepalive parses u16 or u32 by payload length.
- `wgtypes/types.go` `GenerateAmneziaParams` uses the "compact" template
  (2026-12): Jc 3-5, junk 10-60 B, S1/S2 padding 10-18 B, standard WG magic
  headers H1-H4 = 1..4. The original full-size template (junk 64-229 B,
  S1/S2 up to 63, random large u32 headers) was observed to be filtered on
  RU DC routes (ТСПУ/DPI), while the compact profile passes; H1-H4 = 1..4
  is safe because junk packets front each initiation. I1-I5 stay nil (2.x
  only); S3/S4 are generated but MPLink callers only send S1/S2.

See `/usr/src/amneziawg-*/{type.h,netlink.c,receive.c,send.c}` for the
kernel-side reference of the packed range encoding.

## Maintenance

If upstream releases a version speaking genl v3, drop this fork and the
`replace` directive. The acceptance tests to re-run:
`PROTO=awg sh scripts/acceptance-pairing.sh` and, under root,
`go test ./internal/tunnel/ -run TestAWGDriverRoot`.
