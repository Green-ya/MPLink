# Sprint 4 — Mesh Router Engine (DONE)

- `RouteTable`: entry `{prefix, source_node_id, seqno, metric, next_hop}`;
  feasibility `metric==INF || no entry || seqno>stored || (seqno==stored &&
  metric<stored)`; metric `ewma_rtt_us + hops*10000`; expiry after
  `3*interval`; split horizon.
- REST table exchange over the tunnels; per-neighbor IPIP transit devices
  (`mpl-<crc32>`) layered on the tunnel link; main-table /32 routes to direct
  neighbors; FIB sync as a netlink diff (`RouteAdd`/`RouteDel`).

Acceptance PASSED on the diamond stage (`deploy/stage/verify.sh`,
`verify-exit.sh`): entry→exit via IPIP transit, mtr shows relay hops,
failover < 30 s.
