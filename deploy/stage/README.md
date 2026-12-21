# MPLink stage

A reproducible 6-node mesh for manual and scripted testing:

```
                mid3 (18083)
               /    \
  entry ------ mid1  ------ exit
  (18080)      \    /       (18085)
                mid4 (18084)
               + mid2 (18082), cross-linked: mid1-mid4, mid2-mid3, mid2-mid4
```

8 links total: `entry-mid1, entry-mid2, mid1-mid3, mid1-mid4, mid2-mid3,
mid2-mid4, mid3-exit, mid4-exit`.

| node  | tunnel IP   | Web UI (host) | role              |
|-------|-------------|---------------|-------------------|
| entry | 10.10.0.1/24 | http://localhost:18080 | gateway (advertises 192.168.99.0/24) |
| mid1  | 10.10.0.2/24 | http://localhost:18081 | transit |
| mid2  | 10.10.0.3/24 | http://localhost:18082 | transit |
| mid3  | 10.10.0.4/24 | http://localhost:18083 | transit |
| mid4  | 10.10.0.5/24 | http://localhost:18084 | transit |
| exit  | 10.10.0.6/24 | http://localhost:18085 | exit (advertises 0.0.0.0/0, NATs out eth0) |

## Run

```sh
docker compose -f deploy/stage/docker-compose.yml up -d --build
sh deploy/stage/pair.sh [wg|awg]     # default wg; awg needs the amneziawg
                                     # kernel module on the Docker host
sh deploy/stage/verify.sh            # mesh routes + entry -> exit ping
sh deploy/stage/verify-exit.sh       # entry -> 8.8.4.4 through the mesh, mtr
docker compose -f deploy/stage/docker-compose.yml down
```

Notes:

- Client-side and transit nodes drop the Docker bridge default route so the
  learned mesh default (exit role) is actually used; the exit node keeps its
  default and NATs mesh clients out, like a real exit node.
- Protocol is one stack per stage (`PROTO` env / `pair.sh` argument). A node
  runs a single tunnel device, so mixed-protocol links (wg on one edge, awg
  on another) require multi-device support — a future extension; the
  topology and pairing scripts are already link-oriented.
- Each node has `CAP_NET_ADMIN` and `net.ipv4.ip_forward=1` (IPIP transit).
- **Docker Desktop on Windows/macOS:** the Web UIs of nodes that drop the
  bridge default route (entry, mids) become unreachable through the
  published host ports — port-forwarded connections arrive from the
  vpnkit/gvisor range (192.168.65.0/24), and replies need the default
  route that was just deleted. Only the exit node's UI answers. The nodes
  themselves are fine: in-network checks (`docker run --rm --network
  mplink-stage_default alpine:3.20 wget -qO- http://mplink-stage-mid1:8080/api/node`)
  respond. Fix: run the stage with `HOST_LAN` set to the Docker host's
  LAN/vpnkit subnet, e.g. `HOST_LAN=192.168.65.0/24 docker compose ...`
  (on a Linux VM use its real LAN, e.g. `HOST_LAN=192.168.100.0/24`) —
  the entrypoint then keeps a route to that subnet via the bridge gateway
  before dropping the default. Verified on the lab rig: all six
  UIs answer from the LAN.
