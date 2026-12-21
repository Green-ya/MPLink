// Command node runs the MPLink mesh VPN gateway node.
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"time"

	"mplink/internal/api"
	"mplink/internal/clients"
	"mplink/internal/mesh"
	"mplink/internal/node"
	"mplink/internal/pairing"
	"mplink/internal/proxy"
	"mplink/internal/store"
	"mplink/internal/tunnel"
)

func main() {
	iface := flag.String("iface", "wg0", "tunnel interface name")
	proto := flag.String("proto", pairing.ProtoWG, "tunnel protocol: wg or awg (AmneziaWG)")
	nodeName := flag.String("node-name", "", "node name shown in the API and UI (default: hostname)")
	statePath := flag.String("state", "/var/lib/mplink/state.db", "bbolt state database path")
	listenPort := flag.Int("listen-port", 51820, "WireGuard UDP listen port")
	tunnelAddr := flag.String("tunnel-addr", "", "tunnel IP prefix to assign to the device, e.g. 10.0.0.1/24")
	apiListen := flag.String("api-listen", ":8080", "REST API listen address")
	peerKey := flag.String("peer-pubkey", "", "base64 public key of a peer to add")
	peerAllowedIP := flag.String("peer-allowed-ip", "", "CIDR allowed IP of the peer (requires -peer-pubkey)")
	meshEnabled := flag.Bool("mesh", false, "enable the mesh routing engine")
	meshInterval := flag.Duration("mesh-interval", 10*time.Second, "mesh measurement/advertisement interval (TTL is 3x)")
	advertisePrefix := flag.String("advertise-prefix", "", "comma-separated local prefixes this node serves (gateway role), e.g. 192.168.1.0/24")
	exitNode := flag.Bool("exit-node", false, "advertise a default route 0.0.0.0/0 (internet-exit role)")
	adminToken := flag.String("admin-token", os.Getenv("MPLINK_ADMIN_TOKEN"),
		"bearer token guarding /api/* (env MPLINK_ADMIN_TOKEN; empty disables auth, development mode)")
	clientSubnet := flag.String("client-subnet", "",
		"subnet for native third-party clients, e.g. 10.10.1.0/24 (enables the client configurator; requires -tunnel-addr)")
	linkPool := flag.String("link-pool", "10.200.0.0/16",
		"subnet pool carved into /30 point-to-point link subnets for per-link devices")
	proxyListen := flag.String("proxy-listen", "127.0.0.1:1080",
		"default local SOCKS5/HTTP-CONNECT listen address when the exit proxy is first enabled")
	flag.Parse()

	if (*peerKey == "") != (*peerAllowedIP == "") {
		log.Fatal("-peer-pubkey and -peer-allowed-ip must be given together")
	}

	name := *nodeName
	if name == "" {
		if host, err := os.Hostname(); err == nil && host != "" {
			name = host
		} else {
			name = "mplink-node"
		}
	}

	db, err := store.Open(*statePath)
	if err != nil {
		log.Fatalf("open state store: %v", err)
	}
	defer db.Close()

	// Stable node identity: the mesh routes by it, independent of the
	// per-link tunnel device keys.
	nodeID, _, err := db.GetOrCreateIdentity()
	if err != nil {
		log.Fatalf("node identity: %v", err)
	}

	// Device manager: the primary (-proto) device plus one link device per
	// paired peer link, each with its own protocol (Sprint 7).
	pool, err := netip.ParsePrefix(*linkPool)
	if err != nil {
		log.Fatalf("parse -link-pool: %v", err)
	}
	links := node.NewManager(db, pool, *listenPort, nodeID)
	if err := links.Restore(); err != nil {
		log.Printf("restore devices: %v", err)
	}

	var awgParams *pairing.AWGParams
	if *proto == pairing.ProtoAWG {
		p, err := tunnel.GenerateAWGParams()
		if err != nil {
			log.Fatalf("generate amnezia params: %v", err)
		}
		pp := pairing.AWGParams(p)
		awgParams = &pp
	} else if *proto != pairing.ProtoWG {
		log.Fatalf("unknown -proto %q: want %q or %q", *proto, pairing.ProtoWG, pairing.ProtoAWG)
	}
	primary, err := links.EnsurePrimary(*iface, *proto, *listenPort, *tunnelAddr, awgParams)
	if err != nil {
		log.Fatalf("primary device: %v", err)
	}
	driver := primary.Driver
	log.Printf("device %s (%s) up, public key %s", primary.Name, primary.Proto, driver.PublicKey())

	if *peerKey != "" {
		_, ipnet, err := net.ParseCIDR(*peerAllowedIP)
		if err != nil {
			log.Fatalf("parse -peer-allowed-ip: %v", err)
		}
		peer := tunnel.Peer{PublicKey: *peerKey, AllowedIP: *ipnet}
		if err := driver.ConfigurePeer(primary.Name, peer); err != nil {
			log.Fatalf("configure peer: %v", err)
		}
		log.Printf("peer %s added (allowed-ip %s)", *peerKey, *peerAllowedIP)
	}

	info := api.NodeInfo{Name: name, NodeID: nodeID, Proto: *proto, Role: nodeRole(*advertisePrefix, *exitNode), AWG: awgParams}
	handler := api.NewServer(driver, primary.Name, info)
	handler.SetLinks(links)
	handler.SetAuthToken(*adminToken)
	if *adminToken == "" {
		log.Print("WARNING: API auth disabled (no -admin-token / MPLINK_ADMIN_TOKEN); do not expose this node")
	}

	// Native clients (Sprint 6): static-address endpoints the mesh never
	// sees individually; the whole client subnet is originated as one prefix.
	var clientPrefix netip.Prefix
	var clientMgr *clients.Manager
	if *clientSubnet != "" {
		if *tunnelAddr == "" {
			log.Fatal("-client-subnet requires -tunnel-addr: clients route into the mesh range")
		}
		var err error
		clientPrefix, err = netip.ParsePrefix(*clientSubnet)
		if err != nil {
			log.Fatalf("parse -client-subnet: %v", err)
		}
		mgr, err := clients.NewManager(clientPrefix, db)
		if err != nil {
			log.Fatalf("client manager: %v", err)
		}
		clientMgr = mgr
		// The gateway's own address in the client subnet (.1) installs the
		// connected route so replies to clients leave via the tunnel device,
		// where cryptokey routing picks the right peer.
		gwAddr := mgr.Subnet().Addr().Next()
		if err := driver.AssignAddress(primary.Name, net.IPNet{
			IP:   gwAddr.AsSlice(),
			Mask: net.CIDRMask(clientPrefix.Bits(), clientPrefix.Addr().BitLen()),
		}); err != nil {
			log.Fatalf("assign client-subnet gateway address: %v", err)
		}
		// Client configs route the mesh range plus everything this node
		// serves through the tunnel.
		allowed, err := clientAllowed(*tunnelAddr, *advertisePrefix, *exitNode)
		if err != nil {
			log.Fatalf("client allowed IPs: %v", err)
		}
		handler.SetClients(mgr, clients.View{
			PublicKey:  driver.PublicKey(),
			Proto:      *proto,
			AWG:        awgParams,
			AllowedIPs: allowed,
		})
		handler.SetClientRouter(node.ClientRoutes{})
		// Re-apply persisted clients: devices are recreated empty on start,
		// so every client peer (and the host route for clients on
		// non-primary devices) must be configured again.
		restoreClients(links, mgr)
		log.Printf("native clients enabled in %s (gateway %s)", clientPrefix, gwAddr)
	}
	// Node state backup/restore (Sprint 7): identity + devices + clients.
	handler.SetBackup(db, func() { restoreClients(links, clientMgr) })

	_, apiPortStr, err := net.SplitHostPort(*apiListen)
	if err != nil {
		log.Fatalf("parse -api-listen: %v", err)
	}
	apiPort, err := strconv.Atoi(apiPortStr)
	if err != nil {
		log.Fatalf("parse -api-listen port: %v", err)
	}

	var engine *mesh.Engine
	if *meshEnabled {
		origins, err := parseOrigins(*advertisePrefix, *exitNode)
		if err != nil {
			log.Fatalf("parse -advertise-prefix: %v", err)
		}
		// The mesh dataplane tunnels transit traffic over IPIP to the next
		// hop; the local end of those tunnels needs our own tunnel IP.
		if *tunnelAddr == "" {
			log.Fatal("-mesh requires -tunnel-addr: the node needs a tunnel IP for transit tunnels")
		}
		ip, _, err := net.ParseCIDR(*tunnelAddr)
		if err != nil {
			log.Fatalf("parse -tunnel-addr: %v", err)
		}
		selfAddr, ok := netip.AddrFromSlice(ip)
		if !ok {
			log.Fatalf("parse -tunnel-addr: bad address %q", ip)
		}
		selfAddr = selfAddr.Unmap()
		// Always originate the own tunnel host route: non-neighbor nodes
		// must reach us through the relay, not via the connected /24
		// (their cryptokey routing has no direct peer for our IP).
		origins = append(origins, netip.PrefixFrom(selfAddr, selfAddr.BitLen()))
		if clientPrefix.IsValid() {
			// Native clients share one static originated prefix; the mesh
			// routes it via this gateway, cryptokey routing splits clients.
			origins = append(origins, clientPrefix)
		}
		engine = mesh.NewEngine(mesh.Config{
			SelfID:    nodeID,
			Interval:  *meshInterval,
			Originate: origins,
			Role:      info.Role,
			Name:      info.Name,
		}, peerSourceFunc(func() ([]mesh.Neighbor, error) {
			return meshNeighbors(links, clientMgr)
		}), &mesh.HTTPTransport{Port: apiPort, Token: *adminToken}, mesh.NewNetlinkDataplane(primary.Name, selfAddr))
		handler.SetMesh(engine)
		engine.Start(context.Background())
		defer engine.Stop()
		log.Printf("mesh routing enabled (role %s, %d originated prefixes, interval %s)",
			info.Role, len(origins), *meshInterval)
	}

	// Exit proxy (Sprint 8c): local SOCKS5/HTTP-CONNECT listener dialed via
	// the chosen mesh exit node; the relay endpoint also works without -mesh
	// so an exit node serves proxied traffic from its own underlay default.
	proxySrv := proxy.NewServer()
	proxySrvCfg, _, err := db.Proxy()
	if err != nil {
		log.Fatalf("proxy config: %v", err)
	}
	if proxySrvCfg.Listen == "" {
		proxySrvCfg.Listen = *proxyListen
	}
	proxySrc := interface{ ExitNodes() []mesh.ExitNode }(nil)
	if engine != nil {
		proxySrc = engine
	}
	proxyCtrl := proxy.NewController(db, proxySrv, proxySrc, apiPort, *adminToken)
	if err := proxyCtrl.Save(proxySrvCfg); err != nil {
		log.Fatalf("save proxy config: %v", err)
	}
	proxyCtrl.Run(context.Background(), 10*time.Second)
	handler.SetProxy(proxyCtrl)

	log.Printf("node %q: REST API listening on %s", name, *apiListen)
	log.Fatal(http.ListenAndServe(*apiListen, handler))
}
