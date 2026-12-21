package proxy

import (
	"context"
	"fmt"
	"sync"
	"time"

	"mplink/internal/mesh"
)

// ConfigStore persists the proxy configuration.
type ConfigStore interface {
	PutProxy(cfg Config) error
	Proxy() (Config, bool, error)
}

// Controller reconciles the persisted proxy configuration with the mesh's
// currently reachable exit nodes.
type Controller struct {
	db      ConfigStore
	srv     *Server
	source  interface{ ExitNodes() []mesh.ExitNode }
	apiPort int
	token   string

	mu   sync.Mutex
	want string // active "listen|exitAddr" signature
}

// NewController builds a proxy controller. The relay handler is registered
// separately on every node via RelayHandler.
func NewController(db ConfigStore, srv *Server, source interface{ ExitNodes() []mesh.ExitNode }, apiPort int, token string) *Controller {
	return &Controller{db: db, srv: srv, source: source, apiPort: apiPort, token: token}
}

// Config returns the saved configuration (or defaults when unset).
func (c *Controller) Config() (Config, error) {
	cfg, ok, err := c.db.Proxy()
	if err != nil {
		return Config{}, err
	}
	if !ok {
		cfg = Config{Listen: "127.0.0.1:1080"}
	}
	return cfg, nil
}

// Save validates and persists cfg, then reconciles the listener.
func (c *Controller) Save(cfg Config) error {
	if err := c.db.PutProxy(cfg); err != nil {
		return err
	}
	return c.Reconcile()
}

// Reconcile starts, re-targets or stops the local listener to match the
// saved configuration and the reachable exits.
func (c *Controller) Reconcile() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	cfg, err := c.Config()
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		if c.want != "" {
			_ = c.srv.Apply(Config{Enabled: false}, nil)
			c.want = ""
		}
		return nil
	}
	exitAddr := ""
	var exits []mesh.ExitNode
	if c.source != nil {
		exits = c.source.ExitNodes()
	}
	if cfg.ExitNodeID != "" {
		for _, ex := range exits {
			if ex.NodeID == cfg.ExitNodeID {
				exitAddr = ex.Addr
				break
			}
		}
		if exitAddr == "" {
			return fmt.Errorf("proxy: exit node %s is not currently reachable in the mesh", cfg.ExitNodeID)
		}
	} else if len(exits) > 0 {
		exitAddr = exits[0].Addr
	}

	sig := fmt.Sprintf("%+v|%s", cfg, exitAddr)
	if sig == c.want {
		return nil
	}
	if err := c.srv.Apply(cfg, NewMeshDialer(exitAddr, c.apiPort, c.token)); err != nil {
		return err
	}
	c.want = sig
	return nil
}

// RunningAddr returns the bound listener address when the proxy is active.
func (c *Controller) RunningAddr() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.srv.Running()
}

// Run reconciles on startup and periodically as mesh exits come and go.
func (c *Controller) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	go func() {
		_ = c.Reconcile()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				c.srv.Close()
				return
			case <-t.C:
				_ = c.Reconcile()
			}
		}
	}()
}
