package api

import (
	"net/http"

	"mplink/internal/mesh"
	"mplink/internal/proxy"
)

type proxyStatusResponse struct {
	Config      proxy.Config    `json:"config"`
	HasPassword bool            `json:"has_password"`
	RunningAddr string          `json:"running_addr,omitempty"`
	Exits       []mesh.ExitNode `json:"exits"`
}

// SetProxy attaches the exit-proxy controller (Sprint 8c) and registers the
// management endpoint plus the mesh-internal exit relay endpoint (guarded by
// the same bearer token as every /api/* route).
func (s *Server) SetProxy(c *proxy.Controller) {
	s.mux.HandleFunc("GET /api/proxy", func(w http.ResponseWriter, r *http.Request) {
		cfg, err := c.Config()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		resp := proxyStatusResponse{Config: cfg, HasPassword: cfg.Password != ""}
		resp.Config.Password = "" // never echo stored credentials
		if addr, ok := c.RunningAddr(); ok {
			resp.RunningAddr = addr
		}
		if s.mesh != nil {
			if src, ok := s.mesh.(interface{ ExitNodes() []mesh.ExitNode }); ok {
				resp.Exits = src.ExitNodes()
			}
		}
		writeJSON(w, http.StatusOK, resp)
	})
	s.mux.HandleFunc("PUT /api/proxy", func(w http.ResponseWriter, r *http.Request) {
		var req proxy.Config
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		// An omitted password keeps the stored one (so the UI does not need
		// to resend it on every toggle).
		if req.Password == "" {
			if prev, err := c.Config(); err == nil {
				req.Password = prev.Password
			}
		}
		if err := c.Save(req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	s.mux.Handle("CONNECT "+proxy.ExitRelayPath, proxy.RelayHandler())
}
