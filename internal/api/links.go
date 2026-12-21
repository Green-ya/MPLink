package api

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"mplink/internal/node"
)

// linkPatchRequest updates a live link. peer_endpoint replaces the remote
// peer's UDP endpoint (host:port); an empty string clears it so this node
// waits for the remote side to dial in.
type linkPatchRequest struct {
	PeerEndpoint *string `json:"peer_endpoint"`
}

type linkResponse struct {
	Link       string   `json:"link"`
	Iface      string   `json:"iface"`
	Proto      string   `json:"proto"`
	ListenPort int      `json:"listen_port"`
	Peer       peerJSON `json:"peer"`
	Warning    string   `json:"warning,omitempty"`
}

func (s *Server) registerLinkRoutes() {
	s.mux.HandleFunc("DELETE /api/links/{link}", s.handleLinkDelete)
	s.mux.HandleFunc("PATCH /api/links/{link}", s.handleLinkPatch)
}

// handleLinkDelete removes a pairing link device, its kernel interface and
// its persisted record. The mesh engine withdraws its routes and IPIP tunnel
// on the next reconciliation tick.
func (s *Server) handleLinkDelete(w http.ResponseWriter, r *http.Request) {
	link := r.PathValue("link")
	if err := s.links.DeleteLink(link); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, node.ErrLinkNotFound) {
			code = http.StatusNotFound
		}
		writeError(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleLinkPatch updates the remote peer endpoint of a paired link.
func (s *Server) handleLinkPatch(w http.ResponseWriter, r *http.Request) {
	link := r.PathValue("link")
	var req linkPatchRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.PeerEndpoint == nil {
		writeError(w, http.StatusBadRequest, "peer_endpoint is required")
		return
	}
	endpoint := strings.TrimSpace(*req.PeerEndpoint)
	if endpoint != "" {
		if _, _, err := net.SplitHostPort(endpoint); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("peer_endpoint must be host:port: %v", err))
			return
		}
	}
	dev, err := s.links.UpdatePeerEndpoint(link, endpoint)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, node.ErrLinkNotFound) {
			code = http.StatusNotFound
		} else if strings.Contains(err.Error(), "has no peer yet") {
			code = http.StatusConflict
		}
		writeError(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, linkResponse{
		Link:       dev.LinkID,
		Iface:      dev.Name,
		Proto:      dev.Proto,
		ListenPort: dev.ListenPort,
		Peer: peerJSON{
			PublicKey: dev.PeerPubKey,
			Endpoint:  dev.PeerEndpoint,
			AllowedIP: dev.PeerAddr,
			Iface:     dev.Name,
			Proto:     dev.Proto,
		},
		Warning: dev.Warning,
	})
}

// linkErrorCode maps device-manager errors to HTTP status codes.
func linkErrorCode(err error) int {
	switch {
	case errors.Is(err, node.ErrLinkNotFound):
		return http.StatusNotFound
	case errors.Is(err, node.ErrPort):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}
