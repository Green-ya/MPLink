package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// ExitRelayPath is the mesh-internal CONNECT endpoint on an exit node.
const ExitRelayPath = "/api/proxy/dial"

// NewMeshDialer returns a DialFunc that tunnels outbound connections through
// the exit node's tunnel IP at exitAddr via its authenticated HTTP CONNECT
// relay endpoint. If exitAddr is empty, it dials directly from this host.
func NewMeshDialer(exitAddr string, apiPort int, token string) DialFunc {
	return func(ctx context.Context, target string) (net.Conn, error) {
		if exitAddr == "" {
			var d net.Dialer
			d.Timeout = 10 * time.Second
			return d.DialContext(ctx, "tcp", target)
		}
		relayAddr := net.JoinHostPort(exitAddr, fmt.Sprint(apiPort))
		var d net.Dialer
		d.Timeout = 10 * time.Second
		conn, err := d.DialContext(ctx, "tcp", relayAddr)
		if err != nil {
			return nil, fmt.Errorf("dial exit relay %s: %w", relayAddr, err)
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		} else {
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodConnect,
			"http://"+relayAddr+ExitRelayPath+"?target="+target, nil)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		req.Host = target
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if err := req.Write(conn); err != nil {
			_ = conn.Close()
			return nil, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			_ = conn.Close()
			return nil, fmt.Errorf("exit relay: HTTP %d", resp.StatusCode)
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	}
}

// RelayHandler serves CONNECT ExitRelayPath?target=host:port on an exit node.
// The API server enforces bearer-token auth before this handler runs.
func RelayHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		target := r.URL.Query().Get("target")
		if _, _, err := net.SplitHostPort(target); err != nil {
			http.Error(w, "invalid target", http.StatusBadRequest)
			return
		}
		var d net.Dialer
		d.Timeout = 10 * time.Second
		upstream, err := d.DialContext(r.Context(), "tcp", target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		defer conn.Close()
		defer upstream.Close()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		if err := rw.Flush(); err != nil {
			return
		}
		if err := drainBuffered(rw.Reader, upstream); err != nil {
			return
		}
		bidirectionalCopy(conn, conn, upstream)
	})
}

func drainBuffered(br *bufio.Reader, upstream net.Conn) error {
	if br.Buffered() > 0 {
		_, err := io.CopyN(upstream, br, int64(br.Buffered()))
		return err
	}
	return nil
}
