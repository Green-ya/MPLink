// Package proxy implements MPLink's optional local SOCKS5 / HTTP-CONNECT
// exit proxy (Sprint 8c). Both protocols share one TCP listener; outbound
// connections are dialed through the selected mesh exit node so a flow is
// pinned to that exit even when several exits advertise a default route.
package proxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DialFunc opens a connection to target ("host:port") via the chosen exit.
type DialFunc func(ctx context.Context, target string) (net.Conn, error)

// Config describes the local proxy listener.
type Config struct {
	Enabled    bool   `json:"enabled"`
	Listen     string `json:"listen"` // e.g. 127.0.0.1:1080
	ExitNodeID string `json:"exit_node_id,omitempty"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
}

// Server runs the local proxy listener and swaps its configuration live.
type Server struct {
	mu   sync.Mutex
	ln   net.Listener
	cfg  Config
	dial DialFunc
}

// NewServer returns a stopped proxy server.
func NewServer() *Server { return &Server{} }

// Apply stops any previous listener and starts listening with cfg when
// cfg.Enabled is true. A non-loopback listen address requires credentials.
func (s *Server) Apply(cfg Config, dial DialFunc) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		_ = s.ln.Close()
		s.ln = nil
	}
	if !cfg.Enabled {
		return nil
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:1080"
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return fmt.Errorf("proxy: invalid listen address: %w", err)
	}
	if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && host != "localhost" && cfg.Password == "" {
		return errors.New("proxy: a username and password are required on a non-loopback listen address")
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("proxy: listen %s: %w", cfg.Listen, err)
	}
	s.ln = ln
	s.cfg = cfg
	s.dial = dial
	go s.acceptLoop(ln)
	return nil
}

// Close stops the listener.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		_ = s.ln.Close()
		s.ln = nil
	}
}

// Running reports the bound address when the proxy is active.
func (s *Server) Running() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return "", false
	}
	return s.ln.Addr().String(), true
}

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.serveConn(conn)
	}
}

func (s *Server) serveConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	s.mu.Lock()
	cfg, dial := s.cfg, s.dial
	s.mu.Unlock()
	if dial == nil {
		return
	}

	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	var target string
	if first[0] == 0x05 {
		target, err = s.socks5Handshake(conn, br, cfg)
	} else {
		target, err = s.httpConnect(conn, br, cfg)
	}
	if err != nil {
		return
	}

	upstream, err := dial(context.Background(), target)
	if err != nil {
		if first[0] == 0x05 {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		} else {
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		}
		return
	}
	defer upstream.Close()
	_ = conn.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	if first[0] == 0x05 {
		// Success reply: bound 0.0.0.0:0.
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
	} else if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	bidirectionalCopy(conn, br, upstream)
}

// socks5Handshake authenticates (RFC 1929 when credentials are set) and
// reads a CONNECT request (RFC 1928), returning the target host:port.
func (s *Server) socks5Handshake(conn net.Conn, br *bufio.Reader, cfg Config) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 {
		return "", errors.New("invalid socks5 greeting")
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return "", err
	}
	wantAuth := cfg.Password != ""
	method := byte(0x00)
	if wantAuth {
		method = 0x02
	}
	found := false
	for _, m := range methods {
		if m == method {
			found = true
			break
		}
	}
	if !found {
		_, _ = conn.Write([]byte{0x05, 0xff})
		return "", errors.New("no acceptable socks5 auth method")
	}
	if _, err := conn.Write([]byte{0x05, method}); err != nil {
		return "", err
	}
	if wantAuth {
		if err := socks5UserPass(conn, br, cfg.Username, cfg.Password); err != nil {
			return "", err
		}
	}

	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return "", errors.New("unsupported socks5 command")
	}
	host, err := readSocks5Addr(br, req[3])
	if err != nil {
		return "", err
	}
	var port [2]byte
	if _, err := io.ReadFull(br, port[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(port[:]))), nil
}

func socks5UserPass(conn net.Conn, br *bufio.Reader, user, pass string) error {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x01 {
		return errors.New("invalid auth version")
	}
	ubuf := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, ubuf); err != nil {
		return err
	}
	var plen [1]byte
	if _, err := io.ReadFull(br, plen[:]); err != nil {
		return err
	}
	pbuf := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(br, pbuf); err != nil {
		return err
	}
	ok := subtle.ConstantTimeCompare(ubuf, []byte(user)) & subtle.ConstantTimeCompare(pbuf, []byte(pass))
	if ok != 1 {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return errors.New("bad proxy credentials")
	}
	_, err := conn.Write([]byte{0x01, 0x00})
	return err
}

func readSocks5Addr(br *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	case 0x04:
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	case 0x03:
		var n [1]byte
		if _, err := io.ReadFull(br, n[:]); err != nil {
			return "", err
		}
		b := make([]byte, int(n[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return string(b), nil
	default:
		return "", errors.New("unsupported socks5 address type")
	}
}

// httpConnect handles HTTP CONNECT with optional Basic proxy auth.
func (s *Server) httpConnect(conn net.Conn, br *bufio.Reader, cfg Config) (string, error) {
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
		return "", errors.New("only HTTP CONNECT is supported")
	}
	if cfg.Password != "" {
		if !checkProxyBasicAuth(req.Header.Get("Proxy-Authorization"), cfg.Username, cfg.Password) {
			_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"mplink\"\r\nContent-Length: 0\r\n\r\n")
			return "", errors.New("bad proxy credentials")
		}
	}
	if _, _, err := net.SplitHostPort(req.Host); err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return "", err
	}
	return req.Host, nil
}

func checkProxyBasicAuth(header, wantUser, wantPass string) bool {
	if !strings.HasPrefix(header, "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len("Basic "):]))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	return ok &&
		subtle.ConstantTimeCompare([]byte(user), []byte(wantUser)) == 1 &&
		subtle.ConstantTimeCompare([]byte(pass), []byte(wantPass)) == 1
}

// bidirectionalCopy pipes both directions, propagating half-closes.
func bidirectionalCopy(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientReader)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}
