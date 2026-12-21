package proxy

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProxySOCKS5AndHTTPConnectViaMeshRelay(t *testing.T) {
	// Target echo server (stands in for an internet service reached by exit).
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _, _ = io.Copy(c, c); c.Close() }(c)
		}
	}()

	// Exit node API with bearer auth + CONNECT relay.
	exitMux := http.NewServeMux()
	exitMux.Handle("CONNECT "+ExitRelayPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		RelayHandler().ServeHTTP(w, r)
	}))
	exitSrv := httptest.NewServer(exitMux)
	defer exitSrv.Close()
	exitPort, err := strconv.Atoi(strings.TrimPrefix(exitSrv.URL, "http://127.0.0.1:"))
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer()
	defer srv.Close()
	dial := NewMeshDialer("127.0.0.1", exitPort, "secret")
	cfg := Config{Enabled: true, Listen: "127.0.0.1:0", Username: "alice", Password: "s3cret"}
	if err := srv.Apply(cfg, dial); err != nil {
		t.Fatal(err)
	}
	addr, ok := srv.Running()
	if !ok {
		t.Fatal("proxy not running")
	}

	// SOCKS5 with bad credentials is rejected.
	if _, err := dialSOCKS5(addr, "alice", "wrong", target.Addr().String()); err == nil {
		t.Fatal("expected auth failure for bad password")
	}

	// SOCKS5 with valid credentials reaches the target through the exit relay.
	c, err := dialSOCKS5(addr, "alice", "s3cret", target.Addr().String())
	if err != nil {
		t.Fatalf("socks5 dial: %v", err)
	}
	_, _ = c.Write([]byte("ping"))
	buf := make([]byte, 4)
	_, err = io.ReadFull(c, buf)
	c.Close()
	if err != nil || string(buf) != "ping" {
		t.Fatalf("socks5 echo = %q, %v", buf, err)
	}

	// HTTP CONNECT via Go's proxy-aware client (https-style tunneling).
	proxyURL := &url.URL{Scheme: "http", User: url.UserPassword("alice", "s3cret"), Host: addr}
	tr := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer tr.CloseIdleConnections()
	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-exit")
	}))
	defer tlsTarget.Close()

	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(tlsTarget.URL)
	if err != nil {
		t.Fatalf("HTTPS via CONNECT: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "via-exit" {
		t.Fatalf("HTTPS via CONNECT = %d %q", resp.StatusCode, body)
	}
}

func dialSOCKS5(proxyAddr, user, pass, target string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte{0x05, 0x01, 0x02})
	var rep [2]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x02 {
		c.Close()
		return nil, fmt.Errorf("method reply %v", rep)
	}
	_, _ = c.Write(append(append([]byte{0x01, byte(len(user))}, user...), append([]byte{byte(len(pass))}, pass...)...))
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("auth rejected")
	}
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)
	ip := net.ParseIP(host).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, ip...)
	req = append(req, byte(port>>8), byte(port))
	_, _ = c.Write(req)
	var reply [10]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("connect reply %v", reply)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func TestProxyRequiresAuthOnNonLoopback(t *testing.T) {
	srv := NewServer()
	if err := srv.Apply(Config{Enabled: true, Listen: "0.0.0.0:0"}, NewMeshDialer("", 8080, "")); err == nil {
		t.Fatal("open relay on 0.0.0.0 must be rejected")
	}
}
