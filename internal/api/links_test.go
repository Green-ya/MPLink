package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"mplink/internal/pairing"
)

// pairTwoLinks pairs a link between srvA and srvB and returns its link ID.
func pairTwoLinks(t *testing.T, srvA, srvB http.Handler) string {
	t.Helper()
	rec := doRequest(t, srvA, http.MethodPost, "/api/pair/generate",
		`{"name":"node-a","endpoint":"10.0.0.1:51821","proto":"wg"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("generate: %d %s", rec.Code, rec.Body)
	}
	gen := decodeBody[generateResponse](t, rec)

	rec = doRequest(t, srvB, http.MethodPost, "/api/pair/apply",
		fmt.Sprintf(`{"token":%q}`, gen.Token))
	if rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(t, srvB, http.MethodPost, "/api/pair/generate",
		fmt.Sprintf(`{"name":"node-b","endpoint":"10.0.0.2:51821","proto":"wg","link":%q}`, gen.Link))
	if rec.Code != http.StatusOK {
		t.Fatalf("answer generate: %d %s", rec.Code, rec.Body)
	}
	ans := decodeBody[generateResponse](t, rec)
	rec = doRequest(t, srvA, http.MethodPost, "/api/pair/apply",
		fmt.Sprintf(`{"token":%q}`, ans.Token))
	if rec.Code != http.StatusOK {
		t.Fatalf("answer apply: %d %s", rec.Code, rec.Body)
	}
	return gen.Link
}

func newLinkedServers(t *testing.T) (*Server, *Server) {
	t.Helper()
	srvA := newTestServer(&mockDriver{})
	srvA.info.NodeID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	srvA.SetLinks(testLinkManager(t))
	srvB := newTestServer(&mockDriver{})
	srvB.info.NodeID = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	srvB.SetLinks(testLinkManager(t))
	return srvA, srvB
}

func TestLinkPatchEndpointAPI(t *testing.T) {
	srvA, srvB := newLinkedServers(t)
	link := pairTwoLinks(t, srvA, srvB)

	rec := doRequest(t, srvA, http.MethodPatch, "/api/links/"+link,
		`{"peer_endpoint":"198.51.100.9:51820"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}
	resp := decodeBody[linkResponse](t, rec)
	if resp.Peer.Endpoint != "198.51.100.9:51820" || resp.Link != link {
		t.Fatalf("patch response = %+v", resp)
	}

	// Clearing the endpoint waits for the peer to dial in.
	rec = doRequest(t, srvA, http.MethodPatch, "/api/links/"+link, `{"peer_endpoint":""}`)
	if rec.Code != http.StatusOK || decodeBody[linkResponse](t, rec).Peer.Endpoint != "" {
		t.Fatalf("clear endpoint: %d %s", rec.Code, rec.Body)
	}

	// Malformed endpoint (missing port) is rejected up front.
	rec = doRequest(t, srvA, http.MethodPatch, "/api/links/"+link, `{"peer_endpoint":"198.51.100.9"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing port: %d %s", rec.Code, rec.Body)
	}

	// Unknown link and pending link errors.
	rec = doRequest(t, srvA, http.MethodPatch, "/api/links/deadbeef", `{"peer_endpoint":"198.51.100.9:51820"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown link: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(t, srvA, http.MethodPost, "/api/pair/generate", `{"name":"node-a","endpoint":"10.0.0.1:51821","proto":"wg"}`)
	pending := decodeBody[generateResponse](t, rec).Link
	if pending == "" {
		t.Fatalf("pending generate: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(t, srvA, http.MethodPatch, "/api/links/"+pending, `{"peer_endpoint":"198.51.100.9:51820"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("pending link: %d %s", rec.Code, rec.Body)
	}
}

func TestLinkReconfigureAndDeleteAPI(t *testing.T) {
	srvA, srvB := newLinkedServers(t)
	link := pairTwoLinks(t, srvA, srvB)

	// Switch link A to awg on a custom port via pair/generate.
	rec := doRequest(t, srvA, http.MethodPost, "/api/pair/generate",
		fmt.Sprintf(`{"name":"node-a","endpoint":"10.0.0.1","proto":"awg","link":%q,"listen_port":52905}`, link))
	if rec.Code != http.StatusOK {
		t.Fatalf("reconfigure generate: %d %s", rec.Code, rec.Body)
	}
	gen := decodeBody[generateResponse](t, rec)
	tok, err := pairing.Decode(gen.Token)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Proto != pairing.ProtoAWG || tok.AWG == nil || tok.Endpoint != "10.0.0.1:52905" {
		t.Fatalf("re-issued token = %+v", tok)
	}

	// Applying the re-issued token on B switches B's link device to awg too.
	rec = doRequest(t, srvB, http.MethodPost, "/api/pair/apply",
		fmt.Sprintf(`{"token":%q,"endpoint":"10.0.0.2:52905"}`, gen.Token))
	if rec.Code != http.StatusOK {
		t.Fatalf("apply switched token: %d %s", rec.Code, rec.Body)
	}
	ans := decodeBody[applyResponse](t, rec)
	if ans.AnswerToken == "" || ans.Peer.Proto != pairing.ProtoAWG {
		t.Fatalf("apply response = %+v", ans)
	}

	// Port conflict on reconfigure is 400.
	rec = doRequest(t, srvA, http.MethodPost, "/api/pair/generate", `{"name":"node-a","endpoint":"10.0.0.1:51821","proto":"wg","listen_port":52910}`)
	other := decodeBody[generateResponse](t, rec).Link
	if other == "" {
		t.Fatalf("other link generate: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(t, srvA, http.MethodPost, "/api/pair/generate",
		fmt.Sprintf(`{"name":"node-a","proto":"wg","link":%q,"listen_port":52910}`, link))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("port conflict: %d %s", rec.Code, rec.Body)
	}

	// Delete removes the link from /api/node and rejects a second delete.
	for _, path := range []string{"/api/links/" + link, "/api/links/" + other} {
		rec = doRequest(t, srvA, http.MethodDelete, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("delete %s: %d %s", path, rec.Code, rec.Body)
		}
		var body map[string]bool
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || !body["ok"] {
			t.Fatalf("delete body = %s", rec.Body)
		}
	}
	rec = doRequest(t, srvA, http.MethodDelete, "/api/links/"+link, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("second delete: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(t, srvA, http.MethodGet, "/api/node", "")
	nodeInfo := decodeBody[nodeResponse](t, rec)
	for _, d := range nodeInfo.Devices {
		if d.Link == link || d.Link == other {
			t.Fatalf("deleted link still listed in /api/node: %+v", d)
		}
	}
}
