package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPServe(t *testing.T) {
	in := strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dedupe_test","arguments":{"expr":"$.po","payload":"{\"po\":\"PO-9\"}"}}}`,
	}, "\n"))
	var out bytes.Buffer
	if err := Serve(in, &out, "0.1.0"); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses, got %d: %s", len(lines), out.String())
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &res); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	r := res["result"].(map[string]any)
	if r["isError"] != false {
		t.Fatalf("expected isError=false, got %v", r)
	}

	// verify_signature defaults maxAge to 300s and rejects stale timestamps unless max_age_sec=0
	staleIn := strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"verify_signature","arguments":{"preset":"spoolhook","secret":"sec","signature":"t=1700000000,v1=deadbeef","payload":"{}"}}}`,
	}, "\n"))
	var staleOut bytes.Buffer
	if err := Serve(staleIn, &staleOut, "0.1.0"); err != nil {
		t.Fatalf("Serve stale: %v", err)
	}
	var staleRes map[string]any
	if err := json.Unmarshal(staleOut.Bytes(), &staleRes); err != nil {
		t.Fatalf("unmarshal stale: %v", err)
	}
	if staleRes["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected stale timestamp to fail verify_signature by default")
	}
}
