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
}
