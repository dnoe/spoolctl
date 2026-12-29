package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPMalformedNotificationIgnoredAndStrictStringArgs(t *testing.T) {
	in := strings.Join([]string{
		`{"jsonrpc":"1.0","method":"notify"}`,
		`{"jsonrpc":"2.0","method":""}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"verify_signature","arguments":{"preset":"spoolhook","secret":"sec","signature":"t=1,v1=aa","payload":123}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sign_webhook","arguments":{"preset":"spoolhook","secret":"sec","payload":{"a":1}}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dedupe_test","arguments":{"expr":"$.a","payload":true}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"verify_signature","arguments":{"preset":42,"secret":"sec","signature":"t=1,v1=aa","payload":"{}"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := Serve(strings.NewReader(in), &out, "0.2.2"); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 responses (2 malformed notifications ignored), got %d:\n%s", len(lines), out.String())
	}
	for i, line := range lines {
		var env struct {
			Result struct {
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("line %d unmarshal: %v", i, err)
		}
		if !env.Result.IsError {
			t.Fatalf("line %d expected isError=true for non-string arg, got %s", i, line)
		}
	}
}
