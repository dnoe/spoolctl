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

func TestMCPJSONRPCCompliance(t *testing.T) {
	in := strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":10,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"initialized"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled"}`,
		`{not-valid-json`,
	}, "\n"))
	var out bytes.Buffer
	if err := Serve(in, &out, "0.1.0"); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected exactly 2 responses (ping and -32700 parse error; 0 responses for notifications), got %d: %s", len(lines), out.String())
	}

	var pingResp map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &pingResp); err != nil {
		t.Fatal(err)
	}
	if pingResp["id"] != float64(10) || pingResp["error"] != nil {
		t.Fatalf("unexpected ping response: %s", lines[0])
	}

	if !strings.Contains(lines[1], `"id":null`) {
		t.Fatalf("parse error -32700 missing explicit \"id\":null: %s", lines[1])
	}
	var errResp map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &errResp); err != nil {
		t.Fatal(err)
	}
	errObj, ok := errResp["error"].(map[string]any)
	if !ok || errObj["code"] != float64(-32700) {
		t.Fatalf("unexpected parse error response: %s", lines[1])
	}
}

func TestMCPValidationAndOversizedLine(t *testing.T) {
	oversized := `{"jsonrpc":"2.0","id":1,"method":"ping","pad":"` + strings.Repeat("a", maxLineBytes+100) + `"}`
	in := strings.NewReader(strings.Join([]string{
		oversized,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"1.0","id":3,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":4}`,
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		`[1,2,3]`,
		`"hello"`,
	}, "\n"))
	var out bytes.Buffer
	if err := Serve(in, &out, "0.2.1"); err != nil {
		t.Fatalf("Serve failed on oversized/invalid lines: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 7 {
		t.Fatalf("expected 7 responses, got %d: %s", len(lines), out.String())
	}
	assertCode := func(idx int, code int) {
		t.Helper()
		var r map[string]any
		if err := json.Unmarshal([]byte(lines[idx]), &r); err != nil {
			t.Fatalf("line %d invalid JSON %q: %v", idx, lines[idx], err)
		}
		errObj, ok := r["error"].(map[string]any)
		if !ok || int(errObj["code"].(float64)) != code {
			t.Fatalf("line %d expected error code %d, got %s", idx, code, lines[idx])
		}
	}
	assertCode(0, -32600) // oversized line
	if !strings.Contains(lines[1], `"id":2`) || strings.Contains(lines[1], `"error"`) {
		t.Fatalf("expected ping after oversized line to succeed, got %s", lines[1])
	}
	assertCode(2, -32600) // jsonrpc 1.0
	assertCode(3, -32600) // missing method
	assertCode(4, -32600) // boolean id
	assertCode(5, -32600) // JSON array
	assertCode(6, -32600) // JSON primitive

	// verify_signature: max_age_sec:null is treated as omitted (default 300s), out-of-range reports 0..31536000
	ageIn := strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"verify_signature","arguments":{"preset":"spoolhook","secret":"sec","signature":"t=1700000000,v1=deadbeef","payload":"{}","max_age_sec":null}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"verify_signature","arguments":{"preset":"spoolhook","secret":"sec","signature":"t=1700000000,v1=deadbeef","payload":"{}","max_age_sec":99999999}}}`,
	}, "\n"))
	var ageOut bytes.Buffer
	if err := Serve(ageIn, &ageOut, "0.2.1"); err != nil {
		t.Fatalf("Serve age: %v", err)
	}
	ageLines := strings.Split(strings.TrimSpace(ageOut.String()), "\n")
	if len(ageLines) != 2 {
		t.Fatalf("expected 2 age responses, got %d: %s", len(ageLines), ageOut.String())
	}
	if strings.Contains(ageLines[0], "must be an integer") {
		t.Fatalf("expected max_age_sec:null to be treated as omitted, got %s", ageLines[0])
	}
	if !strings.Contains(ageLines[1], "31536000") {
		t.Fatalf("expected upper bound 31536000 in error message, got %s", ageLines[1])
	}
}
