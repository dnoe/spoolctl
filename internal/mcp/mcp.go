package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/dnoe/spoolctl/internal/jsonpath"
	"github.com/dnoe/spoolctl/internal/sig"
)

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve runs a stdio JSON-RPC MCP server exposing offline SpoolHook developer tools.
func Serve(in io.Reader, out io.Writer, version string) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcReq
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "parse error"}})
			continue
		}
		if len(req.ID) == 0 {
			continue
		}
		resp := handle(req, version)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func handle(req rpcReq, version string) rpcResp {
	switch req.Method {
	case "ping":
		return rpcResp{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "initialize":
		return rpcResp{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "spoolctl", "version": version},
			},
		}
	case "tools/list":
		return rpcResp{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": []map[string]any{
					{
						"name":        "dedupe_test",
						"description": "Evaluate a SpoolHook JSONPath deduplication or ordering expression (e.g. $.po_number+$.vendor_id) against a JSON webhook payload.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"expr":    map[string]any{"type": "string"},
								"payload": map[string]any{"type": "string"},
							},
							"required": []string{"expr", "payload"},
						},
					},
					{
						"name":        "verify_signature",
						"description": "Verify an inbound or outbound webhook HMAC-SHA256 signature (spoolhook, hmac_hook, hmac_stripe, hmac_github, hmac_shopify).",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"preset":      map[string]any{"type": "string"},
								"secret":      map[string]any{"type": "string"},
								"signature":   map[string]any{"type": "string"},
								"payload":     map[string]any{"type": "string"},
								"max_age_sec": map[string]any{"type": "integer", "description": "Timestamp tolerance in seconds (default 300; set 0 to disable)"},
							},
							"required": []string{"secret", "signature", "payload"},
						},
					},
					{
						"name":        "sign_webhook",
						"description": "Generate an HMAC-SHA256 signature header for testing SpoolHook ingest or webhook receivers.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"preset":  map[string]any{"type": "string"},
								"secret":  map[string]any{"type": "string"},
								"payload": map[string]any{"type": "string"},
							},
							"required": []string{"secret", "payload"},
						},
					},
				},
			},
		}
	case "tools/call":
		var call struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &call); err != nil {
			return rpcResp{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		var args map[string]any
		if len(bytes.TrimSpace(call.Arguments)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(call.Arguments))
			dec.UseNumber()
			if err := dec.Decode(&args); err != nil {
				return rpcResp{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid tool arguments"}}
			}
		}
		return callTool(req.ID, call.Name, args)
	default:
		return rpcResp{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}}
	}
}

func callTool(id json.RawMessage, name string, args map[string]any) rpcResp {
	str := func(k string) string {
		if v, ok := args[k].(string); ok {
			return v
		}
		return ""
	}
	reply := func(v any, isErr bool) rpcResp {
		b, _ := json.MarshalIndent(v, "", "  ")
		return rpcResp{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(b)}},
				"isError": isErr,
			},
		}
	}
	switch name {
	case "dedupe_test":
		key, err := jsonpath.Extract(str("expr"), []byte(str("payload")))
		if err != nil {
			return reply(map[string]any{"matched": false, "error": err.Error()}, true)
		}
		return reply(map[string]any{"matched": true, "key": key, "hash": jsonpath.HashKey(key)}, false)
	case "verify_signature":
		maxAge := 300 * time.Second
		if rawAge, exists := args["max_age_sec"]; exists {
			n, ok := rawAge.(json.Number)
			if !ok {
				return reply(map[string]any{"valid": false, "error": "max_age_sec must be an integer"}, true)
			}
			sec, err := n.Int64()
			if err != nil || sec < 0 || sec > 365*86400 {
				return reply(map[string]any{"valid": false, "error": "max_age_sec must be >= 0"}, true)
			}
			maxAge = time.Duration(sec) * time.Second
		}
		err := sig.VerifyHeader(str("preset"), str("secret"), str("signature"), []byte(str("payload")), time.Now(), maxAge)
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		return reply(map[string]any{"valid": true}, false)
	case "sign_webhook":
		hdr, val, err := sig.SignHeader(str("preset"), str("secret"), time.Now().Unix(), []byte(str("payload")))
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		return reply(map[string]any{"header": hdr, "value": val}, false)
	default:
		return rpcResp{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32602, Message: "unknown tool"}}
	}
}
