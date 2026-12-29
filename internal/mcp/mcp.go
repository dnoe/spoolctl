package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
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

const maxLineBytes = 4 * 1024 * 1024

// readLineBounded reads one newline-terminated line up to limit bytes.
// Lines exceeding limit are drained completely without aborting the stream.
func readLineBounded(br *bufio.Reader, limit int) ([]byte, bool, error) {
	var buf []byte
	tooLong := false
	for {
		frag, err := br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(frag) > limit {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, frag...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			if tooLong {
				return nil, true, nil
			}
			if len(buf) > 0 {
				return buf, false, nil
			}
			return nil, false, io.EOF
		}
		if err != nil {
			return nil, false, err
		}
		return buf, tooLong, nil
	}
}

func validateID(raw json.RawMessage) (present bool, valid bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, true
	}
	switch trimmed[0] {
	case '"', 'n', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return true, true
	default:
		return true, false
	}
}

func safeID(raw json.RawMessage) json.RawMessage {
	if present, valid := validateID(raw); present && valid {
		return bytes.TrimSpace(raw)
	}
	return json.RawMessage("null")
}

// Serve runs a stdio JSON-RPC MCP server exposing offline SpoolHook developer tools.
func Serve(in io.Reader, out io.Writer, version string) error {
	br := bufio.NewReaderSize(in, 64*1024)
	enc := json.NewEncoder(out)
	for {
		rawLine, tooLong, err := readLineBounded(br, maxLineBytes)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if tooLong {
			if err := enc.Encode(rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32600, Message: "request exceeds maximum line size"}}); err != nil {
				return err
			}
			continue
		}
		trimmed := bytes.TrimSpace(rawLine)
		if len(trimmed) == 0 {
			continue
		}
		if !json.Valid(trimmed) {
			if err := enc.Encode(rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "parse error"}}); err != nil {
				return err
			}
			continue
		}
		if trimmed[0] != '{' {
			if err := enc.Encode(rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32600, Message: "invalid request"}}); err != nil {
				return err
			}
			continue
		}
		var req rpcReq
		if err := json.Unmarshal(trimmed, &req); err != nil {
			if err := enc.Encode(rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32600, Message: "invalid request"}}); err != nil {
				return err
			}
			continue
		}
		idPresent, idValid := validateID(req.ID)
		if !idValid {
			if err := enc.Encode(rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32600, Message: "invalid request"}}); err != nil {
				return err
			}
			continue
		}
		if !idPresent {
			continue
		}
		if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
			if err := enc.Encode(rpcResp{JSONRPC: "2.0", ID: safeID(req.ID), Error: &rpcError{Code: -32600, Message: "invalid request"}}); err != nil {
				return err
			}
			continue
		}
		resp := handle(req, version)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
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
	reqStr := func(k string) (string, error) {
		raw, ok := args[k]
		if !ok || raw == nil {
			return "", fmt.Errorf("%s is required and must be a string", k)
		}
		v, ok := raw.(string)
		if !ok {
			return "", fmt.Errorf("%s must be a string", k)
		}
		return v, nil
	}
	optStr := func(k string) (string, error) {
		raw, ok := args[k]
		if !ok || raw == nil {
			return "", nil
		}
		v, ok := raw.(string)
		if !ok {
			return "", fmt.Errorf("%s must be a string", k)
		}
		return v, nil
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
		expr, err := reqStr("expr")
		if err != nil {
			return reply(map[string]any{"matched": false, "error": err.Error()}, true)
		}
		payload, err := reqStr("payload")
		if err != nil {
			return reply(map[string]any{"matched": false, "error": err.Error()}, true)
		}
		key, err := jsonpath.Extract(expr, []byte(payload))
		if err != nil {
			return reply(map[string]any{"matched": false, "error": err.Error()}, true)
		}
		return reply(map[string]any{"matched": true, "key": key, "hash": jsonpath.HashKey(key)}, false)
	case "verify_signature":
		preset, err := optStr("preset")
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		secret, err := reqStr("secret")
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		signature, err := reqStr("signature")
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		payload, err := reqStr("payload")
		if err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		maxAge := 300 * time.Second
		if rawAge, exists := args["max_age_sec"]; exists && rawAge != nil {
			n, ok := rawAge.(json.Number)
			if !ok {
				return reply(map[string]any{"valid": false, "error": "max_age_sec must be an integer"}, true)
			}
			sec, err := n.Int64()
			if err != nil || sec < 0 || sec > 365*86400 {
				return reply(map[string]any{"valid": false, "error": "max_age_sec must be between 0 and 31536000"}, true)
			}
			maxAge = time.Duration(sec) * time.Second
		}
		if err := sig.VerifyHeader(preset, secret, signature, []byte(payload), time.Now(), maxAge); err != nil {
			return reply(map[string]any{"valid": false, "error": err.Error()}, true)
		}
		return reply(map[string]any{"valid": true}, false)
	case "sign_webhook":
		preset, err := optStr("preset")
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		secret, err := reqStr("secret")
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		payload, err := reqStr("payload")
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		hdr, val, err := sig.SignHeader(preset, secret, time.Now().Unix(), []byte(payload))
		if err != nil {
			return reply(map[string]any{"error": err.Error()}, true)
		}
		return reply(map[string]any{"header": hdr, "value": val}, false)
	default:
		return rpcResp{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32602, Message: "unknown tool"}}
	}
}
