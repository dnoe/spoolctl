package jsonpath

import (
	"testing"
)

func FuzzJSONPathExtract(f *testing.F) {
	f.Add("$.id", `{"id":"evt_123"}`)
	f.Add("$.tenant+$.order_id", `{"tenant":"acme","order_id":99}`)
	f.Add("$['a.b'][0].c", `{"a.b":[{"c":"ok"}]}`)
	f.Add("$", `{}`)
	f.Add("$.a..b", `{"a":{"b":1}}`)

	f.Fuzz(func(t *testing.T, expr string, rawPayload string) {
		if len(expr) > 1024 || len(rawPayload) > 32*1024 {
			return
		}
		vErr := Validate(expr)
		k1, err1 := Extract(expr, []byte(rawPayload))
		k2, err2 := Extract(expr, []byte(rawPayload))
		if (err1 == nil) != (err2 == nil) || k1 != k2 {
			t.Fatalf("non-deterministic Extract(%q): (%q,%v) vs (%q,%v)", expr, k1, err1, k2, err2)
		}
		if vErr != nil && err1 == nil {
			t.Fatalf("Extract(%q) succeeded even though Validate returned %v", expr, vErr)
		}
		if err1 == nil {
			_ = HashKey(k1)
		}
	})
}
