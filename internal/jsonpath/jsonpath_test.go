package jsonpath

import "testing"

func TestExtractSingleAndComposite(t *testing.T) {
	payload := []byte(`{"po_number": 9007199254740993, "vendor": {"id": "V-42"}, "items": [{"sku": "A1"}, {"sku": "B2"}]}`)
	k, err := Extract("$.po_number+$.vendor.id+$.items[1].sku", payload)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	want := "\x1f16:90071992547409934:V-422:B2"
	if k != want {
		t.Fatalf("got %q want %q", k, want)
	}
	if err := Validate("$.a['x-y'].b"); err != nil {
		t.Fatalf("Validate quoted key: %v", err)
	}
	// Bracketed key containing '+' and \uXXXX escape.
	k2, err := Extract("$['a+b']+$.c", []byte(`{"a+b":"v1","c":"v2"}`))
	if err != nil || k2 != "\x1f2:v12:v2" {
		t.Fatalf("bracket '+' composite got (%q, %v)", k2, err)
	}
	k3, err := Extract("$['\\u0061+b']", []byte(`{"a+b":"ok"}`))
	if err != nil || k3 != "ok" {
		t.Fatalf("unicode escape got (%q, %v)", k3, err)
	}
	// Embedded \x1f values must never collide across distinct composite tuples.
	c1, err := Extract("$.a+$.b", []byte("{\"a\":\"x\\u001fy\",\"b\":\"z\"}"))
	if err != nil {
		t.Fatalf("c1: %v", err)
	}
	c2, err := Extract("$.a+$.b", []byte("{\"a\":\"x\",\"b\":\"y\\u001fz\"}"))
	if err != nil {
		t.Fatalf("c2: %v", err)
	}
	if c1 == c2 || HashKey(c1) == HashKey(c2) {
		t.Fatalf("expected distinct composite keys with embedded \\x1f, got %q == %q", c1, c2)
	}
}

func TestExtractMissingOrInvalid(t *testing.T) {
	if _, err := Extract("$.missing", []byte(`{"a":1}`)); err == nil {
		t.Fatal("expected error for missing field")
	}
	if _, err := Extract("$.nullval", []byte(`{"nullval":null}`)); err == nil {
		t.Fatal("expected error for null field")
	}
	if err := Validate("bad"); err == nil {
		t.Fatal("expected invalid expression error")
	}
}

func TestExtractRejectsDuplicateObjectKeys(t *testing.T) {
	if _, err := Extract("$.id", []byte(`{"id":"a","id":"b"}`)); err == nil {
		t.Fatal("expected error for duplicate top-level JSON object key")
	}
	if _, err := Extract("$.meta.id", []byte(`{"meta":{"id":"a","id":"b"}}`)); err == nil {
		t.Fatal("expected error for duplicate nested JSON object key")
	}
}
