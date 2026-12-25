package jsonpath

import "testing"

func TestExtractSingleAndComposite(t *testing.T) {
	payload := []byte(`{"po_number": 9007199254740993, "vendor": {"id": "V-42"}, "items": [{"sku": "A1"}, {"sku": "B2"}]}`)
	k, err := Extract("$.po_number+$.vendor.id+$.items[1].sku", payload)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	want := "9007199254740993\x1fV-42\x1fB2"
	if k != want {
		t.Fatalf("got %q want %q", k, want)
	}
	if err := Validate("$.a['x-y'].b"); err != nil {
		t.Fatalf("Validate quoted key: %v", err)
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
