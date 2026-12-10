package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIDedupeAndVerify(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"dedupe-test", "--expr", "$.a+$.b", "--data", `{"a":"x","b":42}`}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), `"matched":true`) {
		t.Fatalf("dedupe-test failed code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	code = run([]string{"version"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "spoolctl ") {
		t.Fatalf("version failed: %d %s", code, out.String())
	}
}
