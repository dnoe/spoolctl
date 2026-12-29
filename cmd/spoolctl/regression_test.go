package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPullConcurrencyUpperBoundAndInputFileCap(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{
		"pull",
		"--api-url", "https://api.spoolhook.dev",
		"--api-key", "sh_test",
		"--queue", "q_1",
		"--forward", "https://example.com/hook",
		"--concurrency", "65",
	}, strings.NewReader(""), &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "concurrency") {
		t.Fatalf("expected exit 2 for --concurrency 65, got code=%d err=%s", code, errOut.String())
	}

	// File larger than 4 MiB must be rejected by readInputBytes.
	bigPath := filepath.Join(t.TempDir(), "big.json")
	f, err := os.Create(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate((4 << 20) + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := readInputBytes("", bigPath, strings.NewReader("")); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized input file rejected, got err=%v", err)
	}
}
