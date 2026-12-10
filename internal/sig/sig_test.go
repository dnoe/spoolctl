package sig

import (
	"net/http"
	"testing"
	"time"
)

func TestPresetsRoundTrip(t *testing.T) {
	now := time.Unix(1796240000, 0)
	body := []byte(`{"event":"po.created"}`)
	secret := "whsec_test_123"
	presets := []string{PresetSpoolHook, PresetHook, PresetStripe, PresetGitHub, PresetShopify}
	for _, p := range presets {
		hdrName, val, err := SignHeader(p, secret, now.Unix(), body)
		if err != nil {
			t.Fatalf("SignHeader(%s): %v", p, err)
		}
		h := http.Header{}
		h.Set(hdrName, val)
		if err := VerifyRequest(p, secret, h, body, now, 5*time.Minute); err != nil {
			t.Fatalf("VerifyRequest(%s): %v", p, err)
		}
		if err := VerifyRequest(p, "wrong", h, body, now, 5*time.Minute); err == nil {
			t.Fatalf("expected failure for wrong secret on %s", p)
		}
	}
}
