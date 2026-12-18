package sig

import (
	"fmt"
	"math"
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

	// Reject ts <= 0 / math.MinInt64 overflow vector
	negVal := SignSpoolHook(secret, now.Unix()+math.MinInt64, body)
	if err := VerifyHeader(PresetSpoolHook, secret, negVal, body, now, 5*time.Minute); err == nil {
		t.Fatalf("expected negative overflowing timestamp %q to fail verification", fmt.Sprint(negVal))
	}
}

func TestVerifyRequestHMACHookDeterministic(t *testing.T) {
	now := time.Unix(1796240000, 0)
	body := []byte(`{"event":"po.updated"}`)
	secret := "whsec_det_123"
	validSig := SignSpoolHook(secret, now.Unix(), body)

	// X-SpoolHook-Signature must take precedence over other X-*Hook-Signature headers.
	for i := 0; i < 50; i++ {
		h := http.Header{}
		h.Set("X-Alpha-Hook-Signature", "t=1796240000,v1=deadbeef")
		h.Set("X-SpoolHook-Signature", validSig)
		h.Set("X-Zebra-Hook-Signature", "t=1796240000,v1=deadbeef")
		if err := VerifyRequest(PresetHook, secret, h, body, now, 5*time.Minute); err != nil {
			t.Fatalf("iteration %d: expected X-SpoolHook-Signature to verify deterministically, got %v", i, err)
		}
	}

	// Without X-Hook-Signature or X-SpoolHook-Signature, sorted fallback picks X-Alpha-Hook-Signature first.
	for i := 0; i < 50; i++ {
		h := http.Header{}
		h.Set("X-Alpha-Hook-Signature", validSig)
		h.Set("X-Beta-Hook-Signature", "t=1796240000,v1=deadbeef")
		if err := VerifyRequest(PresetHook, secret, h, body, now, 5*time.Minute); err != nil {
			t.Fatalf("iteration %d: expected sorted fallback X-Alpha-Hook-Signature to verify, got %v", i, err)
		}
	}
}

func TestVerifySpoolHookRejectsNegativeMaxAge(t *testing.T) {
	now := time.Unix(1796240000, 0)
	body := []byte(`{"ok":true}`)
	secret := "whsec_neg"
	sigVal := SignSpoolHook(secret, now.Unix(), body)
	if err := VerifySpoolHook(secret, sigVal, body, now, -5*time.Minute); err == nil {
		t.Fatalf("expected VerifySpoolHook to reject negative maxAge")
	}
}
