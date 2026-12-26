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

func TestVerifySpoolHookHeaderBoundsAndDuplicates(t *testing.T) {
	now := time.Unix(1796240000, 0)
	body := []byte(`{"ok":true}`)
	secret := "whsec_bounds"
	validSig := SignSpoolHook(secret, now.Unix(), body)

	// Duplicate t= must be rejected.
	dupT := fmt.Sprintf("t=%d,%s", now.Unix()-1, validSig)
	if err := VerifySpoolHook(secret, dupT, body, now, 5*time.Minute); err == nil {
		t.Fatalf("expected duplicate t= header to be rejected")
	}

	// Exactly 16 v1= tokens is allowed if one matches.
	hdr16 := fmt.Sprintf("t=%d", now.Unix())
	for i := 0; i < 15; i++ {
		hdr16 += ",v1=0000000000000000000000000000000000000000000000000000000000000000"
	}
	hdr16 += "," + validSig[len(fmt.Sprintf("t=%d,", now.Unix())):]
	if err := VerifySpoolHook(secret, hdr16, body, now, 5*time.Minute); err != nil {
		t.Fatalf("expected 16 v1= tokens with valid signature to pass, got %v", err)
	}

	// 17 v1= tokens must be rejected even if a valid signature is present.
	hdr17 := fmt.Sprintf("t=%d", now.Unix())
	for i := 0; i < 16; i++ {
		hdr17 += ",v1=0000000000000000000000000000000000000000000000000000000000000000"
	}
	hdr17 += "," + validSig[len(fmt.Sprintf("t=%d,", now.Unix())):]
	if err := VerifySpoolHook(secret, hdr17, body, now, 5*time.Minute); err == nil {
		t.Fatalf("expected >16 v1= tokens to be rejected")
	}

	// Oversized header >4096 bytes must be rejected.
	longHdr := validSig + ",x=" + fmt.Sprintf("%04200d", 0)
	if err := VerifySpoolHook(secret, longHdr, body, now, 5*time.Minute); err == nil {
		t.Fatalf("expected oversized header (>4096 bytes) to be rejected")
	}
}

func TestSignHeaderRejectsEmptySecretAndNonPositiveTS(t *testing.T) {
	body := []byte(`{"ok":true}`)
	for _, p := range []string{PresetSpoolHook, PresetHook, PresetStripe, PresetGitHub, PresetShopify} {
		if _, _, err := SignHeader(p, "", 1700000000, body); err == nil {
			t.Fatalf("expected SignHeader(%s) to reject empty secret", p)
		}
	}
	for _, p := range []string{PresetSpoolHook, PresetHook, PresetStripe} {
		for _, ts := range []int64{0, -1, math.MinInt64} {
			if _, _, err := SignHeader(p, "whsec_ok", ts, body); err == nil {
				t.Fatalf("expected SignHeader(%s) to reject ts=%d", p, ts)
			}
		}
	}
}
