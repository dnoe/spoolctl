package sig

import (
	"net/http"
	"testing"
	"time"
)

func FuzzSigVerifyAndRoundTrip(f *testing.F) {
	f.Add("spoolhook", "secret123", "t=1700000000,v1=deadbeef", []byte(`{"ok":true}`), int64(1700000000))
	f.Add("hmac_github", "gh_sec", "sha256=abcd", []byte(`{"action":"opened"}`), int64(1700000000))
	f.Add("hmac_shopify", "sh_sec", "AAAA", []byte(`{"id":1}`), int64(1700000000))
	f.Add("hmac_stripe", "whsec_1", "t=1700000000,v1=00", []byte(`{}`), int64(1700000000))
	f.Add("hmac_hook", "hk_sec", "t=99999999999999999999,v1=00", []byte(`{}`), int64(1700000000))

	f.Fuzz(func(t *testing.T, preset, secret, rawHeader string, body []byte, ts int64) {
		if len(preset) > 32 || len(secret) > 128 || len(rawHeader) > 512 || len(body) > 16*1024 {
			return
		}
		now := time.Unix(1700000000, 0)
		_ = VerifySpoolHook(secret, rawHeader, body, now, 5*time.Minute)
		_ = VerifyHeader(preset, secret, rawHeader, body, now, 5*time.Minute)

		if secret == "" || ts <= 0 {
			return
		}
		nowAtTS := time.Unix(ts, 0)
		hdrName, hdrVal, err := SignHeader(preset, secret, ts, body)
		if err != nil {
			return
		}
		if verr := VerifyHeader(preset, secret, hdrVal, body, nowAtTS, 5*time.Minute); verr != nil {
			t.Fatalf("VerifyHeader failed on freshly signed payload (preset=%q): %v", preset, verr)
		}
		h := http.Header{}
		h.Set(hdrName, hdrVal)
		if rerr := VerifyRequest(preset, secret, h, body, nowAtTS, 5*time.Minute); rerr != nil {
			t.Fatalf("VerifyRequest failed on freshly signed payload (preset=%q): %v", preset, rerr)
		}

		tampered := append(append([]byte(nil), body...), 'X')
		if verr := VerifyHeader(preset, secret, hdrVal, tampered, nowAtTS, 5*time.Minute); verr == nil {
			t.Fatalf("VerifyHeader accepted tampered body for preset=%q", preset)
		}
	})
}
