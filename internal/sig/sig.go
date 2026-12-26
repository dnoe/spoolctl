package sig

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	PresetSpoolHook = "spoolhook"
	PresetHook      = "hmac_hook"
	PresetStripe    = "hmac_stripe"
	PresetGitHub    = "hmac_github"
	PresetShopify   = "hmac_shopify"
)

var ErrInvalidSignature = errors.New("webhook signature verification failed")

// SignSpoolHook formats `t=<unix>,v1=<hex>` using HMAC-SHA256("<ts>." + body).
func SignSpoolHook(secret string, tsUnix int64, body []byte) string {
	ts := strconv.FormatInt(tsUnix, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return fmt.Sprintf("t=%s,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

// VerifySpoolHook verifies `t=<ts>,v1=<hex>` within maxAge tolerance (if maxAge > 0).
func VerifySpoolHook(secret, header string, body []byte, now time.Time, maxAge time.Duration) error {
	if maxAge < 0 {
		return fmt.Errorf("%w: maxAge must be >= 0", ErrInvalidSignature)
	}
	trimmed := strings.TrimSpace(header)
	if secret == "" || trimmed == "" || len(trimmed) > 4096 {
		return ErrInvalidSignature
	}
	var tsStr string
	var seenTS bool
	var sigs []string
	var v1Seen int
	for _, part := range strings.Split(trimmed, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "t":
			if seenTS || tsStr != "" {
				return ErrInvalidSignature
			}
			seenTS = true
			tsStr = strings.TrimSpace(kv[1])
		case "v1":
			if v1Seen >= 16 {
				return ErrInvalidSignature
			}
			v1Seen++
			sigs = append(sigs, strings.TrimSpace(kv[1]))
		}
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || ts <= 0 || len(sigs) == 0 {
		return ErrInvalidSignature
	}
	if maxAge > 0 {
		diff := now.Unix() - ts
		if diff < 0 {
			diff = -diff
		}
		if diff > int64(maxAge/time.Second) {
			return fmt.Errorf("%w: timestamp outside tolerance", ErrInvalidSignature)
		}
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(body)
	expected := mac.Sum(nil)
	for _, s := range sigs {
		got, err := hex.DecodeString(s)
		if err == nil && len(got) == sha256.Size && subtle.ConstantTimeCompare(got, expected) == 1 {
			return nil
		}
	}
	return ErrInvalidSignature
}

// SignHeader builds the outbound signature header name and value for a given preset.
func SignHeader(preset, secret string, tsUnix int64, body []byte) (string, string, error) {
	if secret == "" {
		return "", "", errors.New("webhook secret is required")
	}
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "", PresetSpoolHook:
		if tsUnix <= 0 {
			return "", "", errors.New("timestamp must be positive unix seconds")
		}
		return "X-SpoolHook-Signature", SignSpoolHook(secret, tsUnix, body), nil
	case "hook", PresetHook:
		if tsUnix <= 0 {
			return "", "", errors.New("timestamp must be positive unix seconds")
		}
		return "X-Hook-Signature", SignSpoolHook(secret, tsUnix, body), nil
	case "stripe", PresetStripe:
		if tsUnix <= 0 {
			return "", "", errors.New("timestamp must be positive unix seconds")
		}
		return "Stripe-Signature", SignSpoolHook(secret, tsUnix, body), nil
	case "github", PresetGitHub:
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return "X-Hub-Signature-256", "sha256=" + hex.EncodeToString(mac.Sum(nil)), nil
	case "shopify", PresetShopify:
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return "X-Shopify-Hmac-Sha256", base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
	default:
		return "", "", fmt.Errorf("unknown signature preset %q", preset)
	}
}

// VerifyHeader checks a signature string directly for a given preset.
func VerifyHeader(preset, secret, header string, body []byte, now time.Time, maxAge time.Duration) error {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "", PresetSpoolHook, "hook", PresetHook, "stripe", PresetStripe:
		return VerifySpoolHook(secret, header, body, now, maxAge)
	case "github", PresetGitHub:
		if secret == "" {
			return ErrInvalidSignature
		}
		trimmed := strings.TrimSpace(header)
		if !strings.HasPrefix(trimmed, "sha256=") {
			return ErrInvalidSignature
		}
		got, err := hex.DecodeString(strings.TrimPrefix(trimmed, "sha256="))
		if err != nil {
			return ErrInvalidSignature
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		if subtle.ConstantTimeCompare(got, mac.Sum(nil)) == 1 {
			return nil
		}
		return ErrInvalidSignature
	case "shopify", PresetShopify:
		if secret == "" {
			return ErrInvalidSignature
		}
		got, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header))
		if err != nil {
			return ErrInvalidSignature
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		if subtle.ConstantTimeCompare(got, mac.Sum(nil)) == 1 {
			return nil
		}
		return ErrInvalidSignature
	default:
		return fmt.Errorf("unknown signature preset %q", preset)
	}
}

// VerifyRequest extracts the appropriate header for preset and verifies the request body.
func VerifyRequest(preset, secret string, h http.Header, body []byte, now time.Time, maxAge time.Duration) error {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "", PresetSpoolHook:
		return VerifySpoolHook(secret, h.Get("X-SpoolHook-Signature"), body, now, maxAge)
	case "hook", PresetHook:
		sigVal := strings.TrimSpace(h.Get("X-Hook-Signature"))
		if sigVal == "" {
			sigVal = strings.TrimSpace(h.Get("X-SpoolHook-Signature"))
		}
		if sigVal == "" {
			keys := make([]string, 0, len(h))
			for k := range h {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				lk := strings.ToLower(k)
				if strings.HasPrefix(lk, "x-") && strings.HasSuffix(lk, "hook-signature") && len(h[k]) > 0 {
					if v := strings.TrimSpace(h[k][0]); v != "" {
						sigVal = v
						break
					}
				}
			}
		}
		return VerifySpoolHook(secret, sigVal, body, now, maxAge)
	case "stripe", PresetStripe:
		return VerifySpoolHook(secret, h.Get("Stripe-Signature"), body, now, maxAge)
	case "github", PresetGitHub:
		return VerifyHeader(PresetGitHub, secret, h.Get("X-Hub-Signature-256"), body, now, maxAge)
	case "shopify", PresetShopify:
		return VerifyHeader(PresetShopify, secret, h.Get("X-Shopify-Hmac-Sha256"), body, now, maxAge)
	default:
		return fmt.Errorf("unknown signature preset %q", preset)
	}
}
