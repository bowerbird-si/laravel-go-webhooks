package webhooks_test

import (
	"encoding/base64"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-webhooks"
)

func FuzzFromSerializedSecret(f *testing.F) {
	seeds := []string{
		"",
		"whsec_",
		"YXNk",
		"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
		" whsec_YQ==",
		"whsec_YQ== ",
		"whsec_YQ\n==",
		"whsec_YQ",
		"whsec_YR==",
		"whsec_!!!",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, secret string) {
		v, err := webhooks.NewFromSerializedSecret(secret)
		if err != nil {
			if !errors.Is(err, webhooks.ErrInvalidSecret) {
				t.Fatalf("unexpected error %v for secret %q", err, secret)
			}
			return
		}
		encoded, ok := strings.CutPrefix(secret, "whsec_")
		if !ok || encoded == "" {
			t.Fatalf("accepted secret without whsec_ prefix: %q", secret)
		}
		raw, decErr := base64.StdEncoding.Strict().DecodeString(encoded)
		if decErr != nil || len(raw) == 0 {
			t.Fatalf("accepted non-strict or empty base64 secret %q: %v", secret, decErr)
		}
		if reencoded := "whsec_" + base64.StdEncoding.EncodeToString(raw); reencoded != secret {
			t.Fatalf("accepted non-canonical secret %q (canonical %q)", secret, reencoded)
		}

		fromRaw, err := webhooks.NewFromRawKey(raw)
		if err != nil {
			t.Fatalf("NewFromRawKey failed for decoded secret: %v", err)
		}
		sig, err := v.Sign("msg_fuzz", 1_750_000_000, []byte("{}"))
		if err != nil {
			t.Fatalf("valid verifier failed Sign: %v", err)
		}
		rawSig, err := fromRaw.Sign("msg_fuzz", 1_750_000_000, []byte("{}"))
		if err != nil || rawSig != sig {
			t.Fatalf("raw key signature mismatch: %q vs %q (err=%v)", rawSig, sig, err)
		}
		if err := v.Verify("msg_fuzz", "1750000000", sig, []byte("{}"), 1_750_000_000); err != nil {
			t.Fatalf("valid verifier failed round-trip Verify: %v", err)
		}
	})
}

func FuzzVerify(f *testing.F) {
	v, err := webhooks.NewFromRawKey([]byte("synthetic-fuzz-key"))
	if err != nil {
		f.Fatalf("NewFromRawKey: %v", err)
	}
	validSig, err := v.Sign("msg_fuzz", 1_750_000_000, []byte(`{"event":"ping"}`))
	if err != nil {
		f.Fatalf("Sign seed: %v", err)
	}

	f.Add("msg_fuzz", "1750000000", validSig, []byte(`{"event":"ping"}`), int64(1_750_000_000))
	f.Add("msg_fuzz", "1750000000", "v1,invalid", []byte(`{"event":"ping"}`), int64(1_750_000_000))
	f.Add("", "1750000000", "v1,invalid", []byte{}, int64(1_750_000_000))
	f.Add("msg.dot", "1750000000", "v1,invalid", []byte{}, int64(1_750_000_000))
	f.Add("msg_fuzz", strconv.FormatInt(math.MinInt64, 10), "v1,invalid", []byte("x"), int64(math.MaxInt64))
	f.Add("msg_fuzz", "+1750000000", "v1,invalid", []byte("x"), int64(1_750_000_000))
	f.Add("msg_fuzz", "0001750000000", "v2a,ignored v1,bad "+validSig, []byte("x"), int64(1_750_000_000))

	f.Fuzz(func(t *testing.T, id, timestamp, signatures string, body []byte, now int64) {
		err := v.Verify(id, timestamp, signatures, body, now)
		if err != nil {
			switch {
			case errors.Is(err, webhooks.ErrInvalidID),
				errors.Is(err, webhooks.ErrInvalidTimestamp),
				errors.Is(err, webhooks.ErrTimestampOutOfTolerance),
				errors.Is(err, webhooks.ErrSignatureMismatch):
			default:
				t.Fatalf("unexpected error kind: %v", err)
			}
		} else {
			if id == "" || strings.ContainsAny(id, ".,") {
				t.Fatalf("Verify accepted invalid ID %q", id)
			}
			if !strings.Contains(signatures, "v1,") {
				t.Fatalf("Verify accepted signature list without v1,: %q", signatures)
			}
		}

		// Whenever id is valid, exercise an authenticated round-trip and
		// single-field tampering mutations.
		sig, signErr := v.Sign(id, now, body)
		if signErr != nil {
			if !errors.Is(signErr, webhooks.ErrInvalidID) {
				t.Fatalf("unexpected Sign error: %v", signErr)
			}
			return
		}
		nowStr := strconv.FormatInt(now, 10)
		if err := v.Verify(id, nowStr, "v2a,ignored "+sig+" v1,bad", body, now); err != nil {
			t.Fatalf("authenticated round-trip failed: %v", err)
		}
		tamperedBody := append(append([]byte(nil), body...), '!')
		if err := v.Verify(id, nowStr, sig, tamperedBody, now); !errors.Is(err, webhooks.ErrSignatureMismatch) {
			t.Fatalf("tampered body = %v, want ErrSignatureMismatch", err)
		}
		tamperedID := id + "x"
		if err := v.Verify(tamperedID, nowStr, sig, body, now); !errors.Is(err, webhooks.ErrSignatureMismatch) {
			t.Fatalf("tampered ID = %v, want ErrSignatureMismatch", err)
		}
	})
}
