package webhooks_test

import (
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
		if !strings.HasPrefix(secret, "whsec_") {
			t.Fatalf("accepted secret without whsec_ prefix: %q", secret)
		}
		sig, err := v.Sign("msg_fuzz", 1_750_000_000, []byte("{}"))
		if err != nil {
			t.Fatalf("valid verifier failed Sign: %v", err)
		}
		if err := v.Verify("msg_fuzz", "1750000000", sig, []byte("{}"), 1_750_000_000); err != nil {
			t.Fatalf("valid verifier failed round-trip Verify: %v", err)
		}
	})
}

func FuzzVerify(f *testing.F) {
	f.Add("msg_fuzz", "1750000000", "v1,invalid", []byte(`{"event":"ping"}`), int64(1_750_000_000))
	f.Add("", "1750000000", "v1,invalid", []byte{}, int64(1_750_000_000))
	f.Add("msg.dot", "1750000000", "v1,invalid", []byte{}, int64(1_750_000_000))
	f.Add("msg_fuzz", strconv.FormatInt(math.MinInt64, 10), "v1,invalid", []byte("x"), int64(math.MaxInt64))
	f.Add("msg_fuzz", "+1750000000", "v1,invalid", []byte("x"), int64(1_750_000_000))
	f.Add("msg_fuzz", "0001750000000", "v2a,ignored v1,bad v1,alsobad", []byte("x"), int64(1_750_000_000))

	v, err := webhooks.NewFromRawKey([]byte("synthetic-fuzz-key"))
	if err != nil {
		f.Fatalf("NewFromRawKey: %v", err)
	}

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
			return
		}
		// Any accepted input must have a valid ID and non-empty v1, signature.
		if id == "" || strings.ContainsAny(id, ".,") {
			t.Fatalf("Verify accepted invalid ID %q", id)
		}
		if !strings.Contains(signatures, "v1,") {
			t.Fatalf("Verify accepted signature list without v1,: %q", signatures)
		}
	})
}
