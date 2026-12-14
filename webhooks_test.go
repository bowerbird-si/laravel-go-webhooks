package webhooks_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/bowerbird-si/laravel-go-webhooks"
)

const (
	testNow       int64 = 1_750_000_000
	testID              = "msg_exact"
	testTimestamp       = "1750000000"
)

var (
	testKey  = []byte("synthetic-key-for-examples")
	testBody = []byte(`{"sample": true}`)
)

func testEndpoint(t *testing.T) *webhooks.Verifier {
	t.Helper()
	v, err := webhooks.NewFromRawKey(testKey)
	if err != nil {
		t.Fatalf("NewFromRawKey: %v", err)
	}
	return v
}

func TestMatchesPublishedStandardWebhooksV1Vector(t *testing.T) {
	// https://github.com/standard-webhooks/standard-webhooks/blob/main/libraries/php/tests/WebhookTest.php
	v, err := webhooks.NewFromSerializedSecret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	if err != nil {
		t.Fatalf("NewFromSerializedSecret: %v", err)
	}

	id := "msg_p5jXN8AQM9LWM0D4loKWxJek"
	var timestamp int64 = 1_614_265_330
	body := []byte(`{"test": 2432232314}`)
	want := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="

	got, err := v.Sign(id, timestamp, body)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if got != want {
		t.Fatalf("Sign() = %q, want %q", got, want)
	}
	if err := v.Verify(id, "1614265330", want, body, timestamp); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestAuthenticatesReceivedTimestampSpelling(t *testing.T) {
	// Matches Rust twin golden vector:
	// HMAC-SHA256 of "msg_exact.0001750000000.{\"sample\": true}" with testKey.
	signature := "v1,SH46J5dOTfpTHEyDRQbI9n+QgHsI22t7R6NujTRpWfc="
	v := testEndpoint(t)

	if err := v.Verify(testID, "0001750000000", signature, testBody, testNow); err != nil {
		t.Fatalf("Verify leading zeroes: %v", err)
	}
	if err := v.Verify(testID, testTimestamp, signature, testBody, testNow); !errors.Is(err, webhooks.ErrSignatureMismatch) {
		t.Fatalf("Verify canonical timestamp against zero-padded sig = %v, want ErrSignatureMismatch", err)
	}

	canonical, err := v.Sign(testID, testNow, testBody)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := v.Verify(testID, "0001750000000", canonical, testBody, testNow); !errors.Is(err, webhooks.ErrSignatureMismatch) {
		t.Fatalf("Verify zero-padded timestamp against canonical sig = %v, want ErrSignatureMismatch", err)
	}
}

func TestAuthenticatesIDAndRawBody(t *testing.T) {
	v := testEndpoint(t)
	body := []byte("binary.\x00\xff\r\n")
	signature, err := v.Sign(testID, testNow, body)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if err := v.Verify(testID, testTimestamp, signature, body, testNow); err != nil {
		t.Fatalf("Verify exact: %v", err)
	}
	if err := v.Verify("msg_changed", testTimestamp, signature, body, testNow); !errors.Is(err, webhooks.ErrSignatureMismatch) {
		t.Fatalf("Verify changed ID = %v, want ErrSignatureMismatch", err)
	}
	if err := v.Verify(testID, testTimestamp, signature, []byte("binary.\x00\xff\n"), testNow); !errors.Is(err, webhooks.ErrSignatureMismatch) {
		t.Fatalf("Verify changed body = %v, want ErrSignatureMismatch", err)
	}
}

func TestAcceptsRotationPositionsAndIgnoresUnknownVersions(t *testing.T) {
	v := testEndpoint(t)
	current, err := v.Sign(testID, testNow, testBody)
	if err != nil {
		t.Fatalf("Sign current: %v", err)
	}
	prevVerifier, err := webhooks.NewFromRawKey([]byte("synthetic-previous-key-v1"))
	if err != nil {
		t.Fatalf("NewFromRawKey previous: %v", err)
	}
	previous, err := prevVerifier.Sign(testID, testNow, testBody)
	if err != nil {
		t.Fatalf("Sign previous: %v", err)
	}

	for _, sigs := range []string{
		fmt.Sprintf("v2a,unsupported  %s %s", current, previous),
		fmt.Sprintf("%s v1,! %s v99,unsupported", previous, current),
	} {
		if err := v.Verify(testID, testTimestamp, sigs, testBody, testNow); err != nil {
			t.Fatalf("Verify(%q): %v", sigs, err)
		}
	}

	unknown := strings.Replace(current, "v1,", "v2a,", 1)
	for _, sigs := range []string{
		"",
		"v1,=",
		unknown,
		previous,
		fmt.Sprintf("%s,%s", previous, current),
	} {
		if err := v.Verify(testID, testTimestamp, sigs, testBody, testNow); !errors.Is(err, webhooks.ErrSignatureMismatch) {
			t.Fatalf("Verify(%q) = %v, want ErrSignatureMismatch", sigs, err)
		}
	}
}

func TestToleranceBoundariesAndOverflowSafety(t *testing.T) {
	v := testEndpoint(t)
	if v.ToleranceSecs() != webhooks.DefaultToleranceSecs {
		t.Fatalf("ToleranceSecs() = %d, want %d", v.ToleranceSecs(), webhooks.DefaultToleranceSecs)
	}

	tolerance := int64(webhooks.DefaultToleranceSecs)
	for _, ts := range []int64{testNow - tolerance, testNow + tolerance} {
		sig, err := v.Sign(testID, ts, testBody)
		if err != nil {
			t.Fatalf("Sign(%d): %v", ts, err)
		}
		if err := v.Verify(testID, strconv.FormatInt(ts, 10), sig, testBody, testNow); err != nil {
			t.Fatalf("Verify boundary %d: %v", ts, err)
		}
	}

	for _, ts := range []int64{testNow - tolerance - 1, testNow + tolerance + 1, math.MinInt64, math.MaxInt64} {
		sig, err := v.Sign(testID, ts, testBody)
		if err != nil {
			t.Fatalf("Sign(%d): %v", ts, err)
		}
		if err := v.Verify(testID, strconv.FormatInt(ts, 10), sig, testBody, testNow); !errors.Is(err, webhooks.ErrTimestampOutOfTolerance) {
			t.Fatalf("Verify outside %d = %v, want ErrTimestampOutOfTolerance", ts, err)
		}
	}

	sigMin, err := v.Sign(testID, math.MinInt64, testBody)
	if err != nil {
		t.Fatalf("Sign MinInt64: %v", err)
	}
	minStr := strconv.FormatInt(math.MinInt64, 10)
	if err := v.Verify(testID, minStr, sigMin, testBody, math.MaxInt64); !errors.Is(err, webhooks.ErrTimestampOutOfTolerance) {
		t.Fatalf("Verify MinInt64 vs MaxInt64 = %v, want ErrTimestampOutOfTolerance", err)
	}

	wide := v.WithToleranceSecs(math.MaxUint64)
	if err := wide.Verify(testID, minStr, sigMin, testBody, math.MaxInt64); err != nil {
		t.Fatalf("Verify MinInt64 vs MaxInt64 with MaxUint64 tolerance: %v", err)
	}
	// Original verifier tolerance must not be mutated.
	if v.ToleranceSecs() != webhooks.DefaultToleranceSecs {
		t.Fatalf("original tolerance mutated to %d", v.ToleranceSecs())
	}
}

func TestCustomZeroToleranceRequiresExactSecond(t *testing.T) {
	v := testEndpoint(t).WithToleranceSecs(0)
	sig, err := v.Sign(testID, testNow, testBody)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := v.Verify(testID, testTimestamp, sig, testBody, testNow); err != nil {
		t.Fatalf("Verify exact second: %v", err)
	}
	if err := v.Verify(testID, testTimestamp, sig, testBody, testNow+1); !errors.Is(err, webhooks.ErrTimestampOutOfTolerance) {
		t.Fatalf("Verify +1s = %v, want ErrTimestampOutOfTolerance", err)
	}
	if err := v.Verify(testID, testTimestamp, sig, testBody, testNow-1); !errors.Is(err, webhooks.ErrTimestampOutOfTolerance) {
		t.Fatalf("Verify -1s = %v, want ErrTimestampOutOfTolerance", err)
	}
}

func TestRejectsEmptyOrAmbiguousEnvelopeFields(t *testing.T) {
	v := testEndpoint(t)
	sig, err := v.Sign(testID, testNow, testBody)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	for _, id := range []string{
		"",
		"msg.has.period",
		"msg,other",
		"msg_with\ttab",
		" msg_leading",
		"msg_trailing ",
		"msg\nnewline",
		"é",
	} {
		if _, err := v.Sign(id, testNow, testBody); !errors.Is(err, webhooks.ErrInvalidID) {
			t.Fatalf("Sign(%q) = %v, want ErrInvalidID", id, err)
		}
		if err := v.Verify(id, testTimestamp, sig, testBody, testNow); !errors.Is(err, webhooks.ErrInvalidID) {
			t.Fatalf("Verify(%q) = %v, want ErrInvalidID", id, err)
		}
	}

	for _, ts := range []string{
		"",
		"-",
		"1.0",
		" 1750000000",
		"1750000000 ",
		"+1750000000",
		"1e9",
		"9223372036854775808",
		"-9223372036854775809",
	} {
		if err := v.Verify(testID, ts, sig, testBody, testNow); !errors.Is(err, webhooks.ErrInvalidTimestamp) {
			t.Fatalf("Verify(ts=%q) = %v, want ErrInvalidTimestamp", ts, err)
		}
	}
}

func TestKeyConstructorsRedactionAndImmutability(t *testing.T) {
	for _, secret := range []string{
		"",
		"whsec_",
		"YXNk",
		" whsec_YXNk",
		"whsec_YXNk ",
		"whsec_ YXNk",
		"whsec_YX\nNk",
		"whsec_YX\rNk",
		"whsec__-==",
		"whsec_YQ",   // unpadded
		"whsec_YR==", // non-canonical trailing bits
	} {
		if _, err := webhooks.NewFromSerializedSecret(secret); !errors.Is(err, webhooks.ErrInvalidSecret) {
			t.Fatalf("NewFromSerializedSecret(%q) = %v, want ErrInvalidSecret", secret, err)
		}
	}
	if _, err := webhooks.NewFromRawKey(nil); !errors.Is(err, webhooks.ErrInvalidSecret) {
		t.Fatalf("NewFromRawKey(nil) = %v, want ErrInvalidSecret", err)
	}
	if _, err := webhooks.NewFromRawKey([]byte{}); !errors.Is(err, webhooks.ErrInvalidSecret) {
		t.Fatalf("NewFromRawKey(empty) = %v, want ErrInvalidSecret", err)
	}

	// Mutating the caller's slice must not affect the verifier.
	raw := []byte("a")
	decoded, err := webhooks.NewFromRawKey(raw)
	if err != nil {
		t.Fatalf("NewFromRawKey: %v", err)
	}
	raw[0] = 'z'

	serialized, err := webhooks.NewFromSerializedSecret("whsec_YQ==")
	if err != nil {
		t.Fatalf("NewFromSerializedSecret: %v", err)
	}
	sigDecoded, err := decoded.Sign(testID, testNow, testBody)
	if err != nil {
		t.Fatalf("decoded.Sign: %v", err)
	}
	sigSerialized, err := serialized.Sign(testID, testNow, testBody)
	if err != nil {
		t.Fatalf("serialized.Sign: %v", err)
	}
	if sigDecoded != sigSerialized {
		t.Fatalf("decoded sig %q != serialized sig %q", sigDecoded, sigSerialized)
	}

	for _, otherRaw := range [][]byte{
		[]byte("whsec_YQ=="),
		[]byte(" a "),
		{0x00, 0xff},
	} {
		other, err := webhooks.NewFromRawKey(otherRaw)
		if err != nil {
			t.Fatalf("NewFromRawKey(%x): %v", otherRaw, err)
		}
		otherSig, err := other.Sign(testID, testNow, testBody)
		if err != nil {
			t.Fatalf("other.Sign: %v", err)
		}
		if otherSig == sigDecoded {
			t.Fatalf("raw key %x unexpectedly matched single-byte key", otherRaw)
		}
	}

	// Formatting and structured logging must emit exact safe text for both
	// pointers and copied values across all verbs (including numeric verbs).
	v := testEndpoint(t)
	vVal := *v
	const wantStr = "Verifier{toleranceSecs: 300}"
	const wantGoStr = "webhooks.Verifier{toleranceSecs: 300}"

	for _, tc := range []struct {
		name string
		got  string
		want string
	}{
		{"ptr %v", fmt.Sprintf("%v", v), wantStr},
		{"val %v", fmt.Sprintf("%v", vVal), wantStr},
		{"ptr %+v", fmt.Sprintf("%+v", v), wantStr},
		{"val %+v", fmt.Sprintf("%+v", vVal), wantStr},
		{"ptr %s", fmt.Sprintf("%s", v), wantStr},
		{"val %s", fmt.Sprintf("%s", vVal), wantStr},
		{"ptr %#v", fmt.Sprintf("%#v", v), wantGoStr},
		{"val %#v", fmt.Sprintf("%#v", vVal), wantGoStr},
		{"ptr %x", fmt.Sprintf("%x", v), wantStr},
		{"val %x", fmt.Sprintf("%x", vVal), wantStr},
		{"ptr %X", fmt.Sprintf("%X", v), wantStr},
		{"val %X", fmt.Sprintf("%X", vVal), wantStr},
		{"ptr %d", fmt.Sprintf("%d", v), wantStr},
		{"val %d", fmt.Sprintf("%d", vVal), wantStr},
	} {
		if tc.got != tc.want {
			t.Fatalf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}))
	logger.Info("configured", "ptr", v, "val", vVal)
	const wantLog = "level=INFO msg=configured ptr.tolerance_secs=300 val.tolerance_secs=300\n"
	if got := logBuf.String(); got != wantLog {
		t.Fatalf("slog output = %q, want %q", got, wantLog)
	}

	// Nil pointer formatting must not panic or leak.
	var nilV *webhooks.Verifier
	for _, verb := range []string{"%v", "%+v", "%#v", "%x", "%d"} {
		if got := fmt.Sprintf(verb, nilV); got == "" {
			t.Fatalf("fmt.Sprintf(%q, nilV) returned empty string", verb)
		}
	}

	// Diagnostic bad-verb paths (%p, %w on value) and enclosing structs with an
	// unexported Verifier value field must never disclose key bytes in ASCII,
	// decimal, or hex form.
	markerKey := []byte("SYNTH_KEY_MARKER")
	mv, err := webhooks.NewFromRawKey(markerKey)
	if err != nil {
		t.Fatalf("NewFromRawKey marker: %v", err)
	}
	type enclosing struct {
		verifier webhooks.Verifier
	}
	wrapped := enclosing{verifier: *mv}
	var wrappedLog bytes.Buffer
	slog.New(slog.NewTextHandler(&wrappedLog, nil)).Info("wrapped", "holder", wrapped)

	leaks := []string{
		string(markerKey),
		"SYNTH",
		"83 89 78 84 72", // decimal bytes of "SYNTH"
		"53594e5448",     // lowercase hex of "SYNTH"
		"53594E5448",     // uppercase hex of "SYNTH"
	}
	verbP, verbW, verbX := "%p", "%w", "%x"
	diagnosticOutputs := map[string]string{
		"val %p":         fmt.Sprintf(verbP, *mv),
		"val %w":         fmt.Sprintf(verbW, *mv),
		"enclosing %v":   fmt.Sprintf("%v", wrapped),
		"enclosing %+v":  fmt.Sprintf("%+v", wrapped),
		"enclosing %#v":  fmt.Sprintf("%#v", wrapped),
		"enclosing %x":   fmt.Sprintf(verbX, wrapped),
		"enclosing slog": wrappedLog.String(),
	}
	for label, out := range diagnosticOutputs {
		for _, needle := range leaks {
			if strings.Contains(out, needle) {
				t.Fatalf("%s leaked key material (%q): %s", label, needle, out)
			}
		}
	}
}

func TestNilAndZeroVerifierFailClosed(t *testing.T) {
	var nilVerifier *webhooks.Verifier
	if nilVerifier.Valid() {
		t.Fatal("nil Valid() must be false")
	}
	if nilVerifier.WithToleranceSecs(10) != nil {
		t.Fatal("nil WithToleranceSecs must return nil")
	}
	if nilVerifier.ToleranceSecs() != 0 {
		t.Fatalf("nil ToleranceSecs() = %d, want 0", nilVerifier.ToleranceSecs())
	}
	if _, err := nilVerifier.Sign(testID, testNow, testBody); !errors.Is(err, webhooks.ErrInvalidSecret) {
		t.Fatalf("nil Sign = %v, want ErrInvalidSecret", err)
	}
	if err := nilVerifier.Verify(testID, testTimestamp, "v1,abc", testBody, testNow); !errors.Is(err, webhooks.ErrInvalidSecret) {
		t.Fatalf("nil Verify = %v, want ErrInvalidSecret", err)
	}

	var zero webhooks.Verifier
	if zero.Valid() {
		t.Fatal("zero Valid() must be false")
	}
	if _, err := zero.Sign(testID, testNow, testBody); !errors.Is(err, webhooks.ErrInvalidSecret) {
		t.Fatalf("zero Sign = %v, want ErrInvalidSecret", err)
	}
	if err := zero.Verify(testID, testTimestamp, "v1,abc", testBody, testNow); !errors.Is(err, webhooks.ErrInvalidSecret) {
		t.Fatalf("zero Verify = %v, want ErrInvalidSecret", err)
	}
}

func TestVerifierConcurrentUse(t *testing.T) {
	v := testEndpoint(t)
	sig, err := v.Sign(testID, testNow, testBody)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				got, err := v.Sign(testID, testNow, testBody)
				if err != nil || got != sig {
					t.Errorf("Sign() = %q, %v; want %q", got, err, sig)
					return
				}
				if err := v.Verify(testID, testTimestamp, sig, testBody, testNow); err != nil {
					t.Errorf("Verify() = %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
