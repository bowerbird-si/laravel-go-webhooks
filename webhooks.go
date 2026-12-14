package webhooks

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
)

const (
	// HeaderID is the Standard Webhooks message identifier header name.
	HeaderID = "webhook-id"
	// HeaderTimestamp is the Standard Webhooks Unix timestamp header name.
	HeaderTimestamp = "webhook-timestamp"
	// HeaderSignature is the Standard Webhooks signature list header name.
	HeaderSignature = "webhook-signature"

	// DefaultToleranceSecs is the default inclusive maximum difference, in
	// seconds, between the delivery timestamp and the verifier's clock.
	DefaultToleranceSecs uint64 = 300

	secretPrefix = "whsec_"
	v1Prefix     = "v1,"
)

var (
	// ErrInvalidSecret reports a malformed whsec_ secret or an empty signing key.
	ErrInvalidSecret = errors.New("webhooks: invalid webhook signing secret")
	// ErrInvalidID reports an empty message ID or one containing disallowed bytes.
	ErrInvalidID = errors.New("webhooks: invalid webhook ID")
	// ErrInvalidTimestamp reports a timestamp that is not a decimal int64 Unix second value.
	ErrInvalidTimestamp = errors.New("webhooks: invalid webhook timestamp")
	// ErrTimestampOutOfTolerance reports a delivery timestamp outside the configured freshness window.
	ErrTimestampOutOfTolerance = errors.New("webhooks: webhook timestamp outside tolerance window")
	// ErrSignatureMismatch reports that no supported v1 signature matched the message.
	ErrSignatureMismatch = errors.New("webhooks: webhook signature mismatch")
)

type secretKey struct {
	raw []byte
}

// Verifier signs and verifies Standard Webhooks v1 messages for a single
// endpoint's symmetric HMAC-SHA256 key.
//
// A Verifier is immutable after construction and safe for concurrent use by
// multiple goroutines. Secret key material is stored behind an unexported
// pointer and omitted by [Verifier.Format], [Verifier.String],
// [Verifier.GoString], and [Verifier.LogValue] for both values and pointers,
// including fmt diagnostic verbs and nested unexported struct fields.
type Verifier struct {
	secret        *secretKey
	toleranceSecs uint64
}

// NewFromSerializedSecret decodes a whsec_ secret using strict standard padded
// Base64 and returns a [Verifier] configured with [DefaultToleranceSecs].
//
// The whsec_ prefix is required, padding must be canonical, and whitespace is
// rejected.
func NewFromSerializedSecret(secret string) (*Verifier, error) {
	encoded, ok := strings.CutPrefix(secret, secretPrefix)
	if !ok || encoded == "" || !isStrictBase64ASCII(encoded) {
		return nil, ErrInvalidSecret
	}
	key, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, ErrInvalidSecret
	}
	return NewFromRawKey(key)
}

// NewFromRawKey initializes a [Verifier] from nonempty raw key bytes and sets
// the freshness tolerance to [DefaultToleranceSecs].
//
// Every supplied byte is part of the key; the slice is cloned so later caller
// mutations do not affect the verifier. Generate a distinct cryptographically
// random 24-64 byte key for each endpoint.
func NewFromRawKey(key []byte) (*Verifier, error) {
	if len(key) == 0 {
		return nil, ErrInvalidSecret
	}
	return &Verifier{
		secret:        &secretKey{raw: bytes.Clone(key)},
		toleranceSecs: DefaultToleranceSecs,
	}, nil
}

// Valid reports whether v is non-nil and holds a configured nonempty signing key.
func (v *Verifier) Valid() bool {
	return v != nil && v.secret != nil && len(v.secret.raw) > 0
}

// WithToleranceSecs returns a copy of v with the inclusive timestamp tolerance,
// in seconds, applied to both past and future timestamps.
//
// A zero tolerance requires the delivery timestamp to equal nowUnixSecs. If v
// is nil, WithToleranceSecs returns nil.
func (v *Verifier) WithToleranceSecs(secs uint64) *Verifier {
	if v == nil {
		return nil
	}
	var cloned *secretKey
	if v.secret != nil {
		cloned = &secretKey{raw: bytes.Clone(v.secret.raw)}
	}
	return &Verifier{
		secret:        cloned,
		toleranceSecs: secs,
	}
}

// ToleranceSecs returns the configured inclusive timestamp tolerance in seconds.
func (v *Verifier) ToleranceSecs() uint64 {
	if v == nil {
		return 0
	}
	return v.toleranceSecs
}

// String formats v without exposing key material.
func (v Verifier) String() string {
	return fmt.Sprintf("Verifier{toleranceSecs: %d}", v.toleranceSecs)
}

// GoString formats v for %#v without exposing key material.
func (v Verifier) GoString() string {
	return fmt.Sprintf("webhooks.Verifier{toleranceSecs: %d}", v.toleranceSecs)
}

// Format implements [fmt.Formatter] so every fmt verb (including %+v, %#v, %x,
// and %d) on both Verifier values and *Verifier pointers omits key material.
func (v Verifier) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, v.GoString())
		return
	}
	_, _ = io.WriteString(f, v.String())
}

// LogValue implements [slog.LogValuer] so structured logs never record key bytes
// for either Verifier values or *Verifier pointers.
func (v Verifier) LogValue() slog.Value {
	return slog.GroupValue(slog.Uint64("tolerance_secs", v.toleranceSecs))
}

// Sign returns the v1,<base64> signature for id, timestamp (Unix seconds), and
// the exact body bytes.
//
// Use strconv.FormatInt(timestamp, 10) as the webhook-timestamp header value.
// The message ID must be nonempty visible ASCII (0x21-0x7E) excluding periods
// and commas.
func (v *Verifier) Sign(id string, timestamp int64, body []byte) (string, error) {
	if !v.Valid() {
		return "", ErrInvalidSecret
	}
	if !isValidID(id) {
		return "", ErrInvalidID
	}
	return v1Prefix + v.encodedMAC(id, strconv.FormatInt(timestamp, 10), body), nil
}

// Verify authenticates id, timestamp, and body against a space-separated list
// of Standard Webhooks signature entries using nowUnixSecs as the current Unix
// timestamp in seconds.
//
// The timestamp must be decimal with an optional leading minus and fit in an
// int64. Pass the original webhook-timestamp header value verbatim: leading
// zeroes, if present, are part of the signed input. Unknown signature versions
// are ignored, and every v1, entry is checked in constant time before deciding.
// Callers extracting values from an HTTP request must enforce header uniqueness.
func (v *Verifier) Verify(id, timestamp, signatures string, body []byte, nowUnixSecs int64) error {
	if !v.Valid() {
		return ErrInvalidSecret
	}
	if !isValidID(id) {
		return ErrInvalidID
	}
	timestampSecs, err := parseTimestamp(timestamp)
	if err != nil {
		return ErrInvalidTimestamp
	}
	if absDiff(nowUnixSecs, timestampSecs) > v.toleranceSecs {
		return ErrTimestampOutOfTolerance
	}

	expected := []byte(v.encodedMAC(id, timestamp, body))
	matched := 0
	for entry := range strings.SplitSeq(signatures, " ") {
		candidate, ok := strings.CutPrefix(entry, v1Prefix)
		if !ok {
			continue
		}
		matched |= subtle.ConstantTimeCompare([]byte(candidate), expected)
	}
	if matched == 1 {
		return nil
	}
	return ErrSignatureMismatch
}

func (v *Verifier) encodedMAC(id, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, v.secret.raw)
	_, _ = mac.Write([]byte(id))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(body)
	var sum [sha256.Size]byte
	return base64.StdEncoding.EncodeToString(mac.Sum(sum[:0]))
}

func isValidID(id string) bool {
	if id == "" {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if b < 0x21 || b > 0x7e || b == '.' || b == ',' {
			return false
		}
	}
	return true
}

func parseTimestamp(value string) (int64, error) {
	digits := strings.TrimPrefix(value, "-")
	if digits == "" {
		return 0, ErrInvalidTimestamp
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, ErrInvalidTimestamp
		}
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, ErrInvalidTimestamp
	}
	return parsed, nil
}

func absDiff(a, b int64) uint64 {
	if a >= b {
		return uint64(a) - uint64(b)
	}
	return uint64(b) - uint64(a)
}

func isStrictBase64ASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b >= 'A' && b <= 'Z') ||
			(b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') ||
			b == '+' || b == '/' || b == '=' {
			continue
		}
		return false
	}
	return true
}
