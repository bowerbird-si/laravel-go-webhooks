package laravelwebhooks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webhooks"
)

// DefaultMaxBodyBytes is the default inclusive maximum webhook body size in
// bytes (1 MiB).
const DefaultMaxBodyBytes int64 = 1024 * 1024

const maxConsecutiveEmptyReads = 100

type verifiedIDKey struct{}

// VerifiedID returns the authenticated webhook-id header value attached to ctx
// by [VerifyWebhook], and reports whether one is present.
//
// Because [*web.Request] implements [context.Context], handlers can pass r
// directly:
//
//	id, ok := laravelwebhooks.VerifiedID(r)
func VerifiedID(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	id, ok := ctx.Value(verifiedIDKey{}).(string)
	return id, ok
}

// VerifyWebhook is Laravel for Go route middleware that authenticates incoming
// Standard Webhooks v1 requests using one endpoint's [webhooks.Verifier].
//
// Register it on routes receiving webhook deliveries (typically Routes.Bare or
// Routes.API so CSRF middleware does not reject external senders), before any
// route middleware that consumes the body. Under Laravel for Go v0.7's default
// global stack, [go.laravel.com/middleware.SpoofMethods] rewrites POST requests
// carrying X-HTTP-Method-Override, a _method query parameter, or a _method form
// field in application/x-www-form-urlencoded or multipart/form-data bodies
// before route middleware runs; remove SpoofMethods globally in
// laravel.Options.Middleware if your application must accept signed deliveries
// containing those fields.
//
// Requests must supply exactly one physical header value for each of
// webhook-id, webhook-timestamp, and webhook-signature (multiple rotation
// signatures belong space-separated in a single webhook-signature header). On
// success, the downstream request receives the exact verified body bytes and
// the authenticated ID accessible through [VerifiedID]. Rejected requests
// receive an empty response with status 401 (authentication failure), 413
// (body exceeds cap), 400 (unreadable body, announced or Laravel-visible HTTP
// trailers, or empty multipart body), or 500 (invalid middleware configuration
// or pre-epoch clock).
type VerifyWebhook struct {
	verifier     *webhooks.Verifier
	maxBodyBytes int64
	now          func() time.Time
}

// New binds a [VerifyWebhook] middleware to verifier with
// [DefaultMaxBodyBytes] and [time.Now] as the clock.
func New(verifier *webhooks.Verifier) *VerifyWebhook {
	return &VerifyWebhook{
		verifier:     verifier,
		maxBodyBytes: DefaultMaxBodyBytes,
		now:          time.Now,
	}
}

// WithMaxBodyBytes returns a copy of m with the inclusive body byte cap set to
// bytes. A zero cap permits only an empty body. A negative cap causes the
// middleware to fail closed with 500 Internal Server Error.
//
// Laravel for Go v0.7 applies Limits.Body (2 MiB default) when a middleware or
// handler reads r.Body directly, including multipart bodies (Limits.Uploads
// applies only when Laravel reads the request as a form). If you raise bytes
// above that default, raise the route's Limits.Body field so the framework does
// not reject the request first.
func (m *VerifyWebhook) WithMaxBodyBytes(bytes int64) *VerifyWebhook {
	if m == nil {
		return nil
	}
	return &VerifyWebhook{
		verifier:     m.verifier,
		maxBodyBytes: bytes,
		now:          m.now,
	}
}

// WithClock returns a copy of m that reads the current time from now instead
// of [time.Now]. Passing nil restores [time.Now].
func (m *VerifyWebhook) WithClock(now func() time.Time) *VerifyWebhook {
	if m == nil {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &VerifyWebhook{
		verifier:     m.verifier,
		maxBodyBytes: m.maxBodyBytes,
		now:          now,
	}
}

// MaxBodyBytes returns the configured inclusive body byte cap.
func (m *VerifyWebhook) MaxBodyBytes() int64 {
	if m == nil {
		return 0
	}
	return m.maxBodyBytes
}

// String formats m without exposing secret key material.
func (m VerifyWebhook) String() string {
	return fmt.Sprintf("VerifyWebhook{maxBodyBytes: %d, verifier: %v}", m.maxBodyBytes, m.verifier)
}

// GoString formats m for %#v without exposing secret key material.
func (m VerifyWebhook) GoString() string {
	return fmt.Sprintf("laravelwebhooks.VerifyWebhook{maxBodyBytes: %d, verifier: %#v}", m.maxBodyBytes, m.verifier)
}

// Format implements [fmt.Formatter] so every fmt verb on both VerifyWebhook
// values and *VerifyWebhook pointers omits secret key material.
func (m VerifyWebhook) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, m.GoString())
		return
	}
	_, _ = io.WriteString(f, m.String())
}

// LogValue implements [slog.LogValuer] so structured logs never record key bytes
// for either VerifyWebhook values or *VerifyWebhook pointers.
func (m VerifyWebhook) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int64("max_body_bytes", m.maxBodyBytes),
		slog.Any("verifier", m.verifier),
	)
}

// Handle implements [web.Middleware].
func (m *VerifyWebhook) Handle(r *web.Request, next web.Next) *web.Response {
	if m == nil || !m.verifier.Valid() || m.maxBodyBytes < 0 || r == nil || r.Request == nil {
		return emptyStatus(http.StatusInternalServerError)
	}

	id, ok := singleHeader(r.Header, webhooks.HeaderID)
	if !ok {
		return emptyStatus(http.StatusUnauthorized)
	}
	timestamp, ok := singleHeader(r.Header, webhooks.HeaderTimestamp)
	if !ok {
		return emptyStatus(http.StatusUnauthorized)
	}
	signatures, ok := singleHeader(r.Header, webhooks.HeaderSignature)
	if !ok {
		return emptyStatus(http.StatusUnauthorized)
	}

	payload, status := readBoundedBody(r.Body, m.maxBodyBytes)
	if status != 0 {
		return emptyStatus(status)
	}

	// Reject requests carrying announced or Laravel-visible HTTP trailers.
	// Note: Go's net/http HTTP/2 server exposes only predeclared Trailer fields,
	// and Laravel's request copy does not receive unannounced HTTP/1.1 trailers.
	if len(r.Trailer) > 0 || hasHeaderFold(r.Header, "Trailer") {
		return emptyStatus(http.StatusBadRequest)
	}

	// An empty multipart body indicates an unreadable or previously consumed
	// multipart stream.
	if len(payload) == 0 && isMultipart(r.Header) {
		return emptyStatus(http.StatusBadRequest)
	}

	clock := m.now
	if clock == nil {
		clock = time.Now
	}
	nowSecs := clock().Unix()
	if nowSecs < 0 {
		return emptyStatus(http.StatusInternalServerError)
	}

	if err := m.verifier.Verify(id, timestamp, signatures, payload, nowSecs); err != nil {
		if errors.Is(err, webhooks.ErrInvalidSecret) {
			return emptyStatus(http.StatusInternalServerError)
		}
		return emptyStatus(http.StatusUnauthorized)
	}

	verifiedReq := r.WithContext(context.WithValue(r.Context(), verifiedIDKey{}, id))
	verifiedReq.Body = io.NopCloser(bytes.NewReader(payload))
	verifiedReq.ContentLength = int64(len(payload))
	verifiedReq.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(payload)), nil
	}

	return next(verifiedReq)
}

func emptyStatus(status int) *web.Response {
	return web.NoContent().WithStatus(status)
}

func singleHeader(headers http.Header, name string) (string, bool) {
	var found string
	count := 0
	for k, vals := range headers {
		if !asciiEqualFold(k, name) {
			continue
		}
		for _, v := range vals {
			count++
			if count > 1 {
				return "", false
			}
			found = v
		}
	}
	if count != 1 || !isHeaderASCII(found) {
		return "", false
	}
	return found, true
}

func hasHeaderFold(headers http.Header, name string) bool {
	for k, vals := range headers {
		if asciiEqualFold(k, name) && len(vals) > 0 {
			return true
		}
	}
	return false
}

// asciiEqualFold compares HTTP field names using strict ASCII case folding so
// non-ASCII Unicode fold equivalences (such as U+212A) never match ASCII names.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca := a[i]
		cb := b[i]
		if ca == cb {
			continue
		}
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func isHeaderASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b != '\t' && (b < 0x20 || b > 0x7e) {
			return false
		}
	}
	return true
}

func isMultipart(headers http.Header) bool {
	for k, vals := range headers {
		if !asciiEqualFold(k, "Content-Type") {
			continue
		}
		for _, v := range vals {
			mediaType, _, _ := strings.Cut(v, ";")
			if asciiEqualFold(strings.TrimSpace(mediaType), "multipart/form-data") {
				return true
			}
		}
	}
	return false
}

func readBoundedBody(body io.ReadCloser, maxBytes int64) ([]byte, int) {
	if body == nil || body == http.NoBody {
		return nil, 0
	}
	defer body.Close()

	var payload []byte
	var buf [32 * 1024]byte
	emptyReads := 0
	for {
		n, err := body.Read(buf[:])
		if n > 0 {
			emptyReads = 0
			remaining := maxBytes - int64(len(payload))
			if int64(n) > remaining {
				return nil, http.StatusRequestEntityTooLarge
			}
			payload = append(payload, buf[:n]...)
		} else if err == nil {
			emptyReads++
			if emptyReads >= maxConsecutiveEmptyReads {
				return nil, http.StatusBadRequest
			}
			continue
		}
		if err == io.EOF {
			return payload, 0
		}
		if err != nil {
			if isBodyTooLargeError(err) {
				return nil, http.StatusRequestEntityTooLarge
			}
			return nil, http.StatusBadRequest
		}
	}
}

func isBodyTooLargeError(err error) bool {
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return true
	}
	if webErr, ok := errors.AsType[*web.Error](err); ok && webErr.Status == http.StatusRequestEntityTooLarge {
		return true
	}
	return false
}
