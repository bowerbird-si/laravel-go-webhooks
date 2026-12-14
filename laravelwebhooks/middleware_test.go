package laravelwebhooks_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webhooks"
	"github.com/bowerbird-si/laravel-go-webhooks/laravelwebhooks"
)

const (
	testID        = "msg_orders"
	testPath      = "/webhooks/orders"
	testOtherPath = "/webhooks/other"
)

var (
	testBody     = []byte("{ \"test\": 1 }\n")
	testKey      = []byte("synthetic-orders-endpoint-key")
	testOtherKey = []byte("synthetic-other-endpoint-key")
)

type receiver struct {
	app   *laravel.App
	calls *atomic.Int64
}

func newReceiver(t *testing.T, capBytes int64) *receiver {
	t.Helper()
	return newReceiverWithOptions(t, capBytes, nil)
}

func newReceiverWithOptions(t *testing.T, capBytes int64, customize func(*laravel.Options)) *receiver {
	t.Helper()
	orders, err := webhooks.NewFromRawKey(testKey)
	if err != nil {
		t.Fatalf("NewFromRawKey orders: %v", err)
	}
	other, err := webhooks.NewFromRawKey(testOtherKey)
	if err != nil {
		t.Fatalf("NewFromRawKey other: %v", err)
	}

	var calls atomic.Int64
	handler := func(r *web.Request) *web.Response {
		calls.Add(1)
		id, ok := laravelwebhooks.VerifiedID(r)
		if !ok || id != testID {
			t.Errorf("VerifiedID = (%q, %v), want (%q, true)", id, ok, testID)
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("ReadAll restored body: %v", err)
			return web.NoContent().WithStatus(http.StatusInternalServerError)
		}
		if r.ContentLength != int64(len(raw)) {
			t.Errorf("ContentLength = %d, want %d", r.ContentLength, len(raw))
		}
		if r.GetBody == nil {
			t.Errorf("GetBody is nil after verification")
		} else {
			rc, err := r.GetBody()
			if err != nil {
				t.Errorf("GetBody(): %v", err)
			} else {
				again, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil || !bytes.Equal(again, raw) {
					t.Errorf("GetBody bytes = %q (err=%v), want %q", again, err, raw)
				}
			}
		}
		return &web.Response{
			Status: http.StatusOK,
			Header: http.Header{},
			Body:   raw,
		}
	}

	opts := laravel.Options{
		Config: testConfig(),
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Post(testPath, handler).Middleware(laravelwebhooks.New(orders).WithMaxBodyBytes(capBytes))
				route.Post(testOtherPath, handler).Middleware(laravelwebhooks.New(other).WithMaxBodyBytes(capBytes))
			},
		},
	}
	if customize != nil {
		customize(&opts)
	}

	app, err := laravel.New(opts)
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return &receiver{app: app, calls: &calls}
}

func testConfig() *config.Config {
	cfg := config.Default()
	cfg.App.Env = config.Testing
	cfg.App.Key = "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	return cfg
}

func (rc *receiver) send(req *http.Request) (int, []byte) {
	rec := httptest.NewRecorder()
	rc.app.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func (rc *receiver) rejects(t *testing.T, req *http.Request, wantStatus int) {
	t.Helper()
	before := rc.calls.Load()
	status, body := rc.send(req)
	if status != wantStatus {
		t.Fatalf("status = %d, want %d (body=%q)", status, wantStatus, string(body))
	}
	if len(body) != 0 {
		t.Fatalf("rejected body = %q, want empty", string(body))
	}
	if after := rc.calls.Load(); after != before {
		t.Fatalf("handler calls = %d, want %d (handler must not run on rejection)", after, before)
	}
}

func signedRequest(t *testing.T, path string, signingKey, signedBytes []byte, body io.Reader) *http.Request {
	t.Helper()
	now := time.Now().Unix()
	v, err := webhooks.NewFromRawKey(signingKey)
	if err != nil {
		t.Fatalf("NewFromRawKey: %v", err)
	}
	sig, err := v.Sign(testID, now, signedBytes)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, body)
	req.Header.Set(webhooks.HeaderID, testID)
	req.Header.Set(webhooks.HeaderTimestamp, strconv.FormatInt(now, 10))
	req.Header.Set(webhooks.HeaderSignature, sig)
	return req
}

type chunkedReader struct {
	chunks [][]byte
	err    error
	index  int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if c.index < len(c.chunks) {
		chunk := c.chunks[c.index]
		c.index++
		n := copy(p, chunk)
		if n < len(chunk) {
			c.chunks[c.index-1] = chunk[n:]
			c.index--
		}
		return n, nil
	}
	if c.err != nil {
		err := c.err
		c.err = nil
		return 0, err
	}
	return 0, io.EOF
}

func (c *chunkedReader) Close() error { return nil }

func TestVerifiesChunkedBodyAtCapAndRestoresExactBytes(t *testing.T) {
	rc := newReceiver(t, int64(len(testBody)))
	body := &chunkedReader{
		chunks: [][]byte{
			testBody[:3],
			{},
			testBody[3:8],
			testBody[8:],
		},
	}
	req := signedRequest(t, testPath, testKey, testBody, body)
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	req.TransferEncoding = []string{"chunked"}

	status, got := rc.send(req)
	if status != http.StatusOK || !bytes.Equal(got, testBody) {
		t.Fatalf("send = (%d, %q), want (200, %q)", status, got, testBody)
	}
	if rc.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", rc.calls.Load())
	}
}

func TestRejectsOneByteOverCapEvenWithValidSignatureAndUnknownLength(t *testing.T) {
	rc := newReceiver(t, int64(len(testBody)-1))
	body := &chunkedReader{
		chunks: [][]byte{
			testBody[:len(testBody)-1],
			testBody[len(testBody)-1:],
		},
	}
	req := signedRequest(t, testPath, testKey, testBody, body)
	req.ContentLength = -1

	rc.rejects(t, req, http.StatusRequestEntityTooLarge)
}

func TestRejectsBodyReadErrorEvenAfterAllSignedBytesArrived(t *testing.T) {
	rc := newReceiver(t, int64(len(testBody)))
	body := &chunkedReader{
		chunks: [][]byte{testBody},
		err:    errors.New("synthetic transport error"),
	}
	req := signedRequest(t, testPath, testKey, testBody, body)
	rc.rejects(t, req, http.StatusBadRequest)
}

func TestRejectsMissingDuplicateOrMalformedHeaders(t *testing.T) {
	rc := newReceiver(t, int64(len(testBody)))

	for _, name := range []string{webhooks.HeaderID, webhooks.HeaderTimestamp, webhooks.HeaderSignature} {
		missing := signedRequest(t, testPath, testKey, testBody, bytes.NewReader(testBody))
		missing.Header.Del(name)
		rc.rejects(t, missing, http.StatusUnauthorized)

		duplicate := signedRequest(t, testPath, testKey, testBody, bytes.NewReader(testBody))
		duplicate.Header.Add(name, duplicate.Header.Get(name))
		rc.rejects(t, duplicate, http.StatusUnauthorized)

		// Non-canonical map key alongside canonical key must also be rejected as duplicate.
		nonCanonicalDup := signedRequest(t, testPath, testKey, testBody, bytes.NewReader(testBody))
		nonCanonicalDup.Header[name] = []string{nonCanonicalDup.Header.Get(name)}
		rc.rejects(t, nonCanonicalDup, http.StatusUnauthorized)

		malformed := signedRequest(t, testPath, testKey, testBody, bytes.NewReader(testBody))
		malformed.Header.Set(name, "\xff")
		rc.rejects(t, malformed, http.StatusUnauthorized)
	}

	// Non-ASCII Unicode case-fold equivalent (U+212A Kelvin sign for 'k') must not match.
	unicodeFold := signedRequest(t, testPath, testKey, testBody, bytes.NewReader(testBody))
	idVal := unicodeFold.Header.Get(webhooks.HeaderID)
	unicodeFold.Header.Del(webhooks.HeaderID)
	unicodeFold.Header["webhoo\u212a-id"] = []string{idVal}
	rc.rejects(t, unicodeFold, http.StatusUnauthorized)
}

func TestRejectsTamperedBodiesAndKeysFromOtherEndpoints(t *testing.T) {
	rc := newReceiver(t, int64(len(testBody)))
	rc.rejects(t, signedRequest(t, testPath, testKey, testBody, strings.NewReader("changed")), http.StatusUnauthorized)
	rc.rejects(t, signedRequest(t, testOtherPath, testKey, testBody, bytes.NewReader(testBody)), http.StatusUnauthorized)
	rc.rejects(t, signedRequest(t, testPath, testOtherKey, testBody, bytes.NewReader(testBody)), http.StatusUnauthorized)

	status, got := rc.send(signedRequest(t, testOtherPath, testOtherKey, testBody, bytes.NewReader(testBody)))
	if status != http.StatusOK || !bytes.Equal(got, testBody) {
		t.Fatalf("other endpoint = (%d, %q), want (200, %q)", status, got, testBody)
	}
}

func TestZeroCapAcceptsEmptyBodyAndRejectsNonemptyBody(t *testing.T) {
	rc := newReceiver(t, 0)
	status, got := rc.send(signedRequest(t, testPath, testKey, nil, http.NoBody))
	if status != http.StatusOK || len(got) != 0 {
		t.Fatalf("empty body with 0 cap = (%d, %q), want (200, empty)", status, got)
	}
	rc.rejects(t, signedRequest(t, testPath, testKey, []byte("x"), strings.NewReader("x")), http.StatusRequestEntityTooLarge)
}

func TestRejectsUpstreamBodyLimitAs413(t *testing.T) {
	// Case 1: Laravel route Limits.Body smaller than VerifyWebhook cap.
	rc := newReceiverWithOptions(t, int64(len(testBody)), func(opts *laravel.Options) {
		orders, err := webhooks.NewFromRawKey(testKey)
		if err != nil {
			t.Fatalf("NewFromRawKey: %v", err)
		}
		opts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
			route.Post(testPath, func(r *web.Request) *web.Response {
				t.Error("handler should not run")
				return web.NoContent()
			}).Limits(web.Limits{Body: int64(len(testBody) - 1)}).Middleware(laravelwebhooks.New(orders))
		}
	})
	rc.rejects(t, signedRequest(t, testPath, testKey, testBody, bytes.NewReader(testBody)), http.StatusRequestEntityTooLarge)

	// Case 2: http.MaxBytesReader wrapping the body.
	v, err := webhooks.NewFromRawKey(testKey)
	if err != nil {
		t.Fatalf("NewFromRawKey: %v", err)
	}
	mw := laravelwebhooks.New(v)
	req := signedRequest(t, testPath, testKey, testBody, bytes.NewReader(testBody))
	req.Body = http.MaxBytesReader(httptest.NewRecorder(), req.Body, int64(len(testBody)-1))
	res := mw.Handle(web.NewRequest(req), func(*web.Request) *web.Response {
		t.Fatal("next must not be called")
		return nil
	})
	if res.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("MaxBytesReader status = %d, want 413", res.Status)
	}
}

func TestRejectsAnnouncedAndVisibleTrailersAtHTTPTransport(t *testing.T) {
	rc := newReceiver(t, int64(len(testBody)))

	// Direct httptest.NewRecorder checks.
	req := signedRequest(t, testPath, testKey, testBody, bytes.NewReader(testBody))
	req.Trailer = http.Header{"Webhook-Id": {"msg_trailer"}}
	rc.rejects(t, req, http.StatusBadRequest)

	announced := signedRequest(t, testPath, testKey, testBody, bytes.NewReader(testBody))
	announced.Header.Set("Trailer", "X-Custom-Trailer")
	rc.rejects(t, announced, http.StatusBadRequest)

	// Live HTTP/1.1 transport boundary checks over loopback TCP.
	srv := httptest.NewServer(rc.app)
	defer srv.Close()

	now := time.Now().Unix()
	v, err := webhooks.NewFromRawKey(testKey)
	if err != nil {
		t.Fatalf("NewFromRawKey: %v", err)
	}
	sig, err := v.Sign(testID, now, testBody)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	sendRawHTTP1 := func(extraHeader, trailerBlock string) (string, string) {
		t.Helper()
		addr := strings.TrimPrefix(srv.URL, "http://")
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		rawReq := fmt.Sprintf(
			"POST %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n%s: %s\r\n%s: %d\r\n%s: %s\r\n%s\r\n%x\r\n%s\r\n0\r\n%s\r\n",
			testPath, addr,
			webhooks.HeaderID, testID,
			webhooks.HeaderTimestamp, now,
			webhooks.HeaderSignature, sig,
			extraHeader,
			len(testBody), string(testBody),
			trailerBlock,
		)
		if _, err := io.WriteString(conn, rawReq); err != nil {
			t.Fatalf("write raw request: %v", err)
		}
		respBytes, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read raw response: %v", err)
		}
		head, body, _ := strings.Cut(string(respBytes), "\r\n\r\n")
		statusLine, _, _ := strings.Cut(head, "\r\n")
		return statusLine, body
	}

	// Valid chunked HTTP/1.1 delivery succeeds and echoes exact body.
	statusLine, body := sendRawHTTP1("", "")
	if !strings.Contains(statusLine, "200 OK") || body != string(testBody) {
		t.Fatalf("valid chunked HTTP/1.1 = (%q, %q), want (200 OK, %q)", statusLine, body, string(testBody))
	}
	if rc.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", rc.calls.Load())
	}

	// Announced chunked trailer is rejected with 400 and handler is not called.
	statusLine, body = sendRawHTTP1("Trailer: X-Webhook-Extra\r\n", "X-Webhook-Extra: injected\r\n")
	if !strings.Contains(statusLine, "400 Bad Request") || body != "" {
		t.Fatalf("announced trailer HTTP/1.1 = (%q, %q), want (400 Bad Request, empty)", statusLine, body)
	}
	if rc.calls.Load() != 1 {
		t.Fatalf("handler ran for trailer request: calls = %d", rc.calls.Load())
	}
}

func TestRejectsEmptyMultipartEvenWithValidEmptyBodySignature(t *testing.T) {
	rc := newReceiver(t, int64(len(testBody)))
	req := signedRequest(t, testPath, testKey, nil, http.NoBody)
	req.Header.Set("Content-Type", "Multipart/Form-Data; boundary=synth")
	rc.rejects(t, req, http.StatusBadRequest)
}

func TestDefaultConstructorEnforcesOneMiBCapInclusively(t *testing.T) {
	v, err := webhooks.NewFromRawKey(testKey)
	if err != nil {
		t.Fatalf("NewFromRawKey: %v", err)
	}
	var calls atomic.Int64
	app, err := laravel.New(laravel.Options{
		Config: testConfig(),
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Post(testPath, func(r *web.Request) *web.Response {
					calls.Add(1)
					raw, err := io.ReadAll(r.Body)
					if err != nil {
						return web.NoContent().WithStatus(http.StatusInternalServerError)
					}
					return &web.Response{Status: http.StatusOK, Header: http.Header{}, Body: raw}
				}).Middleware(laravelwebhooks.New(v))
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	rc := &receiver{app: app, calls: &calls}

	atCap := bytes.Repeat([]byte{'a'}, int(laravelwebhooks.DefaultMaxBodyBytes))
	status, echoed := rc.send(signedRequest(t, testPath, testKey, atCap, bytes.NewReader(atCap)))
	if status != http.StatusOK || len(echoed) != int(laravelwebhooks.DefaultMaxBodyBytes) {
		t.Fatalf("atCap = (%d, len=%d), want (200, %d)", status, len(echoed), laravelwebhooks.DefaultMaxBodyBytes)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}

	overCap := bytes.Repeat([]byte{'b'}, int(laravelwebhooks.DefaultMaxBodyBytes)+1)
	rc.rejects(t, signedRequest(t, testPath, testKey, overCap, bytes.NewReader(overCap)), http.StatusRequestEntityTooLarge)
}

func TestDefaultGlobalStackJSONAndFormSpoofing(t *testing.T) {
	rc := newReceiver(t, 1024)

	jsonBody := []byte(`{"_method":"DELETE","event":"order.created"}`)
	jsonReq := signedRequest(t, testPath, testKey, jsonBody, bytes.NewReader(jsonBody))
	jsonReq.Header.Set("Content-Type", "application/json")
	status, got := rc.send(jsonReq)
	if status != http.StatusOK || !bytes.Equal(got, jsonBody) {
		t.Fatalf("json POST = (%d, %q), want (200, %q)", status, got, jsonBody)
	}
	if rc.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", rc.calls.Load())
	}

	// Under Laravel for Go v0.3's default global SpoofMethods middleware,
	// a form-encoded POST with _method=DELETE rewrites r.Method before routing.
	formBody := []byte("_method=DELETE&event=order.created")
	formReq := signedRequest(t, testPath, testKey, formBody, bytes.NewReader(formBody))
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	status, _ = rc.send(formReq)
	if status != http.StatusMethodNotAllowed {
		t.Fatalf("form POST with _method=DELETE = %d, want 405", status)
	}
	if rc.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", rc.calls.Load())
	}
}

type clockAdvancingBody struct {
	data    []byte
	read    bool
	onRead  func()
}

func (b *clockAdvancingBody) Read(p []byte) (int, error) {
	if b.read {
		return 0, io.EOF
	}
	b.read = true
	if b.onRead != nil {
		b.onRead()
	}
	n := copy(p, b.data)
	return n, io.EOF
}

func (b *clockAdvancingBody) Close() error { return nil }

func TestClockSampledAfterBodyCollection(t *testing.T) {
	v, err := webhooks.NewFromRawKey(testKey)
	if err != nil {
		t.Fatalf("NewFromRawKey: %v", err)
	}
	v = v.WithToleranceSecs(10)

	var currentSec int64 = 1_750_000_000
	sig, err := v.Sign(testID, currentSec, testBody)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Advance the clock past tolerance during body collection; because the
	// middleware samples the clock after reading the body, verification must fail.
	req := httptest.NewRequest(http.MethodPost, testPath, &clockAdvancingBody{
		data: testBody,
		onRead: func() {
			currentSec += 11
		},
	})
	req.Header.Set(webhooks.HeaderID, testID)
	req.Header.Set(webhooks.HeaderTimestamp, strconv.FormatInt(1_750_000_000, 10))
	req.Header.Set(webhooks.HeaderSignature, sig)

	mw := laravelwebhooks.New(v).WithClock(func() time.Time {
		return time.Unix(currentSec, 0)
	})
	res := mw.Handle(web.NewRequest(req), func(*web.Request) *web.Response {
		t.Fatal("handler must not run after clock advances past tolerance during body read")
		return nil
	})
	if res.Status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", res.Status)
	}
}

func TestClockBeforeEpochAndMisconfigurationFailClosedWith500(t *testing.T) {
	v, err := webhooks.NewFromRawKey([]byte("synthetic-clock-test-key"))
	if err != nil {
		t.Fatalf("NewFromRawKey: %v", err)
	}
	body := []byte(`{"event":"ping"}`)
	sig, err := v.Sign("msg_clock", 0, body)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	makeReq := func() *web.Request {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/clock", bytes.NewReader(body))
		req.Header.Set(webhooks.HeaderID, "msg_clock")
		req.Header.Set(webhooks.HeaderTimestamp, "0")
		req.Header.Set(webhooks.HeaderSignature, sig)
		return web.NewRequest(req)
	}
	never := func(*web.Request) *web.Response {
		t.Fatal("next must not run")
		return nil
	}

	// Pre-epoch clock fails closed with 500.
	preEpoch := laravelwebhooks.New(v).WithClock(func() time.Time {
		return time.Unix(-1, 0)
	})
	if res := preEpoch.Handle(makeReq(), never); res.Status != http.StatusInternalServerError {
		t.Fatalf("pre-epoch status = %d, want 500", res.Status)
	}

	// Clock at Unix epoch succeeds.
	atEpoch := laravelwebhooks.New(v).WithClock(func() time.Time {
		return time.Unix(0, 0)
	})
	called := false
	res := atEpoch.Handle(makeReq(), func(r *web.Request) *web.Response {
		called = true
		id, ok := laravelwebhooks.VerifiedID(r)
		if !ok || id != "msg_clock" {
			t.Fatalf("VerifiedID = (%q, %v)", id, ok)
		}
		return web.NoContent()
	})
	if !called || res.Status != http.StatusNoContent {
		t.Fatalf("at-epoch = (called=%v, status=%d)", called, res.Status)
	}

	// Nil middleware, nil verifier, zero verifier (even without headers), and negative cap fail closed with 500.
	var nilMW *laravelwebhooks.VerifyWebhook
	if res := nilMW.Handle(makeReq(), never); res.Status != http.StatusInternalServerError {
		t.Fatalf("nil middleware status = %d, want 500", res.Status)
	}
	if res := laravelwebhooks.New(nil).Handle(makeReq(), never); res.Status != http.StatusInternalServerError {
		t.Fatalf("nil verifier status = %d, want 500", res.Status)
	}
	emptyReq := web.NewRequest(httptest.NewRequest(http.MethodPost, "/webhooks/clock", http.NoBody))
	if res := laravelwebhooks.New(&webhooks.Verifier{}).Handle(emptyReq, never); res.Status != http.StatusInternalServerError {
		t.Fatalf("zero verifier status without headers = %d, want 500", res.Status)
	}
	if res := laravelwebhooks.New(v).WithMaxBodyBytes(-1).Handle(makeReq(), never); res.Status != http.StatusInternalServerError {
		t.Fatalf("negative cap status = %d, want 500", res.Status)
	}
}

func TestVerifiedIDOnNilOrUnverifiedContext(t *testing.T) {
	var nilCtx context.Context
	if id, ok := laravelwebhooks.VerifiedID(nilCtx); ok || id != "" {
		t.Fatalf("VerifiedID(nil) = (%q, %v), want (\"\", false)", id, ok)
	}
	if id, ok := laravelwebhooks.VerifiedID(context.Background()); ok || id != "" {
		t.Fatalf("VerifiedID(Background) = (%q, %v), want (\"\", false)", id, ok)
	}
}

func TestMiddlewareRedactsSecretInFormattingAndLogs(t *testing.T) {
	v, err := webhooks.NewFromRawKey(testKey)
	if err != nil {
		t.Fatalf("NewFromRawKey: %v", err)
	}
	mw := laravelwebhooks.New(v)
	mwVal := *mw
	const wantStr = "VerifyWebhook{maxBodyBytes: 1048576, verifier: Verifier{toleranceSecs: 300}}"
	const wantGoStr = "laravelwebhooks.VerifyWebhook{maxBodyBytes: 1048576, verifier: webhooks.Verifier{toleranceSecs: 300}}"

	for _, tc := range []struct {
		name string
		got  string
		want string
	}{
		{"ptr %v", fmt.Sprintf("%v", mw), wantStr},
		{"val %v", fmt.Sprintf("%v", mwVal), wantStr},
		{"ptr %+v", fmt.Sprintf("%+v", mw), wantStr},
		{"val %+v", fmt.Sprintf("%+v", mwVal), wantStr},
		{"ptr %#v", fmt.Sprintf("%#v", mw), wantGoStr},
		{"val %#v", fmt.Sprintf("%#v", mwVal), wantGoStr},
		{"ptr %x", fmt.Sprintf("%x", mw), wantStr},
		{"val %x", fmt.Sprintf("%x", mwVal), wantStr},
		{"ptr %d", fmt.Sprintf("%d", mw), wantStr},
		{"val %d", fmt.Sprintf("%d", mwVal), wantStr},
	} {
		if tc.got != tc.want {
			t.Fatalf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}))
	logger.Info("mw", "ptr", mw, "val", mwVal)
	const wantLog = "level=INFO msg=mw ptr.max_body_bytes=1048576 ptr.verifier.tolerance_secs=300 val.max_body_bytes=1048576 val.verifier.tolerance_secs=300\n"
	if got := buf.String(); got != wantLog {
		t.Fatalf("slog output = %q, want %q", got, wantLog)
	}
}
