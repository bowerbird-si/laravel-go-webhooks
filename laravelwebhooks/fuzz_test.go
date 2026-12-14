package laravelwebhooks_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webhooks"
	"github.com/bowerbird-si/laravel-go-webhooks/laravelwebhooks"
)

func FuzzVerifyWebhookHeaders(f *testing.F) {
	const fixedNow int64 = 1_750_000_000
	v, err := webhooks.NewFromRawKey([]byte("synthetic-fuzz-middleware-key"))
	if err != nil {
		f.Fatalf("NewFromRawKey: %v", err)
	}
	validSig, err := v.Sign("msg_fuzz", fixedNow, []byte(`{"ok":true}`))
	if err != nil {
		f.Fatalf("Sign seed: %v", err)
	}

	f.Add("msg_fuzz", "1750000000", validSig, "application/json", []byte(`{"ok":true}`), uint8(0))
	f.Add("msg_fuzz", "1750000000", "v1,invalid", "application/json", []byte(`{"ok":true}`), uint8(0))
	f.Add("", "1750000000", "v1,invalid", "application/json", []byte{}, uint8(0))
	f.Add("msg_fuzz", "1750000000", "\xff", "application/json", []byte("x"), uint8(0))
	f.Add("msg_fuzz", "1750000000", "v1,invalid", "multipart/form-data; boundary=synth", []byte{}, uint8(0))
	f.Add("msg_fuzz", "1750000000", "v1,invalid", "application/json", []byte("0123456789abcdef0123456789abcdef"), uint8(1))
	f.Add("msg_fuzz", "1750000000", "v1,invalid", "application/json", []byte("x"), uint8(2))

	const capBytes int64 = 16
	mw := laravelwebhooks.New(v).
		WithMaxBodyBytes(capBytes).
		WithClock(func() time.Time { return time.Unix(fixedNow, 0) })

	f.Fuzz(func(t *testing.T, id, timestamp, sig, contentType string, body []byte, flags uint8) {
		// 1. Untrusted header / body fuzzing.
		req := httptest.NewRequest(http.MethodPost, "/webhooks/fuzz", bytes.NewReader(body))
		if flags&1 == 0 {
			req.Header.Set(webhooks.HeaderID, id)
		}
		if flags&2 != 0 {
			req.Header.Add(webhooks.HeaderID, id)
		}
		req.Header.Set(webhooks.HeaderTimestamp, timestamp)
		req.Header.Set(webhooks.HeaderSignature, sig)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if flags&4 != 0 {
			req.Header.Set("Trailer", "X-Fuzz")
		}

		called := false
		res := mw.Handle(web.NewRequest(req), func(r *web.Request) *web.Response {
			called = true
			if gotID, ok := laravelwebhooks.VerifiedID(r); !ok || gotID != id {
				t.Fatalf("VerifiedID = (%q, %v), want (%q, true)", gotID, ok, id)
			}
			gotBody, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(gotBody, body) {
				t.Fatalf("restored body mismatch: %q vs %q (err=%v)", gotBody, body, err)
			}
			return web.NoContent()
		})
		if res == nil {
			t.Fatal("nil response")
		}
		if !called {
			switch res.Status {
			case http.StatusUnauthorized, http.StatusRequestEntityTooLarge, http.StatusBadRequest:
			default:
				t.Fatalf("unexpected rejection status %d", res.Status)
			}
		}

		// 2. Authenticated round-trip and exact status assertions when id is valid.
		authSig, err := v.Sign(id, fixedNow, body)
		if err != nil {
			return
		}
		authReq := httptest.NewRequest(http.MethodPost, "/webhooks/fuzz", bytes.NewReader(body))
		authReq.Header.Set(webhooks.HeaderID, id)
		authReq.Header.Set(webhooks.HeaderTimestamp, strconv.FormatInt(fixedNow, 10))
		authReq.Header.Set(webhooks.HeaderSignature, authSig)
		authReq.Header.Set("Content-Type", "application/json")

		authCalled := false
		authRes := mw.Handle(web.NewRequest(authReq), func(r *web.Request) *web.Response {
			authCalled = true
			gotBody, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(gotBody, body) {
				t.Fatalf("authenticated body mismatch: %q vs %q (err=%v)", gotBody, body, err)
			}
			if r.ContentLength != int64(len(body)) {
				t.Fatalf("ContentLength = %d, want %d", r.ContentLength, len(body))
			}
			if rc, err := r.GetBody(); err != nil {
				t.Fatalf("GetBody: %v", err)
			} else {
				again, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil || !bytes.Equal(again, body) {
					t.Fatalf("GetBody mismatch: %q vs %q (err=%v)", again, body, err)
				}
			}
			return web.NoContent()
		})
		if int64(len(body)) > capBytes {
			if authCalled || authRes.Status != http.StatusRequestEntityTooLarge {
				t.Fatalf("over-cap auth = (called=%v, status=%d), want (false, 413)", authCalled, authRes.Status)
			}
		} else {
			if !authCalled || authRes.Status != http.StatusNoContent {
				t.Fatalf("in-cap auth = (called=%v, status=%d), want (true, 204)", authCalled, authRes.Status)
			}
		}
	})
}
