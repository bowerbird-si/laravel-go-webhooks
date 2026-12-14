package laravelwebhooks_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webhooks"
	"github.com/bowerbird-si/laravel-go-webhooks/laravelwebhooks"
)

func FuzzVerifyWebhookHeaders(f *testing.F) {
	f.Add("msg_fuzz", "1750000000", "v1,invalid", "application/json", []byte(`{"ok":true}`), uint8(0))
	f.Add("", "1750000000", "v1,invalid", "application/json", []byte{}, uint8(0))
	f.Add("msg_fuzz", "1750000000", "\xff", "application/json", []byte("x"), uint8(0))
	f.Add("msg_fuzz", "1750000000", "v1,invalid", "multipart/form-data; boundary=synth", []byte{}, uint8(0))
	f.Add("msg_fuzz", "1750000000", "v1,invalid", "application/json", []byte("0123456789abcdef0123456789abcdef"), uint8(1))
	f.Add("msg_fuzz", "1750000000", "v1,invalid", "application/json", []byte("x"), uint8(2))

	v, err := webhooks.NewFromRawKey([]byte("synthetic-fuzz-middleware-key"))
	if err != nil {
		f.Fatalf("NewFromRawKey: %v", err)
	}
	mw := laravelwebhooks.New(v).
		WithMaxBodyBytes(16).
		WithClock(func() time.Time { return time.Unix(1_750_000_000, 0) })

	f.Fuzz(func(t *testing.T, id, timestamp, sig, contentType string, body []byte, flags uint8) {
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
	})
}
