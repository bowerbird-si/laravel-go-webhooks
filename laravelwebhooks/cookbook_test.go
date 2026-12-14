package laravelwebhooks_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webhooks"
	"github.com/bowerbird-si/laravel-go-webhooks/laravelwebhooks"
)

func TestCookbookKeyRotationAndFixedClock(t *testing.T) {
	oldEndpoint, err := webhooks.NewFromRawKey([]byte("synthetic-old-endpoint-key"))
	if err != nil {
		t.Fatalf("NewFromRawKey old: %v", err)
	}
	newEndpoint, err := webhooks.NewFromRawKey([]byte("synthetic-new-endpoint-key"))
	if err != nil {
		t.Fatalf("NewFromRawKey new: %v", err)
	}

	id := "msg_rotation_recipe"
	fixed := time.Unix(1_750_000_000, 0)
	now := fixed.Unix()
	payload := []byte(`{"type":"order.created"}`)

	oldSig, err := oldEndpoint.Sign(id, now, payload)
	if err != nil {
		t.Fatalf("old Sign: %v", err)
	}
	newSig, err := newEndpoint.Sign(id, now, payload)
	if err != nil {
		t.Fatalf("new Sign: %v", err)
	}
	combined := oldSig + " " + newSig

	if err := newEndpoint.Verify(id, strconv.FormatInt(now, 10), combined, payload, now); err != nil {
		t.Fatalf("Verify combined: %v", err)
	}

	mw := laravelwebhooks.New(newEndpoint).
		WithMaxBodyBytes(64 * 1024).
		WithClock(func() time.Time { return fixed })

	req := httptest.NewRequest(http.MethodPost, "/webhooks/orders", bytes.NewReader(payload))
	req.Header.Set(webhooks.HeaderID, id)
	req.Header.Set(webhooks.HeaderTimestamp, strconv.FormatInt(now, 10))
	req.Header.Set(webhooks.HeaderSignature, combined)

	var gotID string
	res := mw.Handle(web.NewRequest(req), func(r *web.Request) *web.Response {
		var ok bool
		gotID, ok = laravelwebhooks.VerifiedID(r)
		if !ok {
			return web.NoContent().WithStatus(http.StatusUnauthorized)
		}
		return web.NoContent()
	})
	if res.Status != http.StatusNoContent || gotID != id {
		t.Fatalf("status=%d gotID=%q, want (204, %q)", res.Status, gotID, id)
	}
}
