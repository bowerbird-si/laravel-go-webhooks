package laravelwebhooks_test

import (
	"net/http"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webhooks"
	"github.com/bowerbird-si/laravel-go-webhooks/laravelwebhooks"
)

func ExampleNew() {
	verifier, err := webhooks.NewFromSerializedSecret(
		"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
	)
	if err != nil {
		panic(err)
	}

	_ = laravel.Options{
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Post("/webhooks/orders", func(r *web.Request) *web.Response {
					id, ok := laravelwebhooks.VerifiedID(r)
					if !ok {
						return web.NoContent().WithStatus(http.StatusUnauthorized)
					}
					// Use id as the key in your endpoint-scoped idempotency store.
					_ = id
					return web.NoContent()
				}).Middleware(laravelwebhooks.New(verifier))
			},
		},
	}
}
