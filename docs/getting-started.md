# Getting started

Install the module, sign and verify a raw payload, and attach route middleware to authenticate incoming Standard Webhooks deliveries in Laravel for Go.

## Install

Use Go 1.27 or later. The root `webhooks` package depends only on the Go standard library; the `laravelwebhooks` subpackage targets Laravel for Go v0.7.

```shellscript
go get github.com/bowerbird-si/laravel-go-webhooks
```

## Sign and verify a delivery

The [quick-start example](../example_test.go) signs a body with a synthetic `whsec_` key and verifies the resulting `v1,` signature. Load the provider's serialized `whsec_` secret with `webhooks.NewFromSerializedSecret`, or pass explicit key bytes to `webhooks.NewFromRawKey`. Supply the original `webhook-timestamp` header string, the exact raw body bytes, and the current Unix time in seconds to `Verify`.

```go
endpoint, err := webhooks.NewFromSerializedSecret(
	"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
)
if err != nil {
	return err
}

id := "msg_example"
var timestamp int64 = 1_750_000_000
payload := []byte(`{"type":"order.created"}`)

signature, err := endpoint.Sign(id, timestamp, payload)
if err != nil {
	return err
}

err = endpoint.Verify(id, strconv.FormatInt(timestamp, 10), signature, payload, timestamp+10)
```

`Verify` returns one of five sentinel errors matched with `errors.Is`:

| Error | Trigger |
| --- | --- |
| `webhooks.ErrInvalidSecret` | Empty key, missing `whsec_` prefix, whitespace, or invalid padded Base64 |
| `webhooks.ErrInvalidID` | Empty ID, non-ASCII/control bytes, or `.` / `,` in the ID |
| `webhooks.ErrInvalidTimestamp` | Timestamp is not a decimal `int64` Unix second string |
| `webhooks.ErrTimestampOutOfTolerance` | Timestamp differs from `nowUnixSecs` by more than `ToleranceSecs` |
| `webhooks.ErrSignatureMismatch` | No `v1,` entry in `webhook-signature` matches the expected HMAC-SHA256 |

## Protect a Laravel for Go route

See [`laravelwebhooks/example_test.go`](../laravelwebhooks/example_test.go) for a complete setup. Mount webhook routes on `Routes.Bare` or `Routes.API` so CSRF middleware does not reject external senders, and attach `laravelwebhooks.New(verifier)` before any route middleware that reads or parses the body.

```go
laravel.Options{
	Routes: laravel.Routes{
		Bare: func(route *routing.Router, _ *config.Config) {
			route.Post("/webhooks/orders", func(r *web.Request) *web.Response {
				id, ok := laravelwebhooks.VerifiedID(r)
				if !ok {
					return web.NoContent().WithStatus(http.StatusUnauthorized)
				}
				// Use id in your endpoint-scoped idempotency store.
				_ = id
				return web.NoContent()
			}).Middleware(laravelwebhooks.New(verifier))
		},
	},
}
```

On success, the middleware restores `r.Body` with the exact verified bytes so downstream handlers can read `r.Body` or decode JSON with `r.JSON[T]()`, and attaches the authenticated `webhook-id` to the request context for `laravelwebhooks.VerifiedID(r)`.

Under Laravel for Go v0.7's default global middleware stack, `middleware.SpoofMethods` inspects `POST` requests with `X-HTTP-Method-Override`, a `_method` query parameter, or a `_method` field in `application/x-www-form-urlencoded` or `multipart/form-data` bodies before routing runs. For `application/json` (the Standard Webhooks wire format) without method-override headers or query parameters, `SpoofMethods` leaves the request untouched. If your application must accept signed form deliveries that may carry `_method`, remove `middleware.SpoofMethods{}` in `laravel.Options.Middleware`.

| Setting | Default | Method |
| --- | --- | --- |
| Timestamp tolerance in either direction | 300 seconds, inclusive | `(*webhooks.Verifier).WithToleranceSecs` |
| Buffered request body limit | 1 MiB | `(*laravelwebhooks.VerifyWebhook).WithMaxBodyBytes` |
| Clock source for route middleware | `time.Now` | `(*laravelwebhooks.VerifyWebhook).WithClock` |

Laravel for Go v0.7 applies `Limits.Body` (2 MiB default) when a middleware or handler reads `r.Body` directly, including multipart bodies (`Limits.Uploads` applies only when Laravel reads the request as a form). If you raise `WithMaxBodyBytes` above that framework default, raise the route's `web.Limits{Body: ...}` so the framework does not reject the payload first.

Send one physical header each for `webhook-id`, `webhook-timestamp`, and `webhook-signature`. During key rotation, send space-separated signatures in a single `webhook-signature` header. The middleware returns an empty `401` on failed authentication, `413` above the byte cap, `400` on unreadable bodies, announced or Laravel-visible HTTP trailers, or empty multipart bodies, and `500` if the middleware is misconfigured or the clock returns a pre-epoch timestamp.

Read the [cookbook](cookbook.md) for key rotation and idempotent delivery handling, or see [Differences from the Rust package](differences-from-rust.md).
