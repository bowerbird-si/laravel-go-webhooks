# Standard Webhooks

This package implements symmetric Standard Webhooks v1 signing and verification for Go and Laravel for Go. Use it to sign outgoing payloads or verify incoming requests before handling their events.

## Wire contract

- Sign the message ID, decimal Unix timestamp in seconds, and raw body with HMAC-SHA256. Separate the fields with periods (`<id>.<timestamp>.<body>`) and encode the MAC as a standard padded Base64 `v1,` entry.
- Validate the ID and timestamp before computing the MAC. The ID must be nonempty visible ASCII excluding periods and commas. Verification authenticates the timestamp header string as received (including leading zeroes if present).
- Construct a verifier from a `whsec_` Base64 secret (`NewFromSerializedSecret`) or explicit raw key bytes (`NewFromRawKey`). Reject empty keys, non-canonical or unpadded Base64, and any whitespace. Redact secret material across both values and pointers in `fmt` (`Format`, `String`, `GoString`, including numeric verbs) and `slog` (`LogValue`) output.
- Compare MACs in constant time without short-circuiting across space-delimited `v1,` entries in `webhook-signature`, ignoring unknown signature versions so a sender can rotate keys.
- Use a 300-second freshness tolerance by default in both past and future directions (`DefaultToleranceSecs`), computed without signed-integer overflow across the full `int64` range. The caller supplies the current Unix time in seconds to the core `Verify` API.

## Package layout

- Root package `webhooks` (`github.com/bowerbird-si/laravel-go-webhooks`): framework-free standard-library-only core (`Verifier`, `NewFromSerializedSecret`, `NewFromRawKey`, `Sign`, `Verify`, sentinel errors, and header name constants).
- Subpackage `laravelwebhooks` (`github.com/bowerbird-si/laravel-go-webhooks/laravelwebhooks`): Laravel for Go `web.Middleware` (`VerifyWebhook`, `New`, `WithMaxBodyBytes`, `WithClock`, `VerifiedID`, `DefaultMaxBodyBytes`).

## Laravel route middleware

Configure one verifier per endpoint key and attach `laravelwebhooks.New(verifier)` to routes receiving webhooks (typically `Routes.Bare` or `Routes.API` so CSRF middleware does not reject external deliveries). The middleware:

1. Requires exactly one physical header value (strict ASCII case-insensitive across `r.Header`) for each of `webhook-id`, `webhook-timestamp`, and `webhook-signature`, with valid HTTP header ASCII bytes.
2. Reads the request body up to a bounded byte cap (`DefaultMaxBodyBytes`, 1 MiB by default; 0 permits only an empty body), closing the original body and rejecting upstream or local limit overflows with `413 Request Entity Too Large` and read errors, announced or Laravel-visible HTTP trailers, or empty `multipart/form-data` bodies with `400 Bad Request`. (Go's HTTP/2 server exposes only predeclared `Trailer` fields, and Laravel's request copy does not receive unannounced HTTP/1.1 trailers.)
3. Samples the clock after collecting the body (failing closed with `500 Internal Server Error` if the middleware is misconfigured with a nil/zero verifier or negative cap, or if the clock returns a pre-epoch timestamp).
4. Verifies the signature against the exact buffered bytes, returning `401 Unauthorized` on failure before calling the handler.
5. Restores `r.Body` (and `r.GetBody`/`r.ContentLength`) with the exact verified bytes and stores the authenticated message ID on the request context (`laravelwebhooks.VerifiedID(r)`).

See [the quick start](../example_test.go) for core signing and verification and [the Laravel route example](../laravelwebhooks/example_test.go) plus [Getting started](../docs/getting-started.md) for route setup.

## Scope

The package handles symmetric v1 signatures. Applications own delivery and retry scheduling, durable idempotency, payload parsing, and authorization for the verified event.
