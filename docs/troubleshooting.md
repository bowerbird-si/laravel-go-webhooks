# Troubleshooting

Diagnose rejected webhook requests by checking headers, raw body preservation, clock skew, body size limits, and CSRF or method-spoofing middleware.

| Symptom | Cause and fix |
| --- | --- |
| A correctly signed delivery returns `401` | Confirm the route uses the sender's key for that endpoint, receives exactly one header each for `webhook-id`, `webhook-timestamp`, and `webhook-signature`, and verifies the exact raw bytes sent on the wire. Re-serializing JSON or altering whitespace changes the HMAC-SHA256. |
| New deliveries fail with `ErrTimestampOutOfTolerance` or `401` | Compare the receiver's clock against the sender's clock and ensure NTP synchronization is active. `webhook-timestamp` is the delivery attempt's Unix timestamp in seconds. |
| A large delivery returns `413` | Check `WithMaxBodyBytes` (default 1 MiB) and Laravel's route `Limits.Body` (default 2 MiB; in Laravel for Go v0.7, `Limits.Body` applies whenever a middleware or handler reads `r.Body` directly, including multipart bodies, while `Limits.Uploads` applies only when Laravel parses the request as a form). If the endpoint expects larger payloads, raise both limits together. |
| A webhook `POST` returns `403` from CSRF validation | Mount webhook routes on `Routes.Bare` or `Routes.API` rather than `Routes.Web`, which runs `ValidateCSRFToken`. |
| A signed form `POST` with `_method` returns `405` | Laravel's global `middleware.SpoofMethods` rewrites `r.Method` before routing. Remove `middleware.SpoofMethods{}` in `laravel.Options.Middleware` if you must accept signed form deliveries carrying `_method`. |
| A delivery with HTTP trailers returns `400` | `VerifyWebhook` rejects requests that announce or expose HTTP trailers (`Trailer` header or Laravel-visible `r.Trailer` entries) because trailers are outside the signed bytes. Strip or disable trailers at your sender or proxy. |
| The middleware returns `500` | Verify that `laravelwebhooks.New` received a non-nil, initialized `*webhooks.Verifier`, that `WithMaxBodyBytes` is non-negative, and that the host clock is not set before the Unix epoch. |
| A retried event applies twice | Read `id, ok := laravelwebhooks.VerifiedID(r)` and record an atomic endpoint-scoped claim before committing side effects. See [Process a delivery once](cookbook.md#process-a-delivery-once). |
