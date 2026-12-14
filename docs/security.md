# Security

The configured endpoint key authenticates a webhook's ID, delivery timestamp, and raw body bytes. Your application still controls transport security, parsing, deduplication, and authorization.

- Serve webhook routes over HTTPS. Generate a distinct cryptographically random 24-64 byte signing key per endpoint, load it from your application secret store, and never log the raw key or `whsec_` string. `Verifier` and `VerifyWebhook` redact secret material for both values and pointers in `fmt` and `slog` output.
- Register `VerifyWebhook` on `Routes.Bare` or `Routes.API` before any route middleware that reads, normalizes, or decompresses the body. Under Laravel for Go v0.3's default global stack, `middleware.SpoofMethods` inspects `X-HTTP-Method-Override`, `_method` query parameters, and `_method` form fields before routing; remove `middleware.SpoofMethods{}` in `laravel.Options.Middleware` if your application must verify signed form deliveries.
- Keep `WithMaxBodyBytes` bounded to the largest payload the endpoint actually accepts (1 MiB default). Enforce TLS, request timeouts, and rate limits at the server or reverse proxy.
- Verify freshness within a bounded tolerance (300 seconds default), then record an atomic endpoint-scoped claim on `laravelwebhooks.VerifiedID(r)` retained across both the provider's retry horizon and the full signature freshness window (including allowed future clock skew). Keep host clocks synchronized with NTP. See [Process a delivery once](cookbook.md#process-a-delivery-once).
- Validate the decoded payload schema and authorize which event types the endpoint may apply. A valid signature proves only that a holder of that endpoint's symmetric key signed the message.

Report vulnerabilities through the [security policy](../SECURITY.md).
