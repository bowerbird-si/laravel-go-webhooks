# Differences from the Rust package

Compare the Go API, error handling, and Laravel for Go middleware with the companion Rust package [`laravel-rust-webhooks`](https://oss.bowerbird.si/webhooks/).

Both packages implement the same Standard Webhooks v1 HMAC-SHA256 wire contract, pass the published v1 interoperability vector, enforce the same 300-second default tolerance and 1 MiB default middleware body cap, and produce identical signatures for the same inputs. The deliberate differences below follow Go and Laravel for Go idioms.

| Area | `laravel-rust-webhooks` (Rust) | `laravel-go-webhooks` (Go) |
| --- | --- | --- |
| Package split | Single crate with optional default `laravel` Cargo feature | Framework-free root package `webhooks` (Go stdlib only) plus `laravelwebhooks` subpackage for Laravel for Go |
| Verifier type & constructors | `StandardWebhookVerifier::from_serialized_secret`, `from_raw_key`, `with_tolerance_secs` | `webhooks.Verifier`, `NewFromSerializedSecret`, `NewFromRawKey`, `(*Verifier).WithToleranceSecs` |
| Error representation | Non-exhaustive `WebhookError` enum | Sentinel errors (`ErrInvalidSecret`, `ErrInvalidID`, `ErrInvalidTimestamp`, `ErrTimestampOutOfTolerance`, `ErrSignatureMismatch`) matched with `errors.Is` |
| Verified ID access | `request.extension::<VerifiedWebhookId>()` with `.as_str()` | `id, ok := laravelwebhooks.VerifiedID(r)` via `context.Context` |
| Middleware clock injection | Private test helper `authenticate_with_clock` | Exported `(*VerifyWebhook).WithClock(func() time.Time)` so application tests can pin the clock |
| Nil/zero values & negative cap | Prevented at compile time by Rust's type system (`usize` cap, private constructor) | Checked at runtime: nil or zero `*Verifier` returns `ErrInvalidSecret`; nil middleware, nil/zero verifier, or negative `WithMaxBodyBytes` fails closed with `500` |
| Redacted output | Custom `fmt::Debug` implementation | Value-receiver `Format`, `String`, `GoString`, and `LogValue` (`slog.LogValuer`) omit key bytes for both values and pointers |
| Header case & duplicates | Axum `HeaderMap::get_all` on canonical lowercase headers | Strict ASCII case-insensitive scan across `r.Header` keys so non-canonical map keys are counted for duplicates while Unicode fold equivalents are rejected |
| HTTP trailers | Rejects any HTTP trailer frame emitted by the Axum body stream with `400` | Rejects announced (`Trailer` header) or Laravel-visible (`r.Trailer`) trailers with `400`; Go's HTTP/2 server exposes only predeclared trailers and Laravel's request copy does not expose unannounced HTTP/1.1 trailers |
| Form spoofing middleware | Global `SpoofMethods` in `laravel-rust` 0.3 reads form `POST` bodies before route middleware | Global `middleware.SpoofMethods` in `go.laravel.com` v0.3 peeks up to 64 KiB and replays those bytes, but still rewrites `r.Method` on `X-HTTP-Method-Override` or `_method` |
| Route mounting & CSRF | Route-level middleware without CSRF on non-web routes | Mount webhook routes on `Routes.Bare` or `Routes.API` (outside `Routes.Web`'s `ValidateCSRFToken` stack) |
