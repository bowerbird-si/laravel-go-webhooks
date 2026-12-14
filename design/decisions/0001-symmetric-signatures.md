# 0001. Symmetric v1 signatures

Date 2026-12-14

Standard Webhooks defines both symmetric v1 and asymmetric v2a signatures. The initial release implements symmetric v1 with the endpoint's preconfigured HMAC-SHA256 key, mirroring `bowerbird-si/laravel-rust-webhooks` v0.1.0. A sender can include signatures for both the outgoing and incoming keys in one `webhook-signature` header during rotation.

The core `webhooks` package stays free of framework dependencies and uses only the Go standard library so it builds on 32-bit targets and can be embedded in any Go service. The `laravelwebhooks` subpackage provides the Laravel for Go `web.Middleware` adapter and exposes the authenticated message ID via `context.Context` (`laravelwebhooks.VerifiedID(r)`) to support durable deduplication at the point where business effects are committed.
