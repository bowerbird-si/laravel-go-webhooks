# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-14

### Added

- Standard-library-only `webhooks` core package implementing symmetric Standard Webhooks v1 HMAC-SHA256 signing and constant-time verification (`Verifier`, `NewFromSerializedSecret`, `NewFromRawKey`, `Sign`, `Verify`, `WithToleranceSecs`, `Valid`, sentinel errors, and header constants) with strict padded Base64 decoding, key-rotation list evaluation without short-circuiting, overflow-safe `int64` timestamp tolerance (300 seconds default), and redacted formatting/logging for both values and pointers.
- `laravelwebhooks` Laravel for Go v0.3 route middleware (`VerifyWebhook`, `New`, `WithMaxBodyBytes`, `WithClock`, `VerifiedID`, `DefaultMaxBodyBytes`) with streaming bounded body collection (1 MiB default), strict ASCII single-header checks, announced/Laravel-visible HTTP trailer and empty multipart rejection, post-body clock sampling, fail-closed `500` handling on misconfiguration or pre-epoch clocks, and exact body restoration (`Body`, `GetBody`, `ContentLength`).
- Standard Webhooks v1 interoperability tests, Rust-twin golden vectors, live HTTP/1.1 transport tests, three Go native fuzz targets with committed synthetic corpora, and user documentation for `oss.bowerbird.si`.
