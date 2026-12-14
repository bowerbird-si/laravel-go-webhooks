# Threat model

The receiver trusts the locally configured key for the specific endpoint and its own clock. Incoming headers, the body, and network framing are untrusted. A passing signature authenticates the bytes and signed metadata under that key.

| Risk | Control |
| --- | --- |
| Changed ID, timestamp, or payload | Validate signed field boundaries and authenticate the exact bytes with HMAC-SHA256. |
| Invalid or ambiguous request metadata | Reject missing, duplicate (including ASCII mixed-case non-canonical map keys), or non-ASCII/control-byte header fields. Accept only a matching `v1,` signature. |
| Timing disclosure during MAC comparison | Compare expected and supplied MACs using `crypto/subtle.ConstantTimeCompare` and evaluate every `v1,` entry in the header without short-circuiting. |
| Stale or future-dated delivery | Compare the authenticated timestamp against the verifier's clock using overflow-safe unsigned distance within the configured tolerance in either direction. |
| Repeated business effects | The handler atomically claims `laravelwebhooks.VerifiedID(r)` scoped to its endpoint and retains the claim across both the provider's retry horizon and the full signature freshness window (including allowed future clock skew). |
| Oversized, trailer-bearing, or interrupted request | The middleware enforces a streaming byte cap while collecting the body, maps upstream `Limits.Body`/`Limits.Uploads`/`http.MaxBytesError` limits to 413, rejects read errors, announced or Laravel-visible HTTP trailers (unannounced HTTP/1.1 trailers are not exposed by Laravel's request copy and HTTP/2 exposes only predeclared trailers), and empty multipart bodies with 400, and stops before calling the handler on any error. |
| Key exposure or mutation | Defensively clone caller-supplied key bytes on construction, keep key fields unexported, redact key bytes for both values and pointers in `Format`, `String`, `GoString`, and `LogValue`, and store keys in the application secret store. Rotate a compromised key and remove it from trusted configuration. |
| Misconfigured middleware or broken clock | Fail closed immediately with `500 Internal Server Error` if the verifier is nil/uninitialized or the body cap is negative, and fail closed with `500` if the clock returns a pre-Unix-epoch timestamp. |

Run verification before parsing or rewriting the body. The application also owns TLS, request timeouts, rate limits, payload validation, and endpoint and event authorization. A party that holds the symmetric key can sign messages for that endpoint.
