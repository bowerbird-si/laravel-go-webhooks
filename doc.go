// Package webhooks signs and verifies symmetric Standard Webhooks v1 messages.
//
// Construct a [Verifier] from an endpoint's whsec_ secret with
// [NewFromSerializedSecret] or from explicit key bytes with [NewFromRawKey],
// then call [Verifier.Sign] or [Verifier.Verify] with the exact body bytes.
//
// For Laravel for Go route middleware that buffers a bounded request body,
// validates the Standard Webhooks headers, and exposes the authenticated
// message ID on the request context, import subpackage
// [github.com/bowerbird-si/laravel-go-webhooks/laravelwebhooks].
package webhooks
