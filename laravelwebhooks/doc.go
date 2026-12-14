// Package laravelwebhooks provides Laravel for Go route middleware that
// authenticates incoming Standard Webhooks v1 requests.
//
// Attach [New] to webhook routes (typically on Bare or API routes, before any
// route middleware that consumes the body). On success, the middleware
// restores the verified raw body bytes on the request and stores the
// authenticated webhook ID on the request context for [VerifiedID].
package laravelwebhooks
