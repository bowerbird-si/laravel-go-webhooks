# Cookbook

Rotate an endpoint signing key without downtime, handle provider retries idempotently, and test webhook routes with a deterministic clock.

## Rotate a signing key

1. Configure the sender to sign the same ID, timestamp, and exact raw body with both the outgoing and incoming keys during the overlap window. Join the two entries with a single space in one `webhook-signature` header.
2. Deploy the receiver with the new endpoint key in `webhooks.NewFromSerializedSecret`. During the overlap, `Verify` evaluates every `v1,` entry in constant time (ignoring unknown versions) and accepts the delivery if any `v1,` entry matches. A malformed `v1,` entry cannot authenticate a delivery, but another valid `v1,` entry in the same header still succeeds.
3. Confirm that incoming deliveries are passing with the new key, then remove the old key from the sender.

```go
oldEndpoint, _ := webhooks.NewFromRawKey(oldKey)
newEndpoint, _ := webhooks.NewFromRawKey(newKey)

oldSig, _ := oldEndpoint.Sign(id, now, payload)
newSig, _ := newEndpoint.Sign(id, now, payload)
combined := oldSig + " " + newSig

// Receiver switched to newEndpoint accepts the combined header.
err := newEndpoint.Verify(id, strconv.FormatInt(now, 10), combined, payload, now)
```

## Process a delivery once

1. Protect the route with `laravelwebhooks.New(verifier)`. Inside the handler, read the authenticated ID with `id, ok := laravelwebhooks.VerifiedID(r)`.
2. Enforce a unique constraint on `(endpoint, webhook_id)` in your delivery table so duplicate deliveries cannot commit twice under concurrency.
3. Insert the delivery claim and apply the event's database changes in one transaction. When the unique constraint reports an already-processed ID, return `204 No Content` without repeating the side effect.
4. Roll back the transaction on transient errors so the provider's retry can claim the ID later. For external side effects, commit an outbox record alongside the claim and scope the downstream idempotency key to both the endpoint identifier and `id` whenever downstream consumers share a deduplication store.
5. Retain claimed IDs for at least the longer of your provider's retry horizon and the full signature freshness window (including allowed future clock skew), so a replayed delivery cannot succeed while its timestamp stays inside the tolerance window.

## Test a webhook route with a fixed clock

Use `WithClock` on `laravelwebhooks.VerifyWebhook` in tests so you can verify fixed timestamps, rotation windows, and boundary conditions without sleeping or depending on wall-clock time.

```go
fixed := time.Unix(1_750_000_000, 0)
mw := laravelwebhooks.New(verifier).
	WithMaxBodyBytes(64 * 1024).
	WithClock(func() time.Time { return fixed })
```

See [`laravelwebhooks/cookbook_test.go`](../laravelwebhooks/cookbook_test.go) for the compiled test backing these recipes.
