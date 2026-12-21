# Rotating verification keys

Use one verifier per trusted issuer and token purpose. Configure its issuer,
audience, algorithms and key source together. A token's `kid` is an untrusted
lookup hint. Keep URLs, tenant selection and database queries under application
control. Configure the same policy in every replica.

## Public JWKS

Share a [jwkhttp.Keys](../pkg/jwk/jwkhttp/example_test.go) across requests.
Call `source.Keys(ctx, "")` to warm it before accepting traffic. Check
`source.Status()` for refresh failures and time since the last success.
Direct responses with an ETag support conditional refresh. A 304 must
repeat the stored ETag. Invalidation clears it, and redirects never
forward it. The configured TTL still determines when to refresh.
Refresh is demand-driven. Each process shares its own fetches. Stagger
startup and periodic warmups across replicas, or use a trusted distribution
service with a bounded cache lifetime.

The [periodic warmup example](../pkg/jwk/jwkhttp/periodic_test.go) checks
an idle issuer every 60–75 seconds with a five-minute TTL. A check before
expiry uses the cache. The next check after expiry can refresh it even
without traffic. Requests can still trigger a fetch first. Monitor
`LastError` even when the lookup succeeds with stale keys. Cancel the
loop at shutdown. Reserve `Invalidate` for explicit withdrawal.

1. Publish the new public key alongside the old one under a fresh ID.
2. Allow for upstream cache lifetimes and verifier refresh intervals.
   Confirm distribution before signing with the new key. Unknown IDs
   can trigger an early fetch, subject to rate limiting.
3. Stop signing with the old key. Retain its public key through the last
   token's expiry plus clock skew, then remove it.

By default, the TTL is one hour. Refresh failures can extend use for
another 24 hours. Choose a TTL and stale window within your risk budget.
Negative `MaxStale` disables stale serving. Zero selects the default.

## Emergency withdrawal

Stop issuing with the compromised key. Distribute an authenticated,
issuer-scoped block by [public key thumbprint](../pkg/jwt/keysource_example_test.go).
Check every candidate, including keys with a different or absent ID.
Use a local, immutable revocation snapshot with a freshness deadline for
high-volume lookups. Precompute thumbprints when publishing large sets.
Return an error when required revocation data is unavailable.

Remove the key upstream, purge intermediate caches and call
`source.Invalidate()` on each replica from a trusted control path.
This bypasses local throttling. Never trigger it on signature failure.
A fresh fetch can still return an old key. Keep the block until distribution
is confirmed. An empty JWKS is a refresh failure. In-flight verification
and already established sessions need separate application policy.

## Internal distribution

The [snapshot example](../pkg/jwt/keysource_example_test.go) uses
`jwt.KeySourceFunc` with monotonic revisions and an expiry deadline.
Validate each complete update before publishing it. Keep key material
immutable. Bootstrap from a current trusted revision after restart and
reconcile periodically to recover lost events. Track the applied revision
and remove lagging replicas from service when required.

A successful empty lookup means no authorized key. A failed lookup
wraps `jwt.ErrKeysUnavailable` during verification. The standard
[HTTP handler](../pkg/jwt/jwthttp/handler.go) returns 503 on a lookup
failure. If a refresh fails and the named key has no cached candidate,
the lookup returns that failure. Cached matches remain usable within the
stale window. After a successful refresh a missing key gives 401.
Clients should back off with jitter and retry only safe requests.
A 503 should never trigger a fleet-wide credential refresh.

## Revoking one token

Use a [typed claim check](../pkg/jwt/revocation_test.go) after verification.
Require a unique [JWT ID](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.7)
and store the exact issuer and ID as separate fields. Keep the entry through
expiry plus the greatest skew accepted by any replica. Require expiry.
Only an authorized writer should be able to revoke credentials.

For immediate enforcement, read from a consistent shared store on every
request. Replication lag and cached negative results extend the acceptance
window. Bound lookup time and fail closed on errors. `jwthttp` maps
`jwt.ErrCheckUnavailable` to 503 and a revoked token to 401. This is local
enforcement. An OAuth [revocation endpoint](https://www.rfc-editor.org/rfc/rfc7009)
belongs to the authorization server, which must propagate its decisions.

For an explicit
401 Bearer `invalid_token` challenge, [TokenCache.Transport](../pkg/jwt/jwthttp/renew_test.go)
evicts the rejected credential for the next call without replaying the request.
