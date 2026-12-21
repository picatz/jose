# Application threat model

Assume a peer can choose every input byte, replay a valid message and
encrypt arbitrary content to any public recipient key. Trust the local
configuration, clock, key provider and transport to the configured issuer.
A compromised issuer can mint valid tokens until its keys lose trust.

| Decision | Application responsibility |
| --- | --- |
| Which verifier runs? | Select a policy for the endpoint and token purpose. Bind issuer, audience, type, algorithms and key source together. Treat `kid` as a lookup hint within that source. |
| Who sent encrypted data? | Anyone with the public key can encrypt. [Verify the inner signature](../pkg/jwe/nested_test.go) with an independent issuer key. Require the expected nesting depth and content type. |
| Which resource owns this message? | For JSON JWE, pass independently derived bytes to `DecryptJSONWithAAD`. Use an unambiguous encoding. AAD is visible. Ignore unprotected headers for authorization. |
| What can the subject do? | Validate application claims after verification. Scope identities to the issuer. Check authorization for the requested resource on each request. |
| Can a request be repeated? | Expiry bounds the acceptance window. For single use, atomically record a verified identifier across accepting replicas through expiry plus skew. For DPoP, check request and token binding and share replay state. |
| When does a withdrawn key stop working? | Account for every cache and stale window. [Distribute emergency withdrawals](rotation.md) to all replicas. Removing a published key cannot recover plaintext already disclosed. |

Bound request bytes before parsing, including encodings inside the request.
Set timeouts and concurrency limits for network, KMS and private key work.
A hardware key protects key material but still needs access controls on
signing and decryption. Return a generic failure to peers. Record error
categories internally without tokens, keys or plaintext.

See [standards coverage](standards.md) for supported profiles and the
[review record](evidence/reviewed.md) for the revision it covers.
