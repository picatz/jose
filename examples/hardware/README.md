# Hardware keys

Run `go test -race -v ./...` here with Go 1.27, cgo and a C compiler.
The [cloud tests](kms_test.go) implement the SDK calls locally. They use
real RSA keys without credentials or network access to either service.

## Envelope encryption

[seal and open](envelope_test.go) use compact [JWE](https://www.rfc-editor.org/rfc/rfc7516)
with RSA-OAEP-256 and A256GCM. The sender encrypts locally with the
recipient's public key. Only the wrapped content key goes to KMS.
The plaintext content key and payload exist in application memory.
Anyone with the public key can encrypt. [Verify a signed payload](../../pkg/jwe/nested_test.go)
when sender identity matters.

Provision a dedicated RSA decryption key. Load and pin its public key
and immutable provider identifier together from trusted configuration.
Reuse the SDK client across requests. Pick one adapter per key.

```go
// AWS SDK for Go v2. cfg comes from config.LoadDefaultConfig.
client := kms.NewFromConfig(cfg)
unwrap := awsKey(client, keyARN)
```

Use an [AWS KMS](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html)
ENCRYPT_DECRYPT key supporting RSAES_OAEP_SHA_256. Use the full key
ARN. Grant the receiver kms:Decrypt on that key only.

```go
// Google Cloud KMS. Close the client when the service shuts down.
client, err := gcp.NewKeyManagementClient(ctx)
if err != nil {
    return err
}
defer client.Close()
unwrap := googleKey(client, versionName)
```

Use a [Cloud KMS](https://cloud.google.com/kms/docs/encrypt-decrypt-rsa)
ASYMMETRIC_DECRYPT key version such as RSA_DECRYPT_OAEP_3072_SHA256,
with HSM protection if required. Grant useToDecrypt on the configured key.
Pass the full version resource name. Verify both CRC32C checks.

```go
wire, err := seal(publicKey, payload)
if err != nil {
    return err
}
plaintext, err := open(ctx, publicKey, unwrap, wire)
```

Bound bytes at ingress and limit concurrent calls before invoking KMS.
Record provider failures inside the adapter without logging key material.
JWE deliberately makes failed unwrap and failed authentication look alike.
Rotate by switching senders first. Keep prior decryption keys only as
long as authorized data requires them. Never turn a message header into a
provider resource name. Disabling a key cannot recall decrypted data.

## PKCS#11 signing

[issue](pkcs11_test.go) finds a single P-256 key by object ID, compares
its public key with a trusted copy, and passes the signer to `jwt.New`.
Use a non-exportable signing key. Configure the module, token and PIN at
startup and close the context after requests drain. A secret manager can
supply a PIN. Loading a private key from a secret manager would put the
private key in application memory.

To run the optional integration test, install SoftHSM 2, put
`softhsm2-util` on PATH and set `JOSE_SOFTHSM2_MODULE` to the absolute
path of its library. Use **only SoftHSM**. The test initializes a
disposable token in a temporary directory and generates a signing key.

```sh
JOSE_SOFTHSM2_MODULE=/usr/lib/softhsm/libsofthsm2.so go test -run TestSoftHSM -v
```

Disabling signing stops new issuance. Verifiers need a separate
[key withdrawal or token revocation](../../docs/rotation.md) decision.
