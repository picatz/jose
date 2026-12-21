package hardware_test

import (
	"context"
	"crypto"
	"crypto/rsa"
	"errors"
	"hash/crc32"
	"io"
	"time"

	gcp "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwe"
)

// Only the wrapped content key goes to KMS. Pin the recipient's public
// key and immutable provider key ID together in trusted configuration.
func seal(pub *rsa.PublicKey, plaintext []byte) (string, error) {
	return jwe.Encrypt(header.Parameters{
		header.Algorithm:           jwa.RSAOAEP256,
		header.EncryptionAlgorithm: jwa.A256GCM,
	}, plaintext, pub)
}

type unwrapFunc func(context.Context, []byte) ([]byte, error)

func open(ctx context.Context, pub *rsa.PublicKey, unwrap unwrapFunc, wire string) ([]byte, error) {
	if len(wire) > 1<<20 {
		return nil, jwe.ErrMalformed
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	d := jwe.Decrypter{
		Key: recipient{pub, func(wrapped []byte) ([]byte, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return unwrap(ctx, wrapped)
		}},
		Algorithms:  []jwa.Algorithm{jwa.RSAOAEP256},
		Encryptions: []jwa.ContentEncryption{jwa.A256GCM},
	}
	plaintext, _, err := d.Decrypt(wire)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return plaintext, err
}

// crypto.Decrypter has no context parameter. Each call to open binds
// the request deadline to a fresh adapter over the shared SDK client.
type recipient struct {
	pub    *rsa.PublicKey
	unwrap func([]byte) ([]byte, error)
}

func (r recipient) Public() crypto.PublicKey { return r.pub }
func (r recipient) Decrypt(_ io.Reader, wrapped []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	o, ok := opts.(*rsa.OAEPOptions)
	if !ok || o == nil || o.Hash != crypto.SHA256 || (o.MGFHash != 0 && o.MGFHash != crypto.SHA256) || len(o.Label) != 0 || len(wrapped) != r.pub.Size() {
		return nil, errors.New("expected RSA-OAEP-256")
	}
	return r.unwrap(wrapped)
}

type awsAPI interface {
	Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

var _ awsAPI = (*kms.Client)(nil)

func awsKey(client awsAPI, arn string) unwrapFunc {
	return func(ctx context.Context, wrapped []byte) ([]byte, error) {
		const alg = types.EncryptionAlgorithmSpecRsaesOaepSha256
		result, err := client.Decrypt(ctx, &kms.DecryptInput{
			KeyId: &arn, CiphertextBlob: wrapped, EncryptionAlgorithm: alg,
		})
		if err != nil {
			return nil, err
		}
		if result == nil || result.KeyId == nil || *result.KeyId != arn || result.EncryptionAlgorithm != alg {
			return nil, errors.New("unexpected KMS key or algorithm")
		}
		return result.Plaintext, nil
	}
}

type googleAPI interface {
	AsymmetricDecrypt(context.Context, *kmspb.AsymmetricDecryptRequest, ...gax.CallOption) (*kmspb.AsymmetricDecryptResponse, error)
}

var _ googleAPI = (*gcp.KeyManagementClient)(nil)

func checksum(data []byte) int64 {
	return int64(crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)))
}

func googleKey(client googleAPI, version string) unwrapFunc {
	return func(ctx context.Context, wrapped []byte) ([]byte, error) {
		result, err := client.AsymmetricDecrypt(ctx, &kmspb.AsymmetricDecryptRequest{
			Name: version, Ciphertext: wrapped, CiphertextCrc32C: wrapperspb.Int64(checksum(wrapped)),
		})
		if err != nil {
			return nil, err
		}
		if !result.GetVerifiedCiphertextCrc32C() || result.PlaintextCrc32C == nil || result.PlaintextCrc32C.Value != checksum(result.Plaintext) {
			return nil, errors.New("Cloud KMS integrity check failed")
		}
		return result.Plaintext, nil
	}
}
