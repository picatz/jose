package hardware_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/picatz/jose/pkg/jwe"
)

const (
	arn     = "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-123456789012"
	version = "projects/example/locations/global/keyRings/orders/cryptoKeys/inbox/cryptoKeyVersions/1"
)

// Emulate only the two SDK calls. The JWE and RSA operations are real.
type localKMS struct {
	key        *rsa.PrivateKey
	wrongKey   bool
	badCRC     bool
	unverified bool
}

func (k localKMS) decrypt(ctx context.Context, b []byte) ([]byte, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("missing deadline")
	}
	return k.key.Decrypt(nil, b, &rsa.OAEPOptions{Hash: crypto.SHA256})
}

func (k localKMS) Decrypt(ctx context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	if in.KeyId == nil || *in.KeyId != arn || in.EncryptionAlgorithm != types.EncryptionAlgorithmSpecRsaesOaepSha256 {
		return nil, errors.New("wrong AWS request")
	}
	data, err := k.decrypt(ctx, in.CiphertextBlob)
	id := arn
	if k.wrongKey {
		id = "other"
	}
	return &kms.DecryptOutput{KeyId: &id, EncryptionAlgorithm: in.EncryptionAlgorithm, Plaintext: data}, err
}

func (k localKMS) AsymmetricDecrypt(ctx context.Context, in *kmspb.AsymmetricDecryptRequest, _ ...gax.CallOption) (*kmspb.AsymmetricDecryptResponse, error) {
	if in.Name != version || in.CiphertextCrc32C == nil || in.CiphertextCrc32C.Value != checksum(in.Ciphertext) {
		return nil, errors.New("wrong Google request")
	}
	data, err := k.decrypt(ctx, in.Ciphertext)
	crc := checksum(data)
	if k.badCRC {
		crc++
	}
	return &kmspb.AsymmetricDecryptResponse{Plaintext: data, VerifiedCiphertextCrc32C: !k.unverified, PlaintextCrc32C: wrapperspb.Int64(crc)}, err
}

func TestEnvelope(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub := &key.PublicKey
	plaintext := bytes.Repeat([]byte("order"), 1000)
	wire, err := seal(pub, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	client := localKMS{key: key}
	for name, unwrap := range map[string]unwrapFunc{
		"AWS":    awsKey(client, arn),
		"Google": googleKey(client, version),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := open(t.Context(), pub, unwrap, wire)
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Fatalf("round trip: %v", err)
			}
		})
	}
	for name, unwrap := range map[string]unwrapFunc{
		"wrong ARN":          awsKey(localKMS{key: key, wrongKey: true}, arn),
		"unverified request": googleKey(localKMS{key: key, unverified: true}, version),
		"wrong response CRC": googleKey(localKMS{key: key, badCRC: true}, version),
		"unavailable":        func(context.Context, []byte) ([]byte, error) { return nil, errors.New("provider unavailable") },
	} {
		t.Run(name, func(t *testing.T) {
			got, err := open(t.Context(), pub, unwrap, wire)
			if got != nil || !errors.Is(err, jwe.ErrDecryption) {
				t.Fatalf("expected decryption failure, got %v", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	unexpected := func(context.Context, []byte) ([]byte, error) { t.Fatal("unexpected KMS call"); return nil, nil }
	if got, err := open(ctx, pub, unexpected, wire); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
}

func TestRecipientPolicy(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	r := recipient{&key.PublicKey, func([]byte) ([]byte, error) {
		t.Fatal("unexpected KMS call")
		return nil, nil
	}}
	for _, opts := range []*rsa.OAEPOptions{
		nil,
		{Hash: crypto.SHA1},
		{Hash: crypto.SHA256, MGFHash: crypto.SHA1},
		{Hash: crypto.SHA256, Label: []byte("other")},
	} {
		if _, err := r.Decrypt(nil, make([]byte, key.Size()), opts); err == nil {
			t.Fatalf("accepted options %+v", opts)
		}
	}
}
