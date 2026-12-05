// Package remote signs with keys that never enter the process.
package remote

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"

	gcpkms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// WithSigner signs through whatever key the signer holds (an HSM, a KMS, a file).
func WithSigner(s crypto.Signer, msg []byte) ([]byte, error) {
	sum := sha256.Sum256(msg)
	return s.Sign(rand.Reader, sum[:], crypto.SHA256) // want PQ-SIGNER
}

// AWS signs with an ECDSA key in AWS KMS.
func AWS(ctx context.Context, c *kms.Client, id *string, digest []byte) ([]byte, error) {
	out, err := c.Sign(ctx, &kms.SignInput{KeyId: id, Message: digest, // want PQ-KMS-KEY
		SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256}) // want PQ-KMS-ALG
	if err != nil {
		return nil, err
	}
	return out.Signature, nil
}

// NewKeys creates a classical and a post-quantum key, and a symmetric one.
func NewKeys(ctx context.Context, c *kms.Client) {
	c.CreateKey(ctx, &kms.CreateKeyInput{KeySpec: types.KeySpecEccNistP256})      // want PQ-KMS-ALG
	c.CreateKey(ctx, &kms.CreateKeyInput{KeySpec: types.KeySpecMlDsa65})          // want PQ-KMS-PQ
	c.CreateKey(ctx, &kms.CreateKeyInput{KeySpec: types.KeySpecSymmetricDefault}) // symmetric: not flagged
	_ = types.SigningAlgorithmSpecMlDsaShake256                                   // want PQ-KMS-PQ
	c.Encrypt(ctx, &kms.EncryptInput{})                                           // usually symmetric: not flagged
}

// GCP signs with a Cloud KMS key.
func GCP(ctx context.Context, c *gcpkms.KeyManagementClient) error {
	_, err := c.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{Name: "k"}) // want PQ-KMS-KEY
	return err
}

// GCPAlgorithms are Cloud KMS key version algorithms.
var GCPAlgorithms = []kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm{
	kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_3072_SHA256, // want PQ-KMS-ALG
	kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,            // want PQ-KMS-PQ
}

// Azure signs with a Key Vault key.
func Azure(ctx context.Context, c *azkeys.Client, digest []byte) error {
	alg := azkeys.SignatureAlgorithmES256                                                      // want PQ-KMS-ALG
	_, err := c.Sign(ctx, "k", "", azkeys.SignParameters{Algorithm: &alg, Value: digest}, nil) // want PQ-KMS-KEY
	return err
}
