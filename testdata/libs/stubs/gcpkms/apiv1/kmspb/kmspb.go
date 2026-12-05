// Package kmspb is a minimal stand-in for cloud.google.com/go/kms/apiv1/kmspb.
package kmspb

type CryptoKeyVersion_CryptoKeyVersionAlgorithm int32

const (
	CryptoKeyVersion_RSA_DECRYPT_OAEP_3072_SHA256 CryptoKeyVersion_CryptoKeyVersionAlgorithm = 16
	CryptoKeyVersion_PQ_SIGN_ML_DSA_65            CryptoKeyVersion_CryptoKeyVersionAlgorithm = 56
)

type AsymmetricSignRequest struct{ Name string }
type AsymmetricSignResponse struct{ Signature []byte }
