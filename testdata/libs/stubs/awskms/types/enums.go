// Package types is a minimal stand-in for the AWS KMS types package.
package types

type SigningAlgorithmSpec string
type KeySpec string

const (
	SigningAlgorithmSpecEcdsaSha256   SigningAlgorithmSpec = "ECDSA_SHA_256"
	SigningAlgorithmSpecMlDsaShake256 SigningAlgorithmSpec = "ML_DSA_SHAKE_256"
	KeySpecEccNistP256                KeySpec              = "ECC_NIST_P256"
	KeySpecMlDsa65                    KeySpec              = "ML_DSA_65"
	KeySpecSymmetricDefault           KeySpec              = "SYMMETRIC_DEFAULT"
)
