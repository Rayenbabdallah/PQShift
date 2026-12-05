// Package kms is a minimal stand-in for github.com/aws/aws-sdk-go-v2/service/kms.
package kms

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

type Client struct{}

type SignInput struct {
	KeyId            *string
	Message          []byte
	SigningAlgorithm types.SigningAlgorithmSpec
}
type SignOutput struct{ Signature []byte }
type CreateKeyInput struct{ KeySpec types.KeySpec }
type CreateKeyOutput struct{}
type EncryptInput struct{ Plaintext []byte }
type EncryptOutput struct{}

func (c *Client) Sign(ctx context.Context, in *SignInput, opts ...func()) (*SignOutput, error) {
	return nil, nil
}
func (c *Client) CreateKey(ctx context.Context, in *CreateKeyInput, opts ...func()) (*CreateKeyOutput, error) {
	return nil, nil
}
func (c *Client) Encrypt(ctx context.Context, in *EncryptInput, opts ...func()) (*EncryptOutput, error) {
	return nil, nil
}
