// Package azkeys is a minimal stand-in for the Azure Key Vault keys client.
package azkeys

import "context"

type SignatureAlgorithm string

const SignatureAlgorithmES256 SignatureAlgorithm = "ES256"

type SignParameters struct {
	Algorithm *SignatureAlgorithm
	Value     []byte
}
type SignResponse struct{}
type Client struct{}

func (c *Client) Sign(ctx context.Context, name, version string, p SignParameters, opts any) (SignResponse, error) {
	return SignResponse{}, nil
}
