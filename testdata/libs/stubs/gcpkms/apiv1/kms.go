// Package kms is a minimal stand-in for cloud.google.com/go/kms/apiv1.
package kms

import (
	"context"

	"cloud.google.com/go/kms/apiv1/kmspb"
)

type KeyManagementClient struct{}

func (c *KeyManagementClient) AsymmetricSign(ctx context.Context, req *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error) {
	return nil, nil
}
