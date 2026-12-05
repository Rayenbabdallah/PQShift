module example.com/libs

go 1.27

require (
	cloud.google.com/go/kms v1.0.0
	github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys v1.0.0
	github.com/aws/aws-sdk-go-v2/service/kms v1.0.0
	github.com/go-jose/go-jose/v4 v4.0.0
	github.com/lestrrat-go/jwx/v2 v2.0.0
)

replace (
	cloud.google.com/go/kms => ./stubs/gcpkms
	github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys => ./stubs/azkeys
	github.com/aws/aws-sdk-go-v2/service/kms => ./stubs/awskms
	github.com/go-jose/go-jose/v4 => ./stubs/gojose
	github.com/lestrrat-go/jwx/v2 => ./stubs/jwx
)
