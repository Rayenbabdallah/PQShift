module example.com/fixture

go 1.27

require (
	github.com/golang-jwt/jwt/v5 v5.2.0
	github.com/miekg/dns v1.1.0
)

replace github.com/golang-jwt/jwt/v5 => ./stubs/jwt

replace github.com/miekg/dns => ./stubs/dns
