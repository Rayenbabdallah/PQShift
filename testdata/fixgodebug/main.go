//go:debug tlsmlkem=0
//go:debug http2client=0

// Command fixgodebug turns post-quantum TLS off twice.
package main

import (
	"crypto/tls"
	"fmt"
)

func main() {
	fmt.Println(tls.Config{})
}
