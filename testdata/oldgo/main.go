// want-next PQ-GO-GODEBUG
//go:debug tlsmlkem=0

// Command oldgo serves HTTPS on Go's default TLS settings, which its go
// directive (and the //go:debug line) leave without post-quantum key exchange.
package main

import (
	"log"
	"net/http"
)

func main() {
	log.Fatal(http.ListenAndServeTLS(":8443", "cert.pem", "key.pem", nil))
}
