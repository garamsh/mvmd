// Command naru-httpsecho is the upstream HTTPS server of the egress scenario (#945): a destination a
// Machine's curl and git reach through the host's egress gateway. It serves TLS with the pair it is
// given, whose certificate names each host it answers for, and answers:
//
//	/echo                                  200, a line "Name: value" for each header received, sorted
//	/<repo>.git/info/refs?service=git-upload-pack
//	                                       the smart HTTP advertisement of one branch, main, at repoHead
//
// and 404 to anything else. For each request it prints one line on standard output,
// "naru945-echo: <host> <method> <path> authorization=<value>", so the test reads what reached the
// destination, the value a gateway put in included, from the unit's journal.
//
//	naru-httpsecho <listen address> <certificate file> <key file>
package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: naru-httpsecho <listen address> <certificate file> <key file>")
		os.Exit(2)
	}
	pair, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, "naru-httpsecho:", err)
		os.Exit(1)
	}
	s := &http.Server{
		Addr: os.Args[1], Handler: handler(os.Stdout), ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
	}
	fmt.Fprintln(os.Stderr, "naru-httpsecho:", s.ListenAndServeTLS("", ""))
	os.Exit(1)
}
