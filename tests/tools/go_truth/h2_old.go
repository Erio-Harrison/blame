//go:build !go1.24

package main

import (
	"fmt"
	"net"
	"os"
)

// The HTTP/2 server and its load need net/http's Protocols (Go 1.24).
func serveH2(net.Listener) {
	fmt.Fprintln(os.Stderr, "go_truth: -h2 needs Go 1.24 or later")
	os.Exit(3)
}

func writeH2Log(string) {}

func h2load([]string) {
	fmt.Fprintln(os.Stderr, "go_truth: h2load needs Go 1.24 or later")
	os.Exit(3)
}
