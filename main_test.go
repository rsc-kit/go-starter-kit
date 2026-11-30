package main

import (
	"net/http"
	"testing"
)

func TestTheServerWaitsOnHeadersForOnlySoLong(t *testing.T) {
	s := server("127.0.0.1:0", http.NewServeMux())

	if s.ReadHeaderTimeout <= 0 || s.IdleTimeout <= 0 {
		t.Fatalf("headers %s, idle %s: a connection that never finishes is kept for good", s.ReadHeaderTimeout, s.IdleTimeout)
	}

	// A page's reads are streamed as each finishes: nothing may cut an
	// answer off for taking long.
	if s.WriteTimeout != 0 || s.ReadTimeout != 0 {
		t.Fatalf("write %s, read %s", s.WriteTimeout, s.ReadTimeout)
	}
}
