package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"testing"
)

// Benchmark Classical TLS 1.3 Key Exchange (X25519)
func BenchmarkClassicalX25519(b *testing.B) {
	tr := &http.Transport{
		DisableKeepAlives: true, // Forces a new TLS handshake per iteration
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{tls.X25519},
		},
	}
	client := &http.Client{Transport: tr}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := client.Get("https://localhost:8443/")
		if err != nil {
			b.Fatalf("Request failed: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

// Benchmark Hybrid Quantum-Safe TLS 1.3 Key Exchange (X25519 + ML-KEM-768)
func BenchmarkHybridMLKEM768(b *testing.B) {
	tr := &http.Transport{
		DisableKeepAlives: true, // Forces a new TLS handshake per iteration
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{X25519MLKEM768},
		},
	}
	client := &http.Client{Transport: tr}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := client.Get("https://localhost:8443/")
		if err != nil {
			b.Fatalf("Request failed: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}
