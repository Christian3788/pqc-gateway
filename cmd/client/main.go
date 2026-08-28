package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net/http"
)

const X25519MLKEM768 tls.CurveID = 0x11ec

func main() {
	// Enforce client-side X25519MLKEM768
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{
				X25519MLKEM768,
			},
		},
	}

	client := &http.Client{Transport: tr}
	resp, err := client.Get("https://localhost:8443/")
	if err != nil {
		log.Fatalf("PQC Client Request failed: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("Status: %s\n", resp.Status)
	fmt.Printf("Response Body:\n%s\n", string(body))
}
