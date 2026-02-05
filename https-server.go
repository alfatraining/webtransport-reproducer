package main

import (
	"log"
	"net/http"
)

func main() {
	// Serve files from current directory
	fs := http.FileServer(http.Dir("."))
	http.Handle("/", fs)

	addr := "localhost:8443"
	log.Printf("Starting HTTPS file server on https://%s", addr)
	log.Printf("Open: https://%s/test.html", addr)
	log.Printf("Using cert.pem and key.pem from WebTransport server")

	// Use the same certificate as the WebTransport server
	if err := http.ListenAndServeTLS(addr, "cert.pem", "key.pem", nil); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
