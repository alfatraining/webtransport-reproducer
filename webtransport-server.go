package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"regexp"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

const (
	addr     = "0.0.0.0:4433" // listen on all interfaces (IPv4)
	certFile = "cert.pem"
	keyFile  = "key.pem"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Printf("Starting WebTransport test server on %s", addr)

	cert := loadCertAndGenerateIfNotExists()

	mux := http.NewServeMux()
	server := &webtransport.Server{
		H3: &http3.Server{
			TLSConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				NextProtos:   []string{"h3"}, // required for HTTP/3 ALPN negotiation
			},
			Addr:            addr,
			Handler:         mux,
			EnableDatagrams: true,
		},
		CheckOrigin: func(r *http.Request) bool {
			return true // accept all origins for testing
		},
	}
	webtransport.ConfigureHTTP3Server(server.H3)

	// handle WebTransport sessions
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("New connection from %s", r.RemoteAddr)

		session, err := server.Upgrade(w, r)
		if err != nil {
			log.Printf("Upgrade failed: %v", err)
			http.Error(w, "WebTransport upgrade failed", http.StatusBadRequest)
			return
		}

		log.Printf("WebTransport session established")
		go handleSession(session)
	})

	log.Printf("Server ready. Now start the https-server to connect from the browser.")
	if err := server.ListenAndServeTLS(certFile, keyFile); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

func handleSession(session *webtransport.Session) {
	go handleStreams(context.Background(), session)
	<-session.Context().Done()
	log.Printf("Session closed")
}

func handleStreams(ctx context.Context, session *webtransport.Session) {
	for {
		stream, err := session.AcceptStream(ctx)
		if err != nil {
			log.Printf("AcceptStream error: %v", err)
			return
		}
		defer stream.Close()
		log.Printf("New stream accepted")

		buf := make([]byte, 4096)
		n, err := stream.Read(buf)
		if err != nil {
			log.Printf("Stream read error: %v", err)
			return
		}
		log.Printf("Stream received %d bytes: %v", n, buf[:n])

		if err := session.CloseWithError(1, "ErrorReason"); err != nil {
			log.Printf("CloseWithError error: %v", err)
		}
		return
	}
}

func loadCertAndGenerateIfNotExists() tls.Certificate {
	if !certExists() {
		if err := generateCert(); err != nil {
			log.Fatalf("Failed to generate certificate: %v", err)
		}
	}

	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Fatalf("Failed to load certificate: %v", err)
	}

	// regenerate certificate if expired
	if cert.Leaf.NotAfter.Before(time.Now()) {
		log.Println("Certificate expired, generating a new one...")
		if err := generateCert(); err != nil {
			log.Fatalf("Failed to generate certificate: %v", err)
		}

		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			log.Fatalf("Failed to load certificate: %v", err)
		}
	}

	return cert
}

func certExists() bool {
	// check if cert already exists
	if _, err := os.Stat(certFile); err == nil {
		if _, err := os.Stat(keyFile); err == nil {
			return true
		}
	}
	return false
}

func generateCert() error {
	log.Printf("Generating ECDSA P-256 self-signed certificate for localhost (WebTransport compatible)...")

	// generate ECDSA P-256 private key (required for WebTransport)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now()
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"WebTransport Test Server"},
		},
		NotBefore:             now,
		NotAfter:              now.Add(14 * 24 * time.Hour), // webTransport requires < 14 days
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}
	certOut, err := os.Create(certFile)
	if err != nil {
		return fmt.Errorf("create cert file: %w", err)
	}
	defer certOut.Close()

	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		return fmt.Errorf("encode cert: %w", err)
	}

	keyOut, err := os.Create(keyFile)
	if err != nil {
		return fmt.Errorf("create key file: %w", err)
	}
	defer keyOut.Close()

	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	if err := pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes}); err != nil {
		return fmt.Errorf("encode key: %w", err)
	}

	hash := sha256.Sum256(derBytes)
	fingerprint := hex.EncodeToString(hash[:])

	// update fingerprint in test.html
	htmlFile, err := os.ReadFile("test.html")
	if err != nil {
		log.Fatal(err)
	}
	re := regexp.MustCompile(`const certHash = hexToUint8Array\('([0-9a-z]+)'\);`)
	updated := re.ReplaceAllString(string(htmlFile), fmt.Sprintf("const certHash = hexToUint8Array('%s');", fingerprint))
	err = os.WriteFile("test.html", []byte(updated), 0o644)
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("Certificate generated successfully")
	return nil
}
