# WebTransport Reproducer

A simple reproducer for an issue we experience with WebTransport:
It is not possible to retrieve the transport close error code and reason.

## Prerequisites

- Go 1.24 or later (required for webtransport-go v0.10.0)
- Chrome/Edge/Firefox browser (WebTransport support required)

## Running

```bash
go run webtransport-server.go
```
and
```bash
go run https-server.go
```

The WebTransport server will:
- Listen on `localhost:4433`
- Generate a self-signed certificate (`cert.pem`, `key.pem`) if needed
- Accept WebTransport connections
- After receiving the first data, close the connection with an error code of 1 and an error reason of `ErrorReason`.

## Browser Setup

Since we use a self-signed certificate, you need to accept the certificate warning.

## Certificate Regeneration

The webtransport-server.go generates certificates itself.
Self-signed certificates for WebTransport must be regenerated every 14 days (validity requirement).
The webtransport-server.go will automatically generate a new certificate if needed.
