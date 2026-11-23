package tlslab

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"time"
)

const (
	DefaultAddress = "127.0.0.1:8443"
	DefaultCA      = "certs/ca.crt"
	DefaultCert    = "certs/server.crt"
	DefaultKey     = "certs/server.key"

	connectionTimeout = 5 * time.Second
)

func ServerConfig(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server certificate: %w", err)
	}

	config := baseConfig()
	config.Certificates = []tls.Certificate{cert}

	return config, nil
}

func ClientConfig(caFile string) (*tls.Config, error) {
	data, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read test ca: %w", err)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("no valid certificates in %q", caFile)
	}

	config := baseConfig()
	config.RootCAs = roots
	config.ServerName = "localhost"

	return config, nil
}

func baseConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519},
		SessionTicketsDisabled: true,
	}
}
