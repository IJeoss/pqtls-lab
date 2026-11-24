package tlslab

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestParseGroup(t *testing.T) {
	tests := []struct {
		name    string
		want    tls.CurveID
		wantErr bool
	}{
		{"x25519", tls.X25519, false},
		{"x25519mlkem768", tls.X25519MLKEM768, false},
		{"unknown", 0, true},
		{"", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			group, err := ParseGroup(tt.name)

			if (err != nil) != tt.wantErr {
				t.Fatalf("unexpected error: %v", err)
			}
			if group != tt.want {
				t.Errorf("got %v, want %v", group, tt.want)
			}
		})
	}
}

func TestConfigFiles(t *testing.T) {
	fixture, _ := testConfigs(t, tls.X25519)
	cert := fixture.Certificates[0]

	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")

	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Certificate[0],
	})
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: key,
	})

	if err := os.WriteFile(certFile, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}

	server, err := ServerConfig(certFile, keyFile, tls.X25519)
	if err != nil {
		t.Fatal(err)
	}

	client, err := ClientConfig(certFile, tls.X25519)
	if err != nil {
		t.Fatal(err)
	}

	result, clientErr, serverErr := exchangeOnce(t, server, client)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("client: %v, server: %v", clientErr, serverErr)
	}
	if result.Message != greeting {
		t.Errorf("unexpected response: %q", result.Message)
	}
}

func TestServerConfigMissingCertificate(t *testing.T) {
	_, err := ServerConfig("missing.crt", "missing.key", tls.X25519)
	if err == nil {
		t.Fatal("expected certificate loading error")
	}
}

func TestClientConfigMissingCA(t *testing.T) {
	_, err := ClientConfig("missing.crt", tls.X25519)
	if err == nil {
		t.Fatal("expected ca loading error")
	}
}

func TestClientConfigInvalidCA(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalid.crt")

	if err := os.WriteFile(path, []byte("invalid certificate"), 0600); err != nil {
		t.Fatal(err)
	}

	_, err := ClientConfig(path, tls.X25519)
	if err == nil {
		t.Fatal("expected invalid certificate error")
	}
}
