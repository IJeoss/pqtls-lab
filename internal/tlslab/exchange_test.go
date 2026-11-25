package tlslab

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestExchange(t *testing.T) {
	groups := []tls.CurveID{
		tls.X25519,
		tls.X25519MLKEM768,
	}

	for _, group := range groups {
		t.Run(group.String(), func(t *testing.T) {
			server, client := testConfigs(t, group)

			result, clientErr, serverErr := exchangeOnce(t, server, client)

			if clientErr != nil || serverErr != nil {
				t.Fatalf("client: %v, server: %v", clientErr, serverErr)
			}
			if result.Group != group {
				t.Errorf("got group %s, want %s", result.Group, group)
			}
			if result.Message != greeting {
				t.Errorf("got message %q, want %q", result.Message, greeting)
			}
			if result.HandshakeDuration <= 0 {
				t.Errorf("invalid handshake duration: %s", result.HandshakeDuration)
			}

			if result.SentBytes <= 0 || result.ReceivedBytes <= 0 {
				t.Errorf("invalid traffic metrics: sent=%d, received=%d",
					result.SentBytes, result.ReceivedBytes)
			}
		})
	}
}

func TestExchangeUntrustedCertificate(t *testing.T) {
	server, client := testConfigs(t, tls.X25519)
	client.RootCAs = x509.NewCertPool()

	_, clientErr, _ := exchangeOnce(t, server, client)

	var certErr *tls.CertificateVerificationError
	if !errors.As(clientErr, &certErr) {
		t.Fatalf("expected certificate verification error, got %v", clientErr)
	}
}

func TestExchangeMismatchedGroup(t *testing.T) {
	server, client := testConfigs(t, tls.X25519)
	client.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}

	_, clientErr, serverErr := exchangeOnce(t, server, client)

	if clientErr == nil || serverErr == nil {
		t.Fatalf("expected handshake failure, client: %v, server: %v",
			clientErr, serverErr)
	}
}

// запускает сервер на случайном свободном порту для одного соединения
func exchangeOnce(t *testing.T, server, client *tls.Config) (Result, error, error) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}

		done <- ServeConn(conn, server)
	}()

	result, clientErr := Exchange(t.Context(), listener.Addr().String(), client)
	_ = listener.Close()

	return result, clientErr, <-done
}

// создает независимую пару TLS-конфигураций для теста
func testConfigs(t *testing.T, group tls.CurveID) (*tls.Config, *tls.Config) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(
		rand.Reader, template, template, &key.PublicKey, key,
	)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(cert)

	server := baseConfig(group)
	server.Certificates = []tls.Certificate{
		{
			Certificate: [][]byte{der},
			PrivateKey:  key,
			Leaf:        cert,
		},
	}

	client := baseConfig(group)
	client.RootCAs = roots
	client.ServerName = "localhost"

	return server, client
}
