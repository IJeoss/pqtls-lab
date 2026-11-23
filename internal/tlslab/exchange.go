package tlslab

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	request  = "ping\n"
	greeting = "Hello, world!\n"
)

func ServeConn(raw net.Conn, config *tls.Config) error {
	conn := tls.Server(raw, config)
	defer func(conn *tls.Conn) {
		_ = conn.Close()
	}(conn)

	if err := conn.SetDeadline(time.Now().Add(connectionTimeout)); err != nil {
		return fmt.Errorf("set server deadline: %w", err)
	}
	if err := conn.Handshake(); err != nil {
		return fmt.Errorf("server handshake: %w", err)
	}

	buf := make([]byte, len(request))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return fmt.Errorf("read request: %w", err)
	}
	if string(buf) != request {
		return errors.New("unexpected request")
	}

	if _, err := io.WriteString(conn, greeting); err != nil {
		return fmt.Errorf("write response: %w", err)
	}

	return nil
}

func Exchange(ctx context.Context, address string, config *tls.Config) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, connectionTimeout)
	defer cancel()

	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return "", fmt.Errorf("dial server: %w", err)
	}

	conn := tls.Client(raw, config)
	defer func(conn *tls.Conn) {
		_ = conn.Close()
	}(conn)

	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return "", fmt.Errorf("set client deadline: %w", err)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return "", fmt.Errorf("client handshake: %w", err)
	}

	//прикладной обмен начинается после завершения handshake
	if _, err := io.WriteString(conn, request); err != nil {
		return "", fmt.Errorf("write request: %w", err)
	}

	buf := make([]byte, len(greeting))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}
	if string(buf) != greeting {
		return "", errors.New("unexpected response")
	}

	return string(buf), nil
}
