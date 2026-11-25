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

type Result struct {
	Message           string
	Group             tls.CurveID
	HandshakeDuration time.Duration
	SentBytes         int64
	ReceivedBytes     int64
}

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

func Exchange(ctx context.Context, address string, config *tls.Config) (Result, error) {
	if len(config.CurvePreferences) != 1 {
		return Result{}, errors.New("expected exactly one key exchange group")
	}

	ctx, cancel := context.WithTimeout(ctx, connectionTimeout)
	defer cancel()

	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return Result{}, fmt.Errorf("dial server: %w", err)
	}

	counter := &countingConn{Conn: raw}
	conn := tls.Client(counter, config)
	defer func() {
		_ = conn.Close()
	}()

	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return Result{}, fmt.Errorf("set client deadline: %w", err)
	}
	started := time.Now()
	if err := conn.HandshakeContext(ctx); err != nil {
		return Result{}, fmt.Errorf("client handshake: %w", err)
	}

	duration := time.Since(started)
	sent, received := counter.writtenBytes, counter.readBytes

	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.DidResume {
		return Result{}, errors.New("expected full tls 1.3 handshake")
	}

	expectedGroup := config.CurvePreferences[0]
	if state.CurveID != expectedGroup {
		return Result{}, fmt.Errorf(
			"unexpected negotiated group: got %s, want %s",
			state.CurveID, expectedGroup,
		)
	}

	//прикладной обмен начинается после завершения handshake
	if _, err := io.WriteString(conn, request); err != nil {
		return Result{}, fmt.Errorf("write request: %w", err)
	}

	buf := make([]byte, len(greeting))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return Result{}, fmt.Errorf("read response: %w", err)
	}
	if string(buf) != greeting {
		return Result{}, errors.New("unexpected response")
	}

	return Result{Message: string(buf), Group: state.CurveID, HandshakeDuration: duration, SentBytes: sent, ReceivedBytes: received}, nil
}
