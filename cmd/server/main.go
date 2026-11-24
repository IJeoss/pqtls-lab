package main

import (
	"flag"
	"fmt"
	"log"
	"net"

	"github.com/IJeoss/pqtls-lab/internal/tlslab"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	address := flag.String("addr", tlslab.DefaultAddress, "listen address")
	cert := flag.String("cert", tlslab.DefaultCert, "server certificate")
	key := flag.String("key", tlslab.DefaultKey, "server private key")
	groupName := flag.String("group", "x25519", "key exchange group")
	flag.Parse()

	group, err := tlslab.ParseGroup(*groupName)
	if err != nil {
		return err
	}

	config, err := tlslab.ServerConfig(*cert, *key, group)
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", *address)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer func(listener net.Listener) {
		_ = listener.Close()
	}(listener)

	log.Printf("listening on %s, group=%s", listener.Addr(), group)

	for {
		conn, err := listener.Accept()
		if err != nil {
			return fmt.Errorf("accept connection: %w", err)
		}

		if err := tlslab.ServeConn(conn, config); err != nil {
			log.Printf("connection: %v", err)
		}
	}
}
