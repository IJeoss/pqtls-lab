package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	"github.com/IJeoss/pqtls-lab/internal/tlslab"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	address := flag.String("addr", tlslab.DefaultAddress, "server address")
	ca := flag.String("ca", tlslab.DefaultCA, "test ca certificate")
	groupName := flag.String("group", "x25519", "key exchange group")
	flag.Parse()

	group, err := tlslab.ParseGroup(*groupName)
	if err != nil {
		return err
	}

	config, err := tlslab.ClientConfig(*ca, group)
	if err != nil {
		return err
	}

	result, err := tlslab.Exchange(context.Background(), *address, config)
	if err != nil {
		return err
	}

	fmt.Printf(
		"group=%s\nhandshake=%s\nsent=%d B\nreceived=%d B\n%s",
		result.Group,
		result.HandshakeDuration,
		result.SentBytes,
		result.ReceivedBytes,
		result.Message,
	)
	return nil
}
