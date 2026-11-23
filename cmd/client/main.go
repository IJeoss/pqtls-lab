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
	flag.Parse()

	config, err := tlslab.ClientConfig(*ca)
	if err != nil {
		return err
	}

	message, err := tlslab.Exchange(context.Background(), *address, config)
	if err != nil {
		return err
	}

	fmt.Print(message)
	return nil
}
