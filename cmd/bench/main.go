package main

import (
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"runtime"
	"strconv"

	"github.com/IJeoss/pqtls-lab/internal/tlslab"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ca := flag.String("ca", tlslab.DefaultCA, "test ca certificate")
	groupName := flag.String("group", "x25519", "key exchange group")
	runs := flag.Int("runs", 100, "number of measurements")
	warmup := flag.Int("warmup", 10, "number of warmup connections")
	flag.Parse()

	if *runs <= 0 || *warmup < 0 {
		return errors.New("runs must be positive and warmup nonnegative")
	}

	group, err := tlslab.ParseGroup(*groupName)
	if err != nil {
		return err
	}

	config, err := tlslab.ClientConfig(*ca, group)
	if err != nil {
		return err
	}

	ctx := context.Background()

	//разогрев без записи результатов
	for i := 0; i < *warmup; i++ {
		if _, err := tlslab.Exchange(ctx, tlslab.DefaultAddress, config); err != nil {
			return fmt.Errorf("warmup %d: %w", i+1, err)
		}
	}

	writer := csv.NewWriter(os.Stdout)

	header := []string{
		"group",
		"run",
		"handshake_ns",
		"sent_bytes",
		"received_bytes",
		"go_version",
		"goos",
		"goarch",
	}

	if err := writer.Write(header); err != nil {
		return fmt.Errorf("write header: %w", err)
	}

	for i := 0; i < *runs; i++ {
		result, err := tlslab.Exchange(ctx, tlslab.DefaultAddress, config)
		if err != nil {
			return fmt.Errorf("run %d: %w", i+1, err)
		}

		row := []string{
			result.Group.String(),
			strconv.Itoa(i + 1),
			strconv.FormatInt(result.HandshakeDuration.Nanoseconds(), 10),
			strconv.FormatInt(result.SentBytes, 10),
			strconv.FormatInt(result.ReceivedBytes, 10),
			runtime.Version(),
			runtime.GOOS,
			runtime.GOARCH,
		}

		if err := writer.Write(row); err != nil {
			return fmt.Errorf("write run %d: %w", i+1, err)
		}
	}

	writer.Flush()
	if err := writer.Error(); err != nil {
		return fmt.Errorf("flush measurements: %w", err)
	}

	return nil
}
