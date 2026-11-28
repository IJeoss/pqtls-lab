package tlslab

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"testing"
)

func BenchmarkX25519KeyGen(b *testing.B) {
	curve := ecdh.X25519()

	b.ReportAllocs()
	for b.Loop() {
		if _, err := curve.GenerateKey(rand.Reader); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkX25519ECDH(b *testing.B) {
	curve := ecdh.X25519()

	privateKey, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}

	peer, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}

	publicKey := peer.PublicKey()

	b.ReportAllocs()
	for b.Loop() {
		if _, err := privateKey.ECDH(publicKey); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLKEM768KeyGen(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := mlkem.GenerateKey768(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLKEM768Encapsulate(b *testing.B) {
	key, err := mlkem.GenerateKey768()
	if err != nil {
		b.Fatal(err)
	}

	publicKey := key.EncapsulationKey()

	b.ReportAllocs()
	for b.Loop() {
		publicKey.Encapsulate()
	}
}

func BenchmarkMLKEM768Decapsulate(b *testing.B) {
	key, err := mlkem.GenerateKey768()
	if err != nil {
		b.Fatal(err)
	}

	_, ciphertext := key.EncapsulationKey().Encapsulate()

	b.ReportAllocs()
	for b.Loop() {
		if _, err := key.Decapsulate(ciphertext); err != nil {
			b.Fatal(err)
		}
	}
}
