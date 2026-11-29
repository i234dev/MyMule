// Command updatesign signs a release's SHA256SUMS with MyMule's release
// key, for the web interface's updates (see internal/update): the release
// workflow runs it with the key's seed (base64) in UPDATE_SIGNING_KEY and
// publishes what it prints as SHA256SUMS.sig.
//
//	go run ./tools/updatesign SHA256SUMS > SHA256SUMS.sig
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"mymule/internal/update"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "updatesign:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return errors.New("usage: updatesign SHA256SUMS > SHA256SUMS.sig")
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("UPDATE_SIGNING_KEY")))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("UPDATE_SIGNING_KEY must be the key's 32-byte seed in base64")
	}
	key := ed25519.NewKeyFromSeed(seed)
	// A key that is not the one MyMule checks would make releases nobody
	// can update to: refuse it here rather than find out there.
	if !bytes.Equal(key.Public().(ed25519.PublicKey), update.PublicKey) {
		return errors.New("UPDATE_SIGNING_KEY is not the key whose public half is in internal/update")
	}
	sums, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, sums))
	if err := update.VerifySums(update.PublicKey, sums, []byte(sig)); err != nil {
		return err
	}
	fmt.Println(sig)
	return nil
}
