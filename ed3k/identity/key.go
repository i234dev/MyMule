package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
)

// pemType is the PEM block type of a saved node key.
const pemType = "PRIVATE KEY"

// maxKeyFileSize bounds what LoadNodeKey reads; a PKCS#8 Ed25519 PEM is
// about 120 bytes.
const maxKeyFileSize = 4096

// NodeKey is the local node's long-lived Ed25519 identity key pair (§6.1).
//
// File format (Save, LoadNodeKey): one PEM block of type "PRIVATE KEY"
// holding the PKCS#8 encoding of the Ed25519 private key (RFC 8410, the
// 32-byte seed), the same format as `openssl genpkey -algorithm ed25519`.
// The public key is derived from the seed on load. The file is created with
// mode 0600 and, outside Windows, LoadNodeKey refuses a file readable or
// writable by group or others.
//
// A NodeKey never prints its private part: String, GoString and every fmt
// verb show only the node ID.
type NodeKey struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	id   [NodeIDSize]byte
}

// GenerateNodeKey creates a new node key from crypto/rand. The key always
// passes ValidateKeyForX25519 (a key failing it is drawn again; this happens
// with negligible probability).
func GenerateNodeKey() (*NodeKey, error) {
	return generateNodeKey(rand.Reader)
}

func generateNodeKey(r io.Reader) (*NodeKey, error) {
	for range 16 {
		var seed [ed25519.SeedSize]byte
		if _, err := io.ReadFull(r, seed[:]); err != nil {
			return nil, fmt.Errorf("ed3k identity: reading randomness: %w", err)
		}
		k, err := NodeKeyFromSeed(seed[:])
		clear(seed[:])
		if err == nil {
			return k, nil
		}
	}
	return nil, errors.New("ed3k identity: could not generate a valid node key")
}

// NodeKeyFromSeed builds a node key from a 32-byte RFC 8032 seed. It fails if
// the derived public key does not pass ValidateKeyForX25519.
func NodeKeyFromSeed(seed []byte) (*NodeKey, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("ed3k identity: seed is not 32 bytes")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if err := ValidateKeyForX25519(pub); err != nil {
		clear(priv)
		return nil, fmt.Errorf("ed3k identity: derived public key: %w", err)
	}
	return &NodeKey{priv: priv, pub: pub, id: NodeID(pub)}, nil
}

// LoadNodeKey reads a node key saved by Save (see NodeKey for the format).
func LoadNodeKey(path string) (*NodeKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("ed3k identity: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("ed3k identity: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("ed3k identity: %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("ed3k identity: %s has mode %v; a node key file must not be accessible to group or others (use 0600)", path, fi.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("ed3k identity: %w", err)
	}
	defer clear(data)
	if len(data) > maxKeyFileSize {
		return nil, fmt.Errorf("ed3k identity: %s is too large for a node key", path)
	}
	return parseNodeKeyPEM(data)
}

// parseNodeKeyPEM parses exactly one "PRIVATE KEY" PEM block holding a PKCS#8
// Ed25519 key, with nothing but white space around it. Errors never contain
// key material.
func parseNodeKeyPEM(data []byte) (*NodeKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != pemType || len(block.Headers) != 0 {
		return nil, errors.New("ed3k identity: node key file is not a PEM \"PRIVATE KEY\" block")
	}
	defer clear(block.Bytes)
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("ed3k identity: node key file has data after the key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("ed3k identity: node key file does not hold a PKCS#8 private key")
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("ed3k identity: node key is not an Ed25519 key")
	}
	defer clear(priv)
	return NodeKeyFromSeed(priv.Seed())
}

// Save writes the key to path in the format described on NodeKey, with mode
// 0600. It never overwrites: if path exists, Save fails and leaves it alone.
func (k *NodeKey) Save(path string) error {
	der, err := x509.MarshalPKCS8PrivateKey(k.priv)
	if err != nil {
		return fmt.Errorf("ed3k identity: encoding node key: %w", err)
	}
	defer clear(der)
	data := pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der})
	defer clear(data)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("ed3k identity: %w", err)
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return fmt.Errorf("ed3k identity: writing node key: %w", err)
	}
	return nil
}

// Public returns a copy of the 32-byte Ed25519 public key.
func (k *NodeKey) Public() ed25519.PublicKey {
	return bytes.Clone(k.pub)
}

// NodeID returns the node ID of the key (§6.1).
func (k *NodeKey) NodeID() [NodeIDSize]byte {
	return k.id
}

// PrivateKey returns the Ed25519 private key, for use as the crypto.Signer of
// the TLS raw-public-key handshake and for signing records. Never log, print
// or persist the returned value outside Save.
func (k *NodeKey) PrivateKey() ed25519.PrivateKey {
	return k.priv
}

// String returns "ed3k node key <node ID in hex>"; never the private key.
// It has a value receiver so that a NodeKey value, not only a pointer, is
// printed this way.
func (k NodeKey) String() string {
	return "ed3k node key " + hex.EncodeToString(k.id[:])
}

// GoString is String, so %#v cannot reveal the private key.
func (k NodeKey) GoString() string { return k.String() }

// Format makes every fmt verb print String, so no verb reveals the private
// key.
func (k NodeKey) Format(f fmt.State, _ rune) { io.WriteString(f, k.String()) }
