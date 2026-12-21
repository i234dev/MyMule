// Package checkpoint authenticates private, network-specific state before decoding.
package checkpoint

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"mymule/ed3k/identity"
)

var ErrInvalid = errors.New("ed3k: invalid local checkpoint")

const maxSize = 48 << 20

type File struct {
	Path, Network, Purpose string
	Key                    *identity.NodeKey
	// MaxSize bounds the file, signature included; 0 = 48 MiB. A purpose
	// whose state grows with a configured capacity sizes it from that.
	MaxSize int64
}

func (f File) limit() int64 {
	if f.MaxSize > 0 {
		return f.MaxSize
	}
	return maxSize
}

func (f File) digest(data []byte) [32]byte {
	netID := identity.H("ed3k v1 net", []byte(f.Network))
	return identity.H("MyMule private checkpoint v1 "+f.Purpose, netID[:], data)
}

// Load reads JSON state saved by Save.
func (f File) Load(dst any) error {
	data, err := f.LoadBytes()
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

// LoadBytes returns the authenticated bytes saved by SaveBytes.
func (f File) LoadBytes() ([]byte, error) {
	in, err := os.Open(f.Path)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	b, err := io.ReadAll(io.LimitReader(in, f.limit()+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > f.limit() || len(b) <= ed25519.SignatureSize {
		return nil, ErrInvalid
	}
	sig, data := b[:ed25519.SignatureSize], b[ed25519.SignatureSize:]
	h := f.digest(data)
	if identity.VerifyStrict(f.Key.Public(), h[:], sig) != nil {
		return nil, ErrInvalid
	}
	return data, nil
}

// Save writes src as JSON.
func (f File) Save(src any) error {
	data, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return f.SaveBytes(data)
}

// ErrTooLarge is a state over the file's MaxSize: not saved. It is an
// ErrInvalid, as before it was told apart.
var ErrTooLarge = fmt.Errorf("%w: over its size limit", ErrInvalid)

// SaveBytes signs data and replaces the file with it.
func (f File) SaveBytes(data []byte) error {
	if int64(len(data))+ed25519.SignatureSize > f.limit() {
		return ErrTooLarge
	}
	h := f.digest(data)
	sig, err := f.Key.Signer().Sign(nil, h[:], crypto.Hash(0))
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), ".ed3k-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(tmp, io.MultiReader(bytes.NewReader(sig), bytes.NewReader(data)))
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}
