// Package checkpoint authenticates private, network-specific state before decoding.
package checkpoint

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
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
}

func (f File) digest(data []byte) [32]byte {
	netID := identity.H("ed3k v1 net", []byte(f.Network))
	return identity.H("MyMule private checkpoint v1 "+f.Purpose, netID[:], data)
}

func (f File) Load(dst any) error {
	in, err := os.Open(f.Path)
	if err != nil {
		return err
	}
	defer in.Close()
	b, err := io.ReadAll(io.LimitReader(in, maxSize+1))
	if err != nil {
		return err
	}
	if len(b) > maxSize || len(b) <= ed25519.SignatureSize {
		return ErrInvalid
	}
	sig, data := b[:ed25519.SignatureSize], b[ed25519.SignatureSize:]
	h := f.digest(data)
	if identity.VerifyStrict(f.Key.Public(), h[:], sig) != nil {
		return ErrInvalid
	}
	return json.Unmarshal(data, dst)
}

func (f File) Save(src any) error {
	data, err := json.Marshal(src)
	if err != nil {
		return err
	}
	if len(data)+ed25519.SignatureSize > maxSize {
		return ErrInvalid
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
