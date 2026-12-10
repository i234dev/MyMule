package identity

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNodeKeySaveLoad(t *testing.T) {
	k, err := GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "node.key")
	if err := k.Save(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	if !bytes.HasPrefix(data, []byte("-----BEGIN PRIVATE KEY-----\n")) {
		t.Errorf("file is not a PEM PRIVATE KEY:\n%s", data)
	}

	l, err := LoadNodeKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(l.Public(), k.Public()) || l.NodeID() != k.NodeID() ||
		!bytes.Equal(l.PrivateKey(), k.PrivateKey()) {
		t.Errorf("loaded key differs from saved key")
	}

	// Save never overwrites.
	k2, _ := GenerateNodeKey()
	if err := k2.Save(path); !errors.Is(err, fs.ErrExist) {
		t.Errorf("Save over an existing file: got %v, want ErrExist", err)
	}
	if l, err := LoadNodeKey(path); err != nil || l.NodeID() != k.NodeID() {
		t.Errorf("existing key changed by a refused Save")
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadNodeKey(path); err == nil {
			t.Errorf("LoadNodeKey accepted a 0644 key file")
		}
	}
}

// TestLoadOpenSSLFormat loads the sample seed written in the PKCS#8 PEM form
// `openssl genpkey -algorithm ed25519` produces (RFC 8410 prefix + seed).
func TestLoadOpenSSLFormat(t *testing.T) {
	// PKCS#8 for Ed25519: 302e020100300506032b657004220420 ‖ seed.
	der := append(unhex(t, "302e020100300506032b657004220420"), unhex(t, vecSeed1)...)
	pemText := "-----BEGIN PRIVATE KEY-----\n" +
		base64.StdEncoding.EncodeToString(der) + "\n-----END PRIVATE KEY-----\n"
	path := filepath.Join(t.TempDir(), "k.pem")
	if err := os.WriteFile(path, []byte(pemText), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := LoadNodeKey(path)
	if err != nil {
		t.Fatal(err)
	}
	id := k.NodeID()
	if hex.EncodeToString(id[:]) != vecID1 {
		t.Errorf("node ID %x, want %s", id, vecID1)
	}
}

func TestLoadRejectsMalformed(t *testing.T) {
	good := func() []byte {
		k, _ := NodeKeyFromSeed(unhex(t, vecSeed1))
		p := filepath.Join(t.TempDir(), "g")
		if err := k.Save(p); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(p)
		return b
	}()
	for name, data := range map[string][]byte{
		"empty":          nil,
		"garbage":        []byte("not a key"),
		"trailing data":  append(bytes.Clone(good), "junk"...),
		"two blocks":     append(bytes.Clone(good), good...),
		"wrong type":     bytes.Replace(good, []byte("PRIVATE KEY"), []byte("PUBLIC KEY"), 2),
		"raw seed":       unhex(t, vecSeed1),
		"too large file": bytes.Repeat([]byte(" "), maxKeyFileSize+1),
	} {
		path := filepath.Join(t.TempDir(), "k")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadNodeKey(path); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), vecSeed1) {
			t.Errorf("%s: error reveals the seed", name)
		}
	}
	if _, err := NodeKeyFromSeed(make([]byte, 31)); err == nil {
		t.Errorf("31-byte seed accepted")
	}
}

func TestNodeKeyNeverPrintsPrivate(t *testing.T) {
	k, err := NodeKeyFromSeed(unhex(t, vecSeed1))
	if err != nil {
		t.Fatal(err)
	}
	seedHex := vecSeed1
	privHex := hex.EncodeToString(k.PrivateKey())
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%q", "%d"} {
		for _, v := range []any{k, *k} {
			out := fmt.Sprintf(f, v)
			low := strings.ToLower(out)
			if strings.Contains(low, seedHex) || strings.Contains(low, privHex) ||
				strings.Contains(out, string(k.PrivateKey()[:8])) || strings.Contains(out, "157 97") {
				t.Errorf("%s of %T reveals key material: %s", f, v, out)
			}
			if !strings.Contains(out, vecID1) {
				t.Errorf("%s of %T = %q, want the node ID", f, v, out)
			}
		}
	}
	// Inside a struct as well.
	out := fmt.Sprintf("%+v", struct{ K *NodeKey }{k})
	if !strings.Contains(out, vecID1) || strings.Contains(out, seedHex) {
		t.Errorf("embedded: %s", out)
	}
}
