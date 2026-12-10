package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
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
	ls, _ := l.Signer().Sign(nil, []byte("m"), crypto.Hash(0))
	ks, _ := k.Signer().Sign(nil, []byte("m"), crypto.Hash(0))
	if !bytes.Equal(l.Public(), k.Public()) || l.NodeID() != k.NodeID() ||
		len(ls) != 64 || !bytes.Equal(ls, ks) {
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

// TestLoadRefusesSymlink: the node key file must be the file itself, not a
// symbolic link to it (policy documented on LoadNodeKey), and a directory is
// refused too.
func TestLoadRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	k, err := NodeKeyFromSeed(unhex(t, vecSeed1))
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real")
	if err := k.Save(real); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNodeKey(real); err != nil {
		t.Fatalf("the real file: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if _, err := LoadNodeKey(link); err == nil {
		t.Errorf("LoadNodeKey followed a symbolic link")
	}
	if _, err := LoadNodeKey(dir); err == nil {
		t.Errorf("LoadNodeKey accepted a directory")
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
		"empty":                   nil,
		"garbage":                 []byte("not a key"),
		"trailing data":           append(bytes.Clone(good), "junk"...),
		"two blocks":              append(bytes.Clone(good), good...),
		"wrong type":              bytes.Replace(good, []byte("PRIVATE KEY"), []byte("PUBLIC KEY"), 2),
		"raw seed":                unhex(t, vecSeed1),
		"too large file":          bytes.Repeat([]byte(" "), maxKeyFileSize+1),
		"leading junk":            append([]byte("junk junk\nmore: junk\n"), good...),
		"leading malformed block": append([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n"), good...),
		"leading other block":     append([]byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"), good...),
		"leading END line":        append([]byte("-----END PRIVATE KEY-----\n"), good...),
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
	// White space around the single block is allowed.
	for name, data := range map[string][]byte{
		"as saved":          good,
		"surrounding space": append(append([]byte(" \n\t\n"), good...), "\n\n "...),
		"CRLF":              bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n")),
	} {
		path := filepath.Join(t.TempDir(), "k")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if k, err := LoadNodeKey(path); err != nil || hex.EncodeToString(k.Public()) != vecPub1 {
			t.Errorf("%s: rejected: %v", name, err)
		}
	}
	if _, err := NodeKeyFromSeed(make([]byte, 31)); err == nil {
		t.Errorf("31-byte seed accepted")
	}
}

// leaksKey reports whether out shows the seed or private key of vecSeed1 in
// any of the forms fmt can produce for a byte slice (hex, decimal, Go syntax,
// raw bytes).
func leaksKey(t *testing.T, out string) bool {
	priv := ed25519.NewKeyFromSeed(unhex(t, vecSeed1))
	low := strings.ToLower(out)
	return strings.Contains(low, vecSeed1) ||
		strings.Contains(low, hex.EncodeToString(priv)) ||
		strings.Contains(out, string(priv[:8])) ||
		strings.Contains(out, "157 97 177") || // %v of the bytes 9d 61 b1
		strings.Contains(low, "0x9d, 0x61") || // %#v
		strings.Contains(low, "9d61b1") // %x / %X of a fragment
}

// TestNodeKeyNeverPrintsPrivate prints a NodeKey with every relevant verb as
// a pointer, a value, and inside exported and unexported struct fields (where
// fmt cannot call Format/String and falls back to reflection).
func TestNodeKeyNeverPrintsPrivate(t *testing.T) {
	k, err := NodeKeyFromSeed(unhex(t, vecSeed1))
	if err != nil {
		t.Fatal(err)
	}
	type unexpVal struct{ k NodeKey }
	type unexpPtr struct{ k *NodeKey }
	type expVal struct{ K NodeKey }
	type expPtr struct{ K *NodeKey }
	cases := []struct {
		name   string
		v      any
		wantID bool // fmt can call String/Format, so the node ID is shown
	}{
		{"pointer", k, true},
		{"value", *k, true},
		{"value in unexported field", unexpVal{*k}, false},
		{"pointer in unexported field", unexpPtr{k}, false},
		{"value in exported field", expVal{*k}, true},
		{"pointer in exported field", expPtr{k}, true},
		{"slice of values", []NodeKey{*k}, true},
		{"signer", k.Signer(), true},
		{"signer in unexported field", struct{ s crypto.Signer }{k.Signer()}, false},
	}
	for _, c := range cases {
		for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%q", "%d", "%t", "%p", "%o", "%b", "%c", "%U", "%e"} {
			out := fmt.Sprintf(f, c.v)
			if leaksKey(t, out) {
				t.Errorf("%s, %s reveals key material: %s", c.name, f, out)
			}
			if c.wantID && f != "%p" && !strings.Contains(out, vecID1) {
				t.Errorf("%s, %s = %q, want the node ID", c.name, f, out)
			}
		}
	}
}

func TestSigner(t *testing.T) {
	k, err := NodeKeyFromSeed(unhex(t, vecSeed1))
	if err != nil {
		t.Fatal(err)
	}
	s := k.Signer()
	if _, ok := s.(ed25519.PrivateKey); ok {
		t.Fatal("Signer returns the raw ed25519.PrivateKey")
	}
	pub, ok := s.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, unhex(t, vecPub1)) {
		t.Fatalf("Public() = %x, want %s", pub, vecPub1)
	}
	clear(pub) // the caller's copy; must not affect the key
	signed := vecSigned(t)
	for _, opts := range []crypto.SignerOpts{crypto.Hash(0), &ed25519.Options{}} {
		sig, err := s.Sign(nil, signed, opts)
		if err != nil || hex.EncodeToString(sig) != vecSig {
			t.Errorf("Sign(%#v) = %x, %v; want %s", opts, sig, err, vecSig)
		}
		clear(sig)
	}
	if !bytes.Equal(k.Public(), unhex(t, vecPub1)) || !bytes.Equal(s.Public().(ed25519.PublicKey), unhex(t, vecPub1)) {
		t.Errorf("clearing returned values changed the key")
	}
	for _, opts := range []crypto.SignerOpts{nil, crypto.SHA512, crypto.SHA256,
		&ed25519.Options{Hash: crypto.SHA512}, &ed25519.Options{Context: "ctx"}} {
		if sig, err := s.Sign(nil, signed, opts); err == nil {
			t.Errorf("Sign with opts %#v accepted: %x", opts, sig)
		}
	}
	sig, err := s.Sign(nil, []byte("m"), crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyStrict(k.Public(), []byte("m"), sig); err != nil {
		t.Errorf("signature does not verify after the earlier clears: %v", err)
	}
}

// TestZeroNodeKey: the zero NodeKey (and a nil *NodeKey) fails cleanly
// instead of panicking, and Save writes nothing.
func TestZeroNodeKey(t *testing.T) {
	for name, k := range map[string]*NodeKey{"zero value": new(NodeKey), "nil pointer": nil} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "z")
			if err := k.Save(path); err == nil {
				t.Errorf("Save succeeded")
			}
			if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("Save left a file behind: %v", err)
			}
			if k.Public() != nil || k.NodeID() != [NodeIDSize]byte{} {
				t.Errorf("Public/NodeID of the zero key: %x %x", k.Public(), k.NodeID())
			}
			if _, err := k.Signer().Sign(nil, []byte("m"), crypto.Hash(0)); err == nil {
				t.Errorf("Signer().Sign succeeded")
			}
			if k.Signer().Public() != nil {
				t.Errorf("Signer().Public() is not nil")
			}
		})
	}
	if s := fmt.Sprint(NodeKey{}); s != "ed3k node key (none)" {
		t.Errorf("zero NodeKey prints %q", s)
	}
}
