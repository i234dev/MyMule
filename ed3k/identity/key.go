package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// pemType is the PEM block type of a saved node key.
const pemType = "PRIVATE KEY"

// ErrKeyFileEmpty is wrapped by LoadNodeKey's error for an empty key file. Save
// never leaves one (see Save), but an interrupted non-atomic writer can; it
// holds no key, and Save refuses to overwrite it, so the caller has to remove
// it before saving a new key.
var ErrKeyFileEmpty = errors.New("ed3k identity: node key file is empty")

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
// verb show only the node ID. Where fmt cannot call those methods (a NodeKey
// value in an unexported struct field, printed by reflection) it prints only
// an address: see ref. The private key is never handed out: Signer signs with
// it without exposing it.
type NodeKey struct {
	// ref is a pointer to a pointer on purpose. When fmt prints by
	// reflection it follows a pointer to a struct (even in its bad-verb
	// fallback, e.g. %s of a pointer field), but it prints a pointer to a
	// pointer as an address. So the key material is never printed.
	ref **nodeKeySecret
}

// nodeKeySecret is the key material of a NodeKey. It is only ever reached
// through a pointer.
type nodeKeySecret struct {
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
			clear(seed[:])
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
	id, err := NodeID(pub)
	if err != nil { // unreachable: pub has been validated
		clear(priv)
		return nil, err
	}
	sec := &nodeKeySecret{priv: priv, pub: pub, id: id}
	return &NodeKey{ref: &sec}, nil
}

// LoadNodeKey reads a node key saved by Save (see NodeKey for the format).
//
// path must name a regular file itself: a symbolic link (even to a valid key
// file), a directory, a FIFO, a device or a socket is refused, without
// blocking. The file is checked with Lstat before it is opened and again,
// with fstat, on the opened descriptor, and both must be the same file. On
// Unix-like systems the open uses O_NOFOLLOW and O_NONBLOCK, so a file swapped
// between the two checks cannot make it follow a link or block. Directories
// on the way to path may be symbolic links.
func LoadNodeKey(path string) (*NodeKey, error) { return loadNodeKey(path, true) }

// ErrKeyFileMode is wrapped by LoadNodeKey's error for a file that others may
// read.
var ErrKeyFileMode = errors.New("a node key file must not be accessible to group or others (use 0600)")

// LoadNodeKeyAnyMode is LoadNodeKey for file systems that keep no permissions
// (FAT, some network folders): there every file looks open to all, and
// refusing it would protect nothing.
func LoadNodeKeyAnyMode(path string) (*NodeKey, error) { return loadNodeKey(path, false) }

func loadNodeKey(path string, private bool) (*NodeKey, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("ed3k identity: %w", err)
	}
	if lfi.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("ed3k identity: %s is a symbolic link; a node key file must be a regular file", path)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("ed3k identity: %s is not a regular file", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|openKeyFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("ed3k identity: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("ed3k identity: %w", err)
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return nil, fmt.Errorf("ed3k identity: %s is not a regular file, or changed while being opened", path)
	}
	if private && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("ed3k identity: %s has mode %v; %w", path, fi.Mode().Perm(), ErrKeyFileMode)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("ed3k identity: %w", err)
	}
	defer clear(data)
	if len(data) > maxKeyFileSize {
		return nil, fmt.Errorf("ed3k identity: %s is too large for a node key", path)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("ed3k identity: %s: %w", path, ErrKeyFileEmpty)
	}
	return parseNodeKeyPEM(data)
}

// parseNodeKeyPEM parses exactly one "PRIVATE KEY" PEM block holding a PKCS#8
// Ed25519 key, with nothing but white space around it. Errors never contain
// key material.
//
// pem.Decode skips anything before the first well-formed block, including
// junk and a malformed block, so the trimmed input must itself begin with the
// BEGIN line and contain no other one.
func parseNodeKeyPEM(data []byte) (*NodeKey, error) {
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN "+pemType+"-----")) ||
		bytes.Count(data, []byte("-----BEGIN")) != 1 || bytes.Count(data, []byte("-----END")) != 1 {
		return nil, errors.New("ed3k identity: node key file is not exactly one PEM \"PRIVATE KEY\" block")
	}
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
	seed := priv.Seed() // a copy
	defer clear(seed)
	return NodeKeyFromSeed(seed)
}

// saveTempPrefix starts the name of Save's temporary file, in the directory of
// the key file: "." + base name of the key file + saveTempPrefix + random.
const saveTempPrefix = ".tmp-"

// testHookSaveBeforeLink, if set (by tests only), runs after the temporary
// file is written and synced and before it is linked to path; an error makes
// Save stop there, as an interrupted Save would.
var testHookSaveBeforeLink func(tmp string) error

// Save writes the key to path in the format described on NodeKey, with mode
// 0600. It never overwrites: if path exists (whatever it is, a dangling
// symbolic link included), Save fails with an error wrapping fs.ErrExist and
// leaves it alone.
//
// Save is crash-safe: path either does not exist or holds the complete key.
// The key is written to a new temporary file in the same directory (created
// with O_EXCL, mode 0600), synced, then hard-linked to path (os.Link, which
// fails if path exists), after which the temporary name is removed and the
// directory is synced. Without hard links it is created with O_EXCL instead.
//
// Leftovers of an interrupted Save are only temporary files named
// "." + base(path) + ".tmp-" + random digits; they never block a later Save
// or LoadNodeKey and may be deleted. A key file that is empty (as an older,
// non-atomic writer could leave) is never overwritten: LoadNodeKey reports it
// with ErrKeyFileEmpty, and the caller decides whether to remove it and
// create a new key.
func (k *NodeKey) Save(path string) (err error) {
	sec := k.secret()
	if sec == nil {
		return errNoKey
	}
	der, err := x509.MarshalPKCS8PrivateKey(sec.priv)
	if err != nil {
		return fmt.Errorf("ed3k identity: encoding node key: %w", err)
	}
	defer clear(der)
	data := pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der})
	defer clear(data)

	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("ed3k identity: %s: %w", path, fs.ErrExist)
	}
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	// os.CreateTemp opens with O_RDWR|O_CREATE|O_EXCL and mode 0600.
	f, err := os.CreateTemp(dir, "."+base+saveTempPrefix+"*")
	if err != nil {
		return fmt.Errorf("ed3k identity: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp) // after the link, only the temporary name goes away
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && testHookSaveBeforeLink != nil {
		err = testHookSaveBeforeLink(tmp)
	}
	if err != nil {
		return fmt.Errorf("ed3k identity: writing node key: %w", err)
	}
	if err := linkFile(tmp, path); errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("ed3k identity: %w", err)
	} else if err != nil {
		// No hard links (FAT, some network folders): an exclusive create
		// never overwrites either, but a crash here can leave a file cut
		// short, which LoadNodeKey reports.
		if err := writeExclusive(path, data); err != nil {
			return fmt.Errorf("ed3k identity: %w", err)
		}
	}
	if err := os.Remove(tmp); err != nil {
		return fmt.Errorf("ed3k identity: removing temporary file: %w", err)
	}
	return syncDir(dir)
}

var linkFile = os.Link // replaced in tests

func writeExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path) // ours: O_EXCL made it
	}
	return err
}

// syncDir makes the new directory entry durable. Windows cannot sync a
// directory (NTFS journals the metadata), so it is skipped there.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("ed3k identity: syncing directory: %w", err)
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("ed3k identity: syncing directory: %w", err)
	}
	return nil
}

// secret returns the key material, or nil for the zero NodeKey.
func (k *NodeKey) secret() *nodeKeySecret {
	if k == nil || k.ref == nil {
		return nil
	}
	return *k.ref
}

// Public returns a copy of the 32-byte Ed25519 public key, or nil for the
// zero NodeKey.
func (k *NodeKey) Public() ed25519.PublicKey {
	if sec := k.secret(); sec != nil {
		return bytes.Clone(sec.pub)
	}
	return nil
}

// NodeID returns the node ID of the key (§6.1); all zeros for the zero
// NodeKey.
func (k *NodeKey) NodeID() [NodeIDSize]byte {
	if sec := k.secret(); sec != nil {
		return sec.id
	}
	return [NodeIDSize]byte{}
}

// errNoKey is returned when a zero NodeKey is used.
var errNoKey = errors.New("ed3k identity: zero NodeKey (use GenerateNodeKey, NodeKeyFromSeed or LoadNodeKey)")

// Signer returns a crypto.Signer for the key, for the TLS raw-public-key
// handshake and for signing records. Its Public returns a copy of the
// ed25519.PublicKey; its Sign makes a pure Ed25519 signature (RFC 8032) of the
// whole message and requires opts.HashFunc() == crypto.Hash(0) (an
// *ed25519.Options must also have an empty Context): Ed25519ph and Ed25519ctx
// are refused. The signer never exposes the private key, and nothing done
// with the signer or its results can change it. For the zero NodeKey, Sign
// returns an error.
func (k *NodeKey) Signer() crypto.Signer {
	if k == nil {
		return nodeSigner{}
	}
	return nodeSigner{*k}
}

// nodeSigner is the crypto.Signer of a NodeKey. It prints like the NodeKey.
type nodeSigner struct {
	k NodeKey
}

func (ns nodeSigner) Public() crypto.PublicKey {
	if sec := ns.k.secret(); sec != nil {
		return ed25519.PublicKey(bytes.Clone(sec.pub))
	}
	return nil
}

func (ns nodeSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	sec := ns.k.secret()
	if sec == nil {
		return nil, errNoKey
	}
	if opts == nil || opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("ed3k identity: node key signs only pure Ed25519 (opts must be crypto.Hash(0))")
	}
	if o, ok := opts.(*ed25519.Options); ok && o.Context != "" {
		return nil, errors.New("ed3k identity: node key does not sign Ed25519ctx")
	}
	return ed25519.Sign(sec.priv, message), nil
}

func (ns nodeSigner) String() string { return ns.k.String() + " (signer)" }

// GoString is String, so %#v cannot reveal the private key.
func (ns nodeSigner) GoString() string { return ns.String() }

// Format makes every fmt verb print String.
func (ns nodeSigner) Format(f fmt.State, _ rune) { io.WriteString(f, ns.String()) }

// String returns "ed3k node key <node ID in hex>"; never the private key.
// It has a value receiver so that a NodeKey value, not only a pointer, is
// printed this way.
func (k NodeKey) String() string {
	sec := k.secret()
	if sec == nil {
		return "ed3k node key (none)"
	}
	return "ed3k node key " + hex.EncodeToString(sec.id[:])
}

// GoString is String, so %#v cannot reveal the private key.
func (k NodeKey) GoString() string { return k.String() }

// Format makes every fmt verb print String, so no verb reveals the private
// key.
func (k NodeKey) Format(f fmt.State, _ rune) { io.WriteString(f, k.String()) }
