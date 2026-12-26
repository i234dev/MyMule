// Package backup makes and restores a backup of MyMule's data folder:
// the settings, the identity on the network, credits, statistics, the wish
// list, ratings, the library and the servers (not partial downloads, the
// poster cache or the log).
//
// A backup holds secrets (the api_key, the identity's private key, media
// server and notification tokens), and what it says must not be changed
// by whoever handles the file: it is encrypted and authenticated with a
// password chosen when it is made (AES-256-GCM, the key derived from the
// password with PBKDF2-SHA256). Without the password it can be neither
// read nor changed nor made up: a single changed byte and it is refused.
package backup

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"mymule/internal/fsutil"
)

// Files are the files of the data folder a backup holds, with the most
// each may be.
var Files = map[string]int64{
	"mymule.conf":      1 << 20,
	"userhash.dat":     1 << 10,
	"cryptkey.dat":     64 << 10,
	"ed3k.key":         4 << 10,
	"kad.dat":          1 << 10,
	"credits.dat":      64 << 20,
	"stats.json":       1 << 20,
	"history.json":     16 << 20,
	"known.json":       64 << 20,
	"preferences.json": 1 << 20,
	"library.json":     16 << 20,
	"wanted.json":      16 << 20,
	"ratings.json":     16 << 20,
	"arr.json":         16 << 20,
	"server.met":       4 << 20,
	"nodes.dat":        4 << 20,
}

// ConfFile is the settings file, which a restore through the web
// interface does not take as a whole (see Contents.Conf).
const ConfFile = "mymule.conf"

const (
	magic      = "MYMULEBK1"
	saltSize   = 16
	iterations = 600_000
	// MinPassword is the shortest password accepted.
	MinPassword = 8
	// MaxSize is the largest backup accepted.
	MaxSize = 256 << 20
	// manifestFile names what is in the backup.
	manifestFile = "manifest.json"
	// pendingDir, in the data folder, holds a restore to be applied when
	// MyMule starts (see Stage and ApplyPending).
	pendingDir = "restore-pending"
)

// ErrPassword is returned for a wrong password, or a backup that was
// changed: the two cannot be told apart, by design.
var ErrPassword = errors.New("wrong password, or the backup was changed or damaged")

// Manifest describes a backup.
type Manifest struct {
	Format  int       `json:"format"`
	Version string    `json:"version"` // the MyMule that made it
	Created time.Time `json:"created"`
	Files   []string  `json:"files"`
}

// Contents is an opened backup.
type Contents struct {
	Manifest Manifest
	Files    map[string][]byte // by name, among Files
}

// Conf returns the settings file in the backup, if any.
func (c Contents) Conf() ([]byte, bool) {
	b, ok := c.Files[ConfFile]
	return b, ok
}

// Create makes a backup of the files of dir, encrypted with password.
func Create(dir, password, version string, now time.Time) ([]byte, error) {
	if len(password) < MinPassword {
		return nil, fmt.Errorf("the password must be at least %d characters", MinPassword)
	}
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	m := Manifest{Format: 1, Version: version, Created: now.UTC()}
	for _, name := range names() {
		b, err := readMax(filepath.Join(dir, name), Files[name])
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: m.Created})
		if err != nil {
			return nil, err
		}
		w.Write(b)
		m.Files = append(m.Files, name)
	}
	mb, _ := json.MarshalIndent(m, "", " ")
	w, err := zw.CreateHeader(&zip.FileHeader{Name: manifestFile, Method: zip.Deflate, Modified: m.Created})
	if err != nil {
		return nil, err
	}
	w.Write(mb)
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return seal(zbuf.Bytes(), password)
}

// Open decrypts and checks a backup.
func Open(data []byte, password string) (Contents, error) {
	if len(data) > MaxSize {
		return Contents{}, errors.New("the backup is too big")
	}
	plain, err := unseal(data, password)
	if err != nil {
		return Contents{}, err
	}
	zr, err := zip.NewReader(bytes.NewReader(plain), int64(len(plain)))
	if err != nil {
		return Contents{}, fmt.Errorf("the backup is not readable: %w", err)
	}
	c := Contents{Files: map[string][]byte{}}
	var manifest []byte
	for _, f := range zr.File {
		max, known := Files[f.Name]
		switch {
		case f.Name == manifestFile:
			max = 1 << 20
		case !known:
			return Contents{}, fmt.Errorf("the backup holds %q, which is not a MyMule file", f.Name)
		}
		if _, dup := c.Files[f.Name]; dup || (f.Name == manifestFile && manifest != nil) {
			return Contents{}, fmt.Errorf("the backup holds %s twice", f.Name)
		}
		if f.UncompressedSize64 > uint64(max) {
			return Contents{}, fmt.Errorf("%s is too big", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return Contents{}, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, max+1))
		rc.Close()
		if err != nil {
			return Contents{}, fmt.Errorf("%s: %w", f.Name, err)
		}
		if int64(len(b)) > max {
			return Contents{}, fmt.Errorf("%s is too big", f.Name)
		}
		if f.Name == manifestFile {
			manifest = b
			continue
		}
		if strings.HasSuffix(f.Name, ".json") && !json.Valid(b) {
			return Contents{}, fmt.Errorf("%s is not valid JSON", f.Name)
		}
		c.Files[f.Name] = b
	}
	if manifest == nil || json.Unmarshal(manifest, &c.Manifest) != nil || c.Manifest.Format != 1 {
		return Contents{}, errors.New("the backup has no valid manifest")
	}
	if len(c.Manifest.Files) != len(c.Files) {
		return Contents{}, errors.New("the backup's files do not match its manifest")
	}
	for _, name := range c.Manifest.Files {
		if _, ok := c.Files[name]; !ok {
			return Contents{}, errors.New("the backup's files do not match its manifest")
		}
	}
	return c, nil
}

// seal encrypts plain with a key derived from password: magic, salt,
// nonce, then the ciphertext, which also authenticates magic and salt.
func seal(plain []byte, password string) ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	aead, err := aeadFor(password, salt)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	head := append([]byte(magic), salt...)
	out := append(append([]byte{}, head...), nonce...)
	return aead.Seal(out, nonce, plain, head), nil
}

func unseal(data []byte, password string) ([]byte, error) {
	if !bytes.HasPrefix(data, []byte(magic)) {
		return nil, errors.New("this is not a MyMule backup")
	}
	if len(data) < len(magic)+saltSize+12+16 {
		return nil, ErrPassword
	}
	head := data[:len(magic)+saltSize]
	aead, err := aeadFor(password, head[len(magic):])
	if err != nil {
		return nil, err
	}
	rest := data[len(head):]
	plain, err := aead.Open(nil, rest[:aead.NonceSize()], rest[aead.NonceSize():], head)
	if err != nil {
		return nil, ErrPassword
	}
	return plain, nil
}

func aeadFor(password string, salt []byte) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// names are the backup's files in a fixed order.
func names() []string {
	out := make([]string, 0, len(Files))
	for name := range Files {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func readMax(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("too big for a backup")
	}
	return b, nil
}

// ---- restoring ----

// Write puts files into dir, replacing what is there (for mymule restore,
// with MyMule stopped).
func Write(dir string, files map[string][]byte) error {
	for name, b := range files {
		if _, ok := Files[name]; !ok {
			return fmt.Errorf("%q is not a MyMule file", name)
		}
		if err := fsutil.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// Stage keeps files to be put into dir when MyMule starts next (see
// ApplyPending): while it runs, what it has in memory (credits,
// statistics...) would be written over them.
func Stage(dir string, files map[string][]byte) error {
	p := filepath.Join(dir, pendingDir)
	if err := os.RemoveAll(p); err != nil {
		return err
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		return err
	}
	if err := Write(p, files); err != nil {
		os.RemoveAll(p)
		return err
	}
	return nil
}

// ApplyPending puts a staged restore in place, if there is one, and says
// which files it restored. It is called when MyMule starts, before
// anything is read.
func ApplyPending(dir string) ([]string, error) {
	p := filepath.Join(dir, pendingDir)
	entries, err := os.ReadDir(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var done []string
	for _, e := range entries {
		name := e.Name()
		max, ok := Files[name]
		if !ok || !e.Type().IsRegular() {
			continue
		}
		b, err := readMax(filepath.Join(p, name), max)
		if err != nil {
			return done, fmt.Errorf("%s: %w", name, err)
		}
		if err := fsutil.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return done, err
		}
		done = append(done, name)
	}
	return done, os.RemoveAll(p)
}
