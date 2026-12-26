package ed2k

import (
	"encoding/base32"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"mymule/ed3k/link"

	"mymule/internal/netutil"
)

// ErrNoAlias: an ed3k link without the file's eD2K hash. MyMule keeps its
// downloads by that hash.
var ErrNoAlias = errors.New("this ed3k link has no eD2K hash (ed2k=): MyMule cannot download it yet")

// parseED3K reads an ed3k:file link that carries the file's eD2K hash.
func parseED3K(s string) (Link, error) {
	f, err := link.ParseFile(s)
	if err != nil {
		return Link{}, fmt.Errorf("malformed ed3k link")
	}
	if f.ED2K == nil {
		return Link{}, ErrNoAlias
	}
	if f.Size > uint64(MaxFileSize) || !ValidSize(int64(f.Size)) {
		return Link{}, fmt.Errorf("invalid size in ed3k link")
	}
	name := netutil.CleanText(f.Name, 1024)
	if name == "" {
		name = Hash(*f.ED2K).String()
	}
	return Link{Name: name, Size: int64(f.Size), Hash: Hash(*f.ED2K), Root: f.Root}, nil
}

// ED3K returns the ed3k:file link of a file whose Root is known, else "".
func (l Link) ED3K() string {
	if l.Root == [32]byte{} {
		return ""
	}
	b3 := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(l.Root[:]))
	return fmt.Sprintf("ed3k:file?b3=%s&sz=%d&dn=%s&ed2k=%s", b3, l.Size, strings.ReplaceAll(url.QueryEscape(l.Name), "+", "%20"), strings.ToLower(l.Hash.String()))
}
