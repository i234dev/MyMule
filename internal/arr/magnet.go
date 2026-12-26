package arr

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"mymule/internal/ed2k"
	"mymule/internal/netutil"
)

var errMagnet = errors.New("expected an eD2K magnet in aMuTorrent or Mularr format")

// parseMagnet recognizes the two encodings emitted by hispashare-torznab.
// The synthetic BTIH is the ID the app will poll. Never fetch metadata or
// visit URLs in the magnet.
func parseMagnet(raw string) (ed2k.Link, string, error) {
	var l ed2k.Link
	if len(raw) > 16<<10 || !strings.HasPrefix(strings.ToLower(raw), "magnet:?") || strings.Contains(raw, "#") {
		return l, "", errMagnet
	}
	q, err := url.ParseQuery(raw[len("magnet:?"):])
	if err != nil || len(q["xt"]) != 1 || len(q["dn"]) != 1 {
		return l, "", errMagnet
	}
	id, ok := strings.CutPrefix(strings.ToLower(q.Get("xt")), "urn:btih:")
	if !ok || len(id) != 40 {
		return l, "", errMagnet
	}
	// The generator protects literal percent signs for a second decode.
	// PathUnescape preserves a '+' that was escaped in the query.
	dn, err := url.PathUnescape(q.Get("dn"))
	if err != nil {
		return l, "", errMagnet
	}
	if strings.HasPrefix(strings.ToLower(dn), "ed2k://|file|") {
		// Mularr: SHA-1 of the lowercase hexadecimal eD2K hash.
		if len(q) != 2 || strings.Count(dn, "|") != 5 || !strings.HasSuffix(dn, "|/") {
			return l, "", errMagnet
		}
		l, err = ed2k.ParseLink(dn)
		if err != nil {
			return ed2k.Link{}, "", errMagnet
		}
		sum := sha1.Sum([]byte(strings.ToLower(l.Hash.String())))
		if hex.EncodeToString(sum[:]) != id {
			return ed2k.Link{}, "", errMagnet
		}
	} else {
		// aMuTorrent: eD2K hash padded with four zero bytes, plus length.
		if len(q) != 3 || len(q["xl"]) != 1 || !strings.HasSuffix(id, "00000000") {
			return l, "", errMagnet
		}
		l.Hash, err = ed2k.ParseHash(id[:32])
		if err != nil {
			return ed2k.Link{}, "", errMagnet
		}
		l.Size, err = strconv.ParseInt(q.Get("xl"), 10, 64)
		if err != nil || !ed2k.ValidSize(l.Size) {
			return ed2k.Link{}, "", errMagnet
		}
		l.Name = netutil.CleanText(dn, 1024)
	}
	if l.Hash.IsZero() || strings.TrimSpace(l.Name) == "" || strings.ContainsAny(l.Name, `/\|`) || l.Name == "." || l.Name == ".." {
		return ed2k.Link{}, "", errMagnet
	}
	return l, id, nil
}
