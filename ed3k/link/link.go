// Package link parses the file and node forms of the ed3k URI scheme (§13.2).
package link

import (
	"encoding/base32"
	"encoding/hex"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
)

var ErrLink = errors.New("ed3k: invalid link")

type File struct {
	Root filehash.Digest
	Size uint64
	Name string
	ED2K *[16]byte
	// WebSeeds (ws) are HTTP sources of the whole file and HashTrees (wh)
	// URLs of its hash tree (extensions/http-source.md); Hosters (hl) are
	// links at file hosters (extensions/hoster.md).
	WebSeeds, HashTrees, Hosters []string
}

// ParseFile decodes file metadata. URL lists are returned as claims; parsing
// a link does not fetch any resource.
func ParseFile(text string) (File, error) {
	params, err := parse(text, "file", "b3", "sz", "dn", "ed2k")
	if err != nil {
		return File{}, err
	}
	sizeText := one(params, "sz")
	if sizeText == "" || len(sizeText) > 1 && sizeText[0] == '0' ||
		strings.IndexFunc(sizeText, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return File{}, ErrLink
	}
	size, err := strconv.ParseUint(sizeText, 10, 64)
	if err != nil {
		return File{}, ErrLink
	}
	token := strings.ToUpper(one(params, "b3"))
	encoding := base32.StdEncoding
	if !strings.HasSuffix(token, "=") {
		encoding = encoding.WithPadding(base32.NoPadding)
	}
	root, err := encoding.DecodeString(token)
	if err != nil || len(root) != 32 || encoding.EncodeToString(root) != token {
		return File{}, ErrLink
	}
	out := File{Root: filehash.Digest(root), Size: size, Name: one(params, "dn"),
		WebSeeds: params["ws"], HashTrees: params["wh"], Hosters: params["hl"]}
	if _, present := params["ed2k"]; present {
		value, err := hex.DecodeString(one(params, "ed2k"))
		if err != nil || len(value) != 16 {
			return File{}, ErrLink
		}
		digest := [16]byte(value)
		out.ED2K = &digest
	}
	return out, nil
}

// SafeName returns a single local filename derived from the display name.
func (f File) SafeName() string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || strings.ContainsRune("/\\:*?\"<>|", r) {
			return '_'
		}
		return r
	}, f.Name)
	clean = strings.Trim(strings.ReplaceAll(clean, "..", "_"), ". ")
	if clean == "" {
		return hex.EncodeToString(f.Root[:])
	}
	return clean
}

// ParseNode validates the network's address policy and returns up to one
// candidate per family.
func ParseNode(text string, named bool) ([]kad.Contact, error) {
	params, err := parse(text, "node", "id")
	if err != nil {
		return nil, err
	}
	id, err := hex.DecodeString(one(params, "id"))
	if err != nil || len(id) != 16 || len(params["ep"]) == 0 || len(params["ep"]) > 2 {
		return nil, ErrLink
	}
	var out []kad.Contact
	var family [2]bool
	for _, raw := range params["ep"] {
		ep, err := parseEndpoint(raw)
		if err != nil || !endpoint.Allowed(ep, named) {
			return nil, ErrLink
		}
		index := 0
		if ep.Addr().Is6() {
			index = 1
		}
		if family[index] {
			return nil, ErrLink
		}
		family[index] = true
		out = append(out, kad.Contact{ID: kad.ID(id), Endpoint: ep})
	}
	return out, nil
}

// parseEndpoint reads ep as the template shows it: ip:port or [ip6]:port,
// without a zone ID and without a leading zero in the port or an IPv4 octet
// (netip refuses those octets itself).
func parseEndpoint(raw string) (netip.AddrPort, error) {
	host, port, found := strings.Cut(raw, "]:")
	if found {
		host = strings.TrimPrefix(host, "[")
	} else if i := strings.LastIndexByte(raw, ':'); i >= 0 {
		host, port = raw[:i], raw[i+1:]
	}
	if strings.ContainsRune(host, '%') || port == "" || len(port) > 1 && port[0] == '0' ||
		strings.IndexFunc(port, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return netip.AddrPort{}, ErrLink
	}
	ep, err := netip.ParseAddrPort(raw)
	if err != nil || ep.Addr().Zone() != "" || ep.Addr().Is4() && found {
		return netip.AddrPort{}, ErrLink
	}
	return ep, nil
}

func parse(text, kind string, single ...string) (map[string][]string, error) {
	scheme, rest, found := strings.Cut(text, ":")
	if !found || !strings.EqualFold(scheme, "ed3k") || strings.Contains(rest, "#") {
		return nil, ErrLink
	}
	kindText, raw, found := strings.Cut(rest, "?")
	if !found || kindText != kind {
		return nil, ErrLink
	}
	out := make(map[string][]string)
	for _, param := range strings.Split(raw, "&") {
		// Empty components and parameters without "=" are ignored, known
		// names included (§13.2); a link so left without b3 or sz is invalid.
		key, value, found := strings.Cut(param, "=")
		if !found {
			continue
		}
		// Names are literal, never percent-decoded: b%33 is an unknown
		// parameter, not b3 (§13.2, spec 68fb333).
		if !utf8.ValidString(key) {
			return nil, ErrLink
		}
		value, err := url.PathUnescape(value)
		if err != nil || !utf8.ValidString(value) {
			return nil, ErrLink
		}
		out[key] = append(out[key], value)
	}
	for _, key := range single {
		if len(out[key]) > 1 {
			return nil, ErrLink
		}
	}
	return out, nil
}

func one(data map[string][]string, key string) string {
	if len(data[key]) == 0 {
		return ""
	}
	return data[key][0]
}
