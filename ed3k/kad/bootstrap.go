package kad

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"net/netip"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
)

const nodeFileMagic = "ed3knod\x01"
const nodeFileLimit = 32 << 10

var ErrNodeFile = errors.New("ed3k kad: invalid node list")

// ReadNodeFile verifies a signed bootstrap file under an explicitly trusted
// key and returns a bounded sample of dial candidates. Zero age disables the
// age limit for shipped lists; future timestamps are always bounded.
func ReadNodeFile(input io.Reader, key ed25519.PublicKey, network string, now time.Time, age time.Duration) ([]Contact, error) {
	data, err := io.ReadAll(io.LimitReader(input, nodeFileLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > nodeFileLimit || !bytes.HasPrefix(data, []byte(nodeFileMagic)) ||
		len(key) != ed25519.PublicKeySize {
		return nil, ErrNodeFile
	}
	file := new(wire.NodeFile)
	options := proto.UnmarshalOptions{RecursionLimit: 30}
	if err := options.Unmarshal(data[len(nodeFileMagic):], file); err != nil || !bytes.Equal(file.Key, key) {
		return nil, ErrNodeFile
	}
	message := append([]byte("ed3k v1 nodes"), file.Body...)
	seen := make(map[uint32]bool)
	for _, sig := range file.Sigs {
		if sig == nil || sig.Alg == 0 || seen[sig.Alg] {
			return nil, ErrNodeFile
		}
		seen[sig.Alg] = true
		if sig.Alg == 1 && identity.VerifyStrict(key, message, sig.Sig) != nil {
			return nil, ErrNodeFile
		}
	}
	if !seen[1] {
		return nil, ErrNodeFile
	}
	list := new(wire.NodeList)
	if err := options.Unmarshal(file.Body, list); err != nil || list.Created > uint64(now.Add(time.Hour).Unix()) ||
		age > 0 && list.Created < uint64(max(now.Add(-age).Unix(), 0)) {
		return nil, ErrNodeFile
	}
	if network == "" {
		if len(list.NetTag) != 0 {
			return nil, ErrNodeFile
		}
	} else {
		id := identity.H("ed3k v1 net", []byte(network))
		tag := identity.H("ed3k v1 nodes net", id[:16])
		if !bytes.Equal(list.NetTag, tag[:16]) {
			return nil, ErrNodeFile
		}
	}
	var candidates []Contact
	known := make(map[netip.Prefix]bool)
	for i, raw := range [][]byte{list.Nodes4, list.Nodes6} {
		stride := 22
		if i == 1 {
			stride = 34
		}
		if len(raw)%stride != 0 {
			return nil, ErrNodeFile
		}
		for rest := raw[:min(len(raw), 200*stride)]; len(rest) > 0; rest = rest[stride:] {
			ep, err := endpoint.Parse(rest[16:stride])
			if err != nil || !endpoint.Allowed(ep, network != "") {
				continue
			}
			host := groups(ep.Addr()).host
			if network != "" && endpoint.Private(ep.Addr()) {
				host = netip.PrefixFrom(ep.Addr(), ep.Addr().BitLen())
			}
			if !known[host] {
				known[host] = true
				candidates = append(candidates, Contact{ID: ID(rest[:16]), Endpoint: ep})
			}
		}
	}
	mathrand.Shuffle(len(candidates), func(i, j int) { candidates[i], candidates[j] = candidates[j], candidates[i] })
	var sample []Contact
	var limits diversity
	for _, c := range candidates {
		if !(network != "" && endpoint.Private(c.Endpoint.Addr())) && !limits.add(groups(c.Endpoint.Addr()), 2, 8) {
			continue
		}
		sample = append(sample, c)
		if len(sample) == 50 {
			break
		}
	}
	return sample, nil
}
