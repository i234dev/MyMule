package ed2k

import (
	"errors"
	"strings"
	"testing"
)

func TestED3KLink(t *testing.T) {
	l := Link{Name: "Un año & más.mkv", Size: 5 << 30, Hash: Hash{1, 2, 3}, Root: [32]byte{9, 8, 7}}
	got, err := ParseLink(l.ED3K())
	if err != nil || got != l {
		t.Fatal(got, err, l.ED3K())
	}
	if !strings.HasPrefix(got.String(), "ed2k://|file|") {
		t.Fatal(got.String())
	}
	bare, _, _ := strings.Cut(l.ED3K(), "&ed2k=")
	if _, err := ParseLink(bare); !errors.Is(err, ErrNoAlias) {
		t.Fatal(err)
	}
	for _, bad := range []string{"ed3k:", "ed3k:file?b3=xx&sz=1", "ed3k:node?id=00", strings.Replace(l.ED3K(), "sz=5368709120", "sz=0", 1)} {
		if _, err := ParseLink(bad); err == nil {
			t.Error("taken:", bad)
		}
	}
	if (Link{Name: "x"}).ED3K() != "" {
		t.Error("an ed3k link without a root")
	}
}
