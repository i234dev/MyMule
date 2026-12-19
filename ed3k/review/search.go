package review

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type hit struct {
	Name string `json:"name"`
	Size uint64 `json:"size"`
	Link string `json:"file"`
}

func (b *Bridge) search(w http.ResponseWriter, r *http.Request) {
	text := r.URL.Query().Get("q")
	if len(text) == 0 || len(text) > 255 {
		w.WriteHeader(400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	files, err := b.node.Search(ctx, text)
	if err != nil {
		w.WriteHeader(422)
		return
	}
	out := make([]hit, 0, len(files))
	for _, f := range files {
		if f.Size > b.cfg.MaxSize {
			continue
		}
		out = append(out, hit{f.Name, f.Size, fileLink(f.Root, f.Size, f.Ed2K)})
	}
	json.NewEncoder(w).Encode(out)
}

// fileLink writes an ed3k:file link: b3 in base32 lower case without
// padding (§13.2, review F13).
func fileLink(root []byte, size uint64, ed2k []byte) string {
	uri := fmt.Sprintf("ed3k:file?b3=%s&sz=%d", strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(root)), size)
	if len(ed2k) == 16 {
		uri += fmt.Sprintf("&ed2k=%x", ed2k)
	}
	return uri
}
