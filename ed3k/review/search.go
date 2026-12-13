package review

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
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
		uri := fmt.Sprintf("ed3k:file?b3=%s&sz=%d", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(f.Root), f.Size)
		if len(f.Ed2K) == 16 {
			uri += fmt.Sprintf("&ed2k=%x", f.Ed2K)
		}
		out = append(out, hit{f.Name, f.Size, uri})
	}
	json.NewEncoder(w).Encode(out)
}
