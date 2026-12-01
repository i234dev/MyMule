package main

import (
	"testing"

	"mymule/internal/ed2k"
	"mymule/internal/release"
	"mymule/internal/server"
)

// The bot offers first the copies the preferences prefer, leaves out cam
// copies, and puts what is not a video after, by sources.
func TestRankFound(t *testing.T) {
	r := func(b byte, name string, sources uint32) server.Result {
		return server.Result{Hash: ed2k.Hash{b}, Name: name, Size: 2 << 30, Sources: sources}
	}
	res := []server.Result{
		r(1, "The.Matrix.1999.ENG.720p.mkv", 50),
		r(2, "The.Matrix.1999.CASTELLANO.1080p.BluRay.mkv", 5),
		r(3, "The.Matrix.1999.HDCAM.Spanish.avi", 90),
		r(4, "Matrix Soundtrack - Clubbed to Death.mp3", 200),
		r(2, "The.Matrix.1999.CASTELLANO.1080p.BluRay.mkv", 5), // twice
	}
	got := rankFound(res, release.Prefs{Languages: []string{"es"}, Resolution: "1080p", NoCam: true})
	if len(got) != 3 {
		t.Fatalf("%d results: %+v", len(got), got)
	}
	if got[0].Name != "The.Matrix.1999.CASTELLANO.1080p.BluRay.mkv" || got[0].About != "ES · 1080p" {
		t.Errorf("first %q (%q)", got[0].Name, got[0].About)
	}
	if got[1].Name != "The.Matrix.1999.ENG.720p.mkv" || got[2].Name != "Matrix Soundtrack - Clubbed to Death.mp3" || got[2].About != "" {
		t.Errorf("then %q, %q", got[1].Name, got[2].Name)
	}
	if got[0].Link == "" {
		t.Error("no link")
	}
}
