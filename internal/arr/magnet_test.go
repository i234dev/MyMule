package arr

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Generated with ed2kToMagnet in ahhhv/hispashare-torznab at 662a1f7.
// Include Unicode, a plus sign, a percent sign and a literal "%20".
const (
	amuID        = "0123456789abcdef0123456789abcdef00000000"
	mularrID     = "b1775a785f09a6ebaf2dc33d6eaeb98974d9cdb8"
	amuMagnet    = "magnet:?xt=urn:btih:" + amuID + "&dn=Prueba%20%C3%B1%20%2B%20100%2525%20%252520.mkv&xl=123456"
	mularrMagnet = "magnet:?xt=urn:btih:" + mularrID + "&dn=ed2k%3A%2F%2F%7Cfile%7CPrueba%20%C3%B1%20%2B%20100%252525%20%25252520.mkv%7C123456%7C0123456789ABCDEF0123456789ABCDEF%7C%2F"
)

func TestHispashareOffByDefault(t *testing.T) {
	fx := newFixture(t)
	base := fx.srv.URL + "/api/v2/torrents/add?apikey=" + testKey
	for _, raw := range []string{amuMagnet, mularrMagnet} {
		code, body := post(t, http.DefaultClient, base, url.Values{"urls": {raw}})
		if code != http.StatusUnsupportedMediaType || body != "Fails." {
			t.Fatalf("unexpected response %d %q", code, body)
		}
	}
	if _, files := fx.m.Status(); len(files) != 0 {
		t.Fatal("added a magnet without opting in")
	}
}

func TestHispashare(t *testing.T) {
	for _, tc := range []struct{ name, raw, id, other string }{
		{"aMuTorrent", amuMagnet, amuID, mularrMagnet},
		{"Mularr", mularrMagnet, mularrID, amuMagnet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFixture(t)
			fx.a.cfg.Hispashare = true
			jar, _ := cookiejar.New(nil)
			c := &http.Client{Jar: jar}
			login := func(host string) string {
				base := host + "/api/v2"
				if _, body := post(t, c, base+"/auth/login", url.Values{"password": {testKey}}); body != "Ok." {
					t.Fatal(body)
				}
				return base + "/torrents/"
			}
			base := login(fx.srv.URL)
			for _, raw := range []string{tc.raw, tc.other} {
				if code, body := post(t, c, base+"add", url.Values{"urls": {raw}, "category": {"tv-sonarr"}, "stopped": {"true"}}); code != 200 || body != "Ok." {
					t.Fatal(code, body)
				}
			}
			_, files := fx.m.Status()
			if len(files) != 1 || files[0].Hash.String() != "0123456789ABCDEF0123456789ABCDEF" || files[0].Size != 123456 || files[0].Name != "Prueba ñ + 100% %20.mkv" || !files[0].Paused {
				t.Fatalf("bad download %+v", files)
			}
			// A fresh adapter reloads arr.json with no sessions or hash cache.
			mux := http.NewServeMux()
			New(fx.a.cfg).Routes(mux)
			srv := httptest.NewServer(mux)
			defer srv.Close()
			base = login(srv.URL)
			hash := strings.ToUpper(tc.id)
			_, body := get(t, c, base+"info?hashes="+hash)
			var results []struct{ Hash, Category, State string }
			if err := json.Unmarshal([]byte(body), &results); err != nil || len(results) != 1 || results[0].Hash != tc.id || results[0].Category != "tv-sonarr" || results[0].State != "pausedDL" {
				t.Fatal(body)
			}
			form := url.Values{"hashes": {hash}}
			post(t, c, base+"resume", form)
			if _, files := fx.m.Status(); len(files) != 1 || files[0].Paused {
				t.Fatal("resume by info hash failed")
			}
			post(t, c, base+"delete", form)
			if _, files := fx.m.Status(); len(files) != 0 {
				t.Fatal("delete by info hash failed")
			}
		})
	}
}

func TestRejectInvalidMagnet(t *testing.T) {
	for _, bad := range []string{
		"magnet:?xt=urn:btih:" + mularrID + "&dn=normal.torrent&xl=123",
		strings.Replace(mularrMagnet, mularrID, amuID, 1),
		mularrMagnet + "&xl=123456", amuMagnet + "&xt=urn:btih:" + amuID,
		amuMagnet + "&tr=https://example.com", amuMagnet + "&dn=other", amuMagnet + "&xl=1",
		strings.Replace(amuMagnet, "123456", "0", -1),
		strings.Replace(amuMagnet, "xl=123456", "xl=0", 1),
		strings.Replace(amuMagnet, "xl=123456", "xl=274877906945", 1),
		strings.Replace(amuMagnet, amuID, strings.Repeat("0", 40), 1),
		strings.Replace(amuMagnet, "Prueba", "..%2F", 1),
		strings.Replace(amuMagnet, "Prueba", "%zz", 1),
		strings.TrimSuffix(amuMagnet, "&xl=123456"),
	} {
		if _, _, err := parseMagnet(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
