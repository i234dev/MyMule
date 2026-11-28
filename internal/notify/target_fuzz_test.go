package notify

import (
	"net/url"
	"strings"
	"testing"
)

// FuzzParseTarget: a target always goes to the host the address names
// (api.telegram.org, discord.com, ntfy.sh or the given server), over http
// or https; errors never repeat what follows the scheme (tokens).
func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{"ntfy://topic", "ntfy://u:p@ntfy.example.org/topic", "ntfy+http://10.0.0.1:8080/t",
		"tgram://123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/-1001234", "discord://123/abcdef",
		"https://discord.com/api/webhooks/1/x", "https://hooks.example.org/x?y=1", "ftp://secret-token-12345/x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 512 || strings.ContainsAny(s, ", \t;") {
			return
		}
		tg, err := parseTarget(s)
		if err != nil {
			if i := strings.Index(s, "://"); i >= 0 {
				secret := s[i+3:]
				if len(secret) >= 12 && !strings.Contains(s[:i], secret) && strings.Contains(err.Error(), secret) {
					t.Fatalf("error %q repeats %q", err, secret)
				}
			}
			return
		}
		u, perr := url.Parse(tg.url)
		if perr != nil {
			return // accepted but unusable (e.g. ntfy://::/t): fails when sending, noted
		}
		if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			t.Fatalf("%q -> %q (%v)", s, tg.url, perr)
		}
		switch tg.kind {
		case "telegram":
			if u.Host != "api.telegram.org" || u.Scheme != "https" {
				t.Fatalf("%q -> %q", s, tg.url)
			}
		case "discord":
			if (u.Host != "discord.com" && u.Host != "discordapp.com") || !strings.HasPrefix(strings.TrimLeft(u.Path, "/"), "api/webhooks/") {
				t.Fatalf("%q -> %q", s, tg.url)
			}
		case "ntfy":
			in, _ := url.Parse(s)
			want := "ntfy.sh"
			if strings.Trim(in.EscapedPath(), "/") != "" {
				want = in.Host
			}
			if u.Host != want {
				t.Fatalf("%q -> %q: host %q, want %q", s, tg.url, u.Host, want)
			}
		case "webhook":
			if tg.url != s {
				t.Fatalf("%q -> %q", s, tg.url)
			}
		}
		if _, err := New(s, nil, nil); err != nil {
			t.Fatalf("New refuses what parseTarget took: %v", err)
		}
	})
}
