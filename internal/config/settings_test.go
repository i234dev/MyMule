package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSettingsCreatedWithDefaults(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYMULE_HOME", home)
	s, err := LoadSettings()
	if err != nil {
		t.Fatal(err)
	}
	if s.Port != 4662 || s.Nick != "MyMule" || s.MaxConns != 40 || s.Server != "" ||
		!s.Sharing || !s.ShareDownloads || s.UploadSlots != 20 || s.UploadLimit != 1000 || s.SharedDirs != nil ||
		s.APIListen != "127.0.0.1:4711" || len(s.APIKey) != 32 {
		t.Fatalf("defaults: %+v", s)
	}
	// Every installation gets its own random key.
	t.Setenv("MYMULE_HOME", t.TempDir())
	if other, _ := LoadSettings(); other.APIKey == s.APIKey {
		t.Fatal("two installations got the same API key")
	}
	t.Setenv("MYMULE_HOME", home)
	if s.TempDir != filepath.Join(home, "temp") || s.DownloadDir != filepath.Join(home, "downloads") {
		t.Fatalf("dirs: %+v", s)
	}
	// The generated file must parse back to the same values, unchanged.
	before, _ := os.ReadFile(filepath.Join(home, SettingsFile))
	s2, err := LoadSettings()
	if err != nil || !reflect.DeepEqual(s2, s) {
		t.Fatalf("reload: %+v %v", s2, err)
	}
	if after, _ := os.ReadFile(filepath.Join(home, SettingsFile)); string(after) != string(before) {
		t.Fatal("a fresh config was modified on reload")
	}
}

func TestSettingsParse(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYMULE_HOME", home)
	abs := filepath.Join(t.TempDir(), "done")
	lines := []string{
		"# comment",
		"port = 12345",
		"kad = false",
		"ed3k = false",
		"ed3k_user_hash = true",
		"ed3k_fetch_nodes = false",
		"kad_port = 5000",
		"kad_nodes_url = https://example.org/nodes.dat",
		"server = 192.0.2.10:4661",
		`nick = "tester"`,
		"temp_dir = tmp",
		"download_dir = " + abs,
		"max_conns = 10",
		"obfuscation = Required",
		"sharing = false",
		"share_downloads = false",
		"shared_dirs = isos; " + abs,
		"upload_slots = 5",
		"upload_limit = 0",
		"api_listen = 0.0.0.0:8080",
		"api_key = example-key-0123456789",
		"web_ui = true",
		"tmdb_api_key = off",
		"arr_support = true",
		"search_languages = ES, pt-br",
		`network_hosts = NAS, \\192.0.2.20\, `,
		"notify_urls = ntfy://mymule-example https://hooks.example.org/x",
		"notify_on = completed, ERROR",
		"media_server = Jellyfin",
		"media_server_url = http://192.0.2.30:8096",
		"media_server_token = example-token",
	}
	os.WriteFile(filepath.Join(home, SettingsFile), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	s, err := LoadSettings()
	if err != nil {
		t.Fatal(err)
	}
	want := Settings{Port: 12345, Kad: false, ED3KUserHash: true, KadPort: 5000, KadNodesURL: "https://example.org/nodes.dat", UPnP: true, Server: "192.0.2.10:4661", Nick: "tester",
		TempDir: filepath.Join(home, "tmp"), DownloadDir: abs, MaxConns: 10, Obfuscation: "required",
		Sharing: false, ShareDownloads: false, SharedDirs: []string{filepath.Join(home, "isos"), abs},
		UploadSlots: 5, UploadLimit: 0, APIListen: "0.0.0.0:8080", APIKey: "example-key-0123456789",
		WebUI: true, TMDBKey: "off", ArrSupport: true, UpdateCheck: true, ArrShareDays: 7, SearchLanguages: []string{"es", "pt-br"},
		NetworkHosts: []string{"nas", "192.0.2.20"},
		NotifyURLs:   "ntfy://mymule-example https://hooks.example.org/x", NotifyOn: []string{"completed", "error"},
		MediaServer: "jellyfin", MediaServerURL: "http://192.0.2.30:8096", MediaServerToken: "example-token"}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("got %+v\nwant %+v", s, want)
	}
}

func TestSettingsErrors(t *testing.T) {
	for _, bad := range []string{"port = 99999", "max_conns = 0", "portt = 1", "just text",
		"share_downloads = maybe", "upload_slots = 0", "upload_limit = -1",
		"api_listen = 4711", "api_key = short", "search_languages = spanish", "arr_support = yes please", "web_ui = on", "tmdb_api_key = secret",
		"notify_urls = ftp://example.org/x", "notify_on = everything"} {
		var s Settings
		if _, err := parseSettings(bad, &s); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// An old config gets the new settings appended, keeping its own values.
func TestSettingsUpgrade(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYMULE_HOME", home)
	p := filepath.Join(home, SettingsFile)
	old := "# mine\nport = 12345\n"
	os.WriteFile(p, []byte(old), 0o644)
	s, err := LoadSettings()
	if err != nil || s.Port != 12345 || s.UploadLimit != 1000 || len(s.APIKey) != 32 {
		t.Fatalf("%+v %v", s, err)
	}
	data, _ := os.ReadFile(p)
	text := string(data)
	if !strings.HasPrefix(text, old) || !strings.Contains(text, "upload_limit = 1000") ||
		!strings.Contains(text, "api_key = "+s.APIKey) || strings.Count(text, "\nport = ") != 1 {
		t.Fatalf("upgraded file:\n%s", text)
	}
	s2, _ := LoadSettings()
	if again, _ := os.ReadFile(p); string(again) != text || s2.APIKey != s.APIKey {
		t.Fatal("settings appended twice or the key changed")
	}
}

// An empty api_key line is filled with a new random key, in place.
func TestEmptyAPIKeyIsGenerated(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYMULE_HOME", home)
	p := filepath.Join(home, SettingsFile)
	os.WriteFile(p, []byte("api_key =\n"), 0o644)
	s, err := LoadSettings()
	if err != nil || len(s.APIKey) != 32 {
		t.Fatalf("%+v %v", s, err)
	}
	data, _ := os.ReadFile(p)
	if !strings.HasPrefix(string(data), "api_key = "+s.APIKey+"\n") {
		t.Fatalf("key not written in place:\n%s", data)
	}
}

func TestImportLegacy(t *testing.T) {
	legacyBase := t.TempDir()
	t.Setenv("APPDATA", legacyBase)         // Windows
	t.Setenv("XDG_CONFIG_HOME", legacyBase) // Linux
	t.Setenv("HOME", legacyBase)            // macOS (Library/Application Support)
	old := LegacyDir()
	os.MkdirAll(filepath.Join(old, "temp"), 0o755)
	os.WriteFile(filepath.Join(old, "userhash.dat"), make([]byte, 16), 0o600)
	os.WriteFile(filepath.Join(old, "server.met"), []byte{0xE0, 0, 0, 0, 0}, 0o644)
	os.WriteFile(filepath.Join(old, "temp", "AB.part"), []byte("data"), 0o644)
	os.WriteFile(filepath.Join(old, "temp", "AB.part.json"), []byte("{}"), 0o644)

	home := t.TempDir()
	t.Setenv("MYMULE_HOME", home)
	tmp := filepath.Join(home, "temp")
	notes := ImportLegacy(tmp)
	if len(notes) == 0 {
		t.Fatal("nothing imported")
	}
	for _, f := range []string{filepath.Join(home, "userhash.dat"), filepath.Join(home, "server.met"),
		filepath.Join(tmp, "AB.part"), filepath.Join(tmp, "AB.part.json")} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if _, err := os.Stat(filepath.Join(old, "temp", "AB.part")); !os.IsNotExist(err) {
		t.Error("part file was copied instead of moved")
	}
	if again := ImportLegacy(tmp); again != nil {
		t.Errorf("second import did something: %v", again)
	}
	// Another fresh MyMule folder must not inherit the same identity.
	t.Setenv("MYMULE_HOME", t.TempDir())
	if other := ImportLegacy(filepath.Join(t.TempDir(), "temp")); other != nil {
		t.Errorf("identity imported twice: %v", other)
	}
}

// Data imported by an older build (copy left behind) is retired on the
// next run.
func TestLegacyIdentityRetired(t *testing.T) {
	legacyBase := t.TempDir()
	t.Setenv("APPDATA", legacyBase)
	t.Setenv("XDG_CONFIG_HOME", legacyBase)
	t.Setenv("HOME", legacyBase)
	old := LegacyDir()
	os.MkdirAll(old, 0o755)
	id := []byte("0123456789abcdef")
	os.WriteFile(filepath.Join(old, "userhash.dat"), id, 0o600)
	home := t.TempDir()
	t.Setenv("MYMULE_HOME", home)
	os.WriteFile(filepath.Join(home, "userhash.dat"), id, 0o600)
	ImportLegacy(filepath.Join(home, "temp"))
	if _, err := os.Stat(filepath.Join(old, "userhash.dat")); !os.IsNotExist(err) {
		t.Fatal("old identity not retired")
	}
}

func TestKadSettings(t *testing.T) {
	d := Defaults()
	if !d.Kad || d.KadPort != 4672 || d.KadNodesURL != DefaultKadNodesURL {
		t.Fatalf("defaults %v %d %q", d.Kad, d.KadPort, d.KadNodesURL)
	}
	for _, bad := range []string{"kad = maybe", "kad_port = 0", "kad_port = 70000", "kad_nodes_url = ftp://x/nodes.dat", "kad_nodes_url = file:///etc/passwd", "kad_nodes_url = nodes.dat"} {
		s := Defaults()
		if _, err := parseSettings(bad+"\n", &s); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if !d.UPnP {
		t.Fatal("upnp off by default")
	}
	if s := Defaults(); func() error { _, err := parseSettings("upnp = false\n", &s); return err }() != nil || s.UPnP {
		t.Fatal("upnp = false not read")
	}
	for _, bad := range []string{"ip_filter_url = ftp://x/ipfilter.dat", "ip_filter_url = ipfilter.dat", "upnp = sometimes"} {
		s := Defaults()
		if _, err := parseSettings(bad+"\n", &s); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	s := Defaults()
	if s.IPFilterURL != "" {
		t.Fatal("an IP filter list is downloaded by default")
	}
	if _, err := parseSettings("ip_filter_url = https://example.org/ipfilter.zip\n", &s); err != nil || s.IPFilterURL != "https://example.org/ipfilter.zip" {
		t.Fatalf("ip_filter_url: %v %q", err, s.IPFilterURL)
	}
	if _, err := parseSettings("kad_nodes_url =\n", &s); err != nil || s.KadNodesURL != "" {
		t.Fatalf("empty URL: %v %q", err, s.KadNodesURL)
	}
	for _, tc := range []struct {
		v  string
		ok bool
		n  int
	}{{"0", true, 0}, {"32", true, 32}, {"500", true, 500}, {"10", false, 0}, {"-1", false, 0}, {"lots", false, 0}} {
		s := Defaults()
		_, err := parseSettings("download_limit = "+tc.v+"\n", &s)
		if (err == nil) != tc.ok || (tc.ok && s.DownloadLimit != tc.n) {
			t.Errorf("download_limit = %s: %v, %d", tc.v, err, s.DownloadLimit)
		}
	}
	// The default of earlier versions, plain HTTP, is read as HTTPS; any
	// other URL is kept as written.
	if !strings.HasPrefix(DefaultKadNodesURL, "https://") {
		t.Fatalf("default %q", DefaultKadNodesURL)
	}
	if _, err := parseSettings("kad_nodes_url = "+oldKadNodesURL+"\n", &s); err != nil || s.KadNodesURL != DefaultKadNodesURL {
		t.Fatalf("old default: %v %q", err, s.KadNodesURL)
	}
	if _, err := parseSettings("kad_nodes_url = http://example.org/nodes.dat\n", &s); err != nil || s.KadNodesURL != "http://example.org/nodes.dat" {
		t.Fatalf("other URL: %v %q", err, s.KadNodesURL)
	}
}

func TestEnvOverridesFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYMULE_HOME", home)
	conf := "web_ui = false\napi_listen = 127.0.0.1:4711\napi_key = filekey-0123456789\nnick = FromFile\n"
	if err := os.WriteFile(filepath.Join(home, SettingsFile), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(home, SettingsFile))
	t.Setenv("MYMULE_WEB_UI", "true")
	t.Setenv("MYMULE_API_LISTEN", "0.0.0.0:4711")
	t.Setenv("MYMULE_DOWNLOAD_DIR", "media")
	t.Setenv("MYMULE_API_KEY", "") // empty: the file's key stays
	s, err := LoadSettings()
	if err != nil {
		t.Fatal(err)
	}
	// Nor does a key that is empty once its quotes and spaces go.
	for _, v := range []string{`"`, `""`, `" "`, " ", `"  "  `} {
		t.Setenv("MYMULE_API_KEY", v)
		if s2, err := LoadSettings(); err != nil || s2.APIKey != "filekey-0123456789" {
			t.Fatalf("MYMULE_API_KEY=%q: key %q, %v", v, s2.APIKey, err)
		}
	}
	t.Setenv("MYMULE_API_KEY", "")
	if !s.WebUI || s.APIListen != "0.0.0.0:4711" || s.APIKey != "filekey-0123456789" ||
		s.Nick != "FromFile" || s.DownloadDir != filepath.Join(home, "media") {
		t.Fatalf("settings: %+v", s)
	}
	// Like flags, the variables are not written into the file.
	after, _ := os.ReadFile(filepath.Join(home, SettingsFile))
	if !strings.HasPrefix(string(after), string(before)) || strings.Contains(string(after), "0.0.0.0") {
		t.Fatalf("file changed:\n%s", after)
	}

	t.Setenv("MYMULE_PORT", "lots")
	if _, err := LoadSettings(); err == nil || !strings.Contains(err.Error(), "MYMULE_PORT") ||
		strings.Contains(err.Error(), "line 1") {
		t.Fatalf("bad value: %v", err)
	}
	t.Setenv("MYMULE_PORT", "4662\napi_key = injected-0123456789")
	if _, err := LoadSettings(); err == nil {
		t.Fatal("a multi-line value was accepted")
	}
}

// The media server needs its address and token, from the file or the
// environment (containers).
func TestMediaServerSettings(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYMULE_HOME", home)
	os.WriteFile(filepath.Join(home, SettingsFile), []byte("api_key = example-key-0123456789\nmedia_server = plex\n"), 0o644)
	if _, err := LoadSettings(); err == nil {
		t.Fatal("media_server without its address accepted")
	}
	t.Setenv("MYMULE_MEDIA_SERVER_URL", "http://192.0.2.30:32400")
	t.Setenv("MYMULE_MEDIA_SERVER_TOKEN", "example-token")
	if s, err := LoadSettings(); err != nil || s.MediaServer != "plex" || s.MediaServerToken != "example-token" {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestEMuleSecurityOnly(t *testing.T) {
	s := Defaults()
	if s.EMuleSecurityOnly {
		t.Fatal("should be opt-in")
	}
	if _, err := parseSettings("emule_security_only = true", &s); err != nil || !s.EMuleSecurityOnly {
		t.Fatal(s.EMuleSecurityOnly, err)
	}
	if _, err := parseSettings("emule_security_only = invalid", &s); err == nil {
		t.Fatal("accepted invalid setting")
	}
	if err := applyEnv(&s, func(k string) (string, bool) { return "false", k == "MYMULE_EMULE_SECURITY_ONLY" }); err != nil || s.EMuleSecurityOnly {
		t.Fatal(s.EMuleSecurityOnly, err)
	}
}

// After a failed update the version before must read mymule.conf again: what
// the new one added goes, what the user changed meanwhile stays.
func TestUndoAddedSettings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MYMULE_HOME", dir)
	p := filepath.Join(dir, "mymule.conf")
	old := "port = 1234\napi_key = example-key-0123456789\n\n" + addedMark + "\n\nkad = true\n"
	os.WriteFile(p, []byte(old), 0o600)
	if _, err := LoadSettings(); err != nil {
		t.Fatal(err)
	}
	added, _ := os.ReadFile(p)
	if !strings.Contains(string(added), "\ned3k = true") {
		t.Fatal("nothing added")
	}
	os.WriteFile(p, []byte(strings.Replace(string(added), "port = 1234", "port = 4321", 1)), 0o600)
	if err := UndoAddedSettings(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if want := strings.Replace(old, "1234", "4321", 1); string(got) != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if err := UndoAddedSettings(); err != nil {
		t.Fatal("twice:", err)
	}
}

// Once a version has proven to work, a later failed update undoes nothing of
// what the user wrote since.
func TestKeepAddedSettings(t *testing.T) {
	t.Setenv("MYMULE_HOME", t.TempDir())
	p, err := SettingsPath()
	if err != nil {
		t.Fatal(err)
	}
	text := "port = 1234\n\n" + addedMark + "\n\ned3k = false\n"
	os.WriteFile(p, []byte(text), 0o600)
	os.WriteFile(p+beforeSuffix, []byte("port = 1234\n"), 0o600)
	for range 2 {
		if err := KeepAddedSettings(); err != nil {
			t.Fatal(err)
		}
	}
	if err := UndoAddedSettings(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(p); string(got) != text {
		t.Fatalf("%s", got)
	}
}
