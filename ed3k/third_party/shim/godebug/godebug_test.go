package godebug

import "testing"

func TestValue(t *testing.T) {
	for _, tc := range []struct{ env, name, want string }{
		{"", "tlsmlkem", ""},
		{"tlsmlkem=0", "tlsmlkem", "0"},
		{"tlsmlkem=0,tlsmlkem=1", "tlsmlkem", "1"}, // last wins, like upstream
		{"x=1,tlssha1=1#0101", "tlssha1", "1"},     // bisect suffix ignored
		{"tlskex=,tlsauth=", "tlskex", ""},
		{",tlsrsakex=1,", "#tlsrsakex", "1"}, // "#" marks undocumented names
		{"tlsmlkemx=0", "tlsmlkem", ""},
	} {
		t.Setenv("GODEBUG", tc.env)
		if got := New(tc.name).Value(); got != tc.want {
			t.Errorf("GODEBUG=%q: %s = %q, want %q", tc.env, tc.name, got, tc.want)
		}
	}
}
