// Shim for internal/godebug (GOROOT-private), as used by the generated copy
// of crypto/tls (tlssha1, tlsmlkem, tlsrsakex, tlskex, tlsauth, ...).
//
// Upstream resolves a setting from the GODEBUG environment variable and, when
// unset there, from the binary's default GODEBUG (derived from the main
// module's go line and //go:debug directives, recorded in the build info as
// DefaultGODEBUG). This shim does the same, re-reading the environment on
// every Value call (upstream updates on os.Setenv), with upstream's rules:
// the last k=v in a list wins, a leading "#" on the name marks an
// undocumented setting, and a "#pattern" suffix on the value (bisect) is
// ignored. IncNonDefault feeds only runtime/metrics counters upstream and is
// a no-op here. The values crypto/tls sees are therefore the same as for the
// standard library in the same binary.
package godebug

import (
	"os"
	"runtime/debug"
	"strings"
	"sync"
)

// A Setting is a single setting in the $GODEBUG environment variable.
type Setting struct {
	name string
}

// New returns a new Setting for the $GODEBUG setting with the given name.
func New(name string) *Setting {
	return &Setting{name: name}
}

// Name returns the name of the setting, without a leading "#".
func (s *Setting) Name() string {
	return strings.TrimPrefix(s.name, "#")
}

// String returns a printable form for the setting: name=value.
func (s *Setting) String() string {
	return s.Name() + "=" + s.Value()
}

// IncNonDefault is a no-op (upstream: runtime/metrics counter only).
func (s *Setting) IncNonDefault() {}

// Value returns the current value of the setting, or "" if unset.
func (s *Setting) Value() string {
	name := s.Name()
	if v, ok := lookup(os.Getenv("GODEBUG"), name); ok {
		return v
	}
	v, _ := lookup(defaultGODEBUG(), name)
	return v
}

var defaultGODEBUG = sync.OnceValue(func() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "DefaultGODEBUG" {
			return s.Value
		}
	}
	return ""
})

// lookup returns the value of the last name=value element of the
// comma-separated list s.
func lookup(s, name string) (string, bool) {
	val, found := "", false
	for _, kv := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k != name {
			continue
		}
		if i := strings.IndexByte(v, '#'); i >= 0 {
			v = v[:i]
		}
		val, found = v, true
	}
	return val, found
}
