package update

import "time"

// Only for the end-to-end test of updating (cmd/mymule), which builds
// MyMule with these set by the linker (go build -ldflags "-X ..."): where
// releases are, the key that signs them and how soon the first check is.
// They cannot be changed in a running MyMule, and are empty in releases.
var (
	testLatestURL    string
	testDownloadBase string
	testPublicKey    string // base64
	testFirstCheck   string // a duration
)

func init() {
	if testPublicKey != "" {
		PublicKey = mustKey(testPublicKey)
	}
}

func latestURL() string {
	if testLatestURL != "" {
		return testLatestURL
	}
	return LatestURL
}

func downloadBase() string {
	if testDownloadBase != "" {
		return testDownloadBase
	}
	return DownloadBase
}

func firstCheck() time.Duration {
	if d, err := time.ParseDuration(testFirstCheck); err == nil && d > 0 {
		return d
	}
	return time.Minute
}
