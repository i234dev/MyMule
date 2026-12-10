// Command ed3k-peer is the Go side of the ed3k interoperability runs
// (ed3k/interop/README.md, whose CLI and JSON contract it implements):
//
//	ed3k-peer -mode {tls-server|tls-client|quic-server|quic-client} -addr IP:PORT \
//	          -key SEEDFILE [-expect-pub HEX64] -report JSON_PATH
//
// tls-* run the TLS profile of mymule/ed3k/transport (the crypto/tls fork)
// over TCP; quic-* run the transport itself over UDP. A server prints a line
// starting with "listening" once bound, serves one connection and exits; a
// client makes one connection and exits. The report is written on success and
// on failure; the exit status is 0 iff the report says ok.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"mymule/ed3k/identity"
)

// Timings. A server gives up when no client came within acceptTimeout.
// After the handshake a client waits clientLinger for a late abort by the
// server (TLS 1.3: the client finishes before the server judged its key),
// then closes; a server waits up to serverLinger for the client to close.
const (
	acceptTimeout    = 60 * time.Second
	handshakeTimeout = 20 * time.Second
	clientLinger     = 2 * time.Second
	serverLinger     = 5 * time.Second
)

// report is the JSON report of the README. Fields never learned stay "".
type report struct {
	OK             bool     `json:"ok"`
	Error          string   `json:"error"`
	ALPN           string   `json:"alpn"`
	Curve          string   `json:"curve"`
	PeerPub        string   `json:"peer_pub"`
	PeerNodeID     string   `json:"peer_node_id"`
	CertTypeServer string   `json:"cert_type_server"`
	CertTypeClient string   `json:"cert_type_client"`
	Version        string   `json:"version"`
	Role           string   `json:"role"`
	Mode           string   `json:"mode"`
	Inferred       []string `json:"inferred,omitempty"`
}

type options struct {
	mode, role string
	addr       netip.AddrPort
	key        *identity.NodeKey
	expectPub  []byte // nil if not given
	reportPath string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ed3k-peer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	mode := fs.String("mode", "", "tls-server, tls-client, quic-server or quic-client")
	addr := fs.String("addr", "", "IP:PORT to bind (server) or dial (client)")
	keyPath := fs.String("key", "", "file with the 32-byte Ed25519 seed (raw or 64 hex digits)")
	expect := fs.String("expect-pub", "", "peer's Ed25519 public key, 64 hex digits (required for clients)")
	reportPath := fs.String("report", "", "where to write the JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *reportPath == "" {
		fmt.Fprintln(stderr, "ed3k-peer: -report is required and no positional arguments are allowed")
		return 2
	}
	rep := &report{Mode: *mode}
	opts, err := parseOptions(*mode, *addr, *keyPath, *expect, *reportPath)
	if err == nil {
		rep.Role = opts.role
		switch opts.mode {
		case "tls-server":
			err = tlsServer(opts, rep, stdout)
		case "tls-client":
			err = tlsClient(opts, rep)
		case "quic-server":
			err = quicServer(opts, rep, stdout)
		case "quic-client":
			err = quicClient(opts, rep)
		}
	}
	if err != nil {
		rep.OK = false
		rep.Error = err.Error()
	}
	if werr := writeReport(*reportPath, rep); werr != nil {
		fmt.Fprintln(stderr, "ed3k-peer:", werr)
		return 1
	}
	if !rep.OK {
		fmt.Fprintln(stderr, "ed3k-peer: FAIL:", rep.Error)
		return 1
	}
	fmt.Fprintln(stdout, "ok")
	return 0
}

func parseOptions(mode, addr, keyPath, expect, reportPath string) (*options, error) {
	o := &options{mode: mode, reportPath: reportPath}
	switch mode {
	case "tls-server", "quic-server":
		o.role = "server"
	case "tls-client", "quic-client":
		o.role = "client"
	default:
		return nil, fmt.Errorf("unknown -mode %q", mode)
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, fmt.Errorf("-addr must be IP:PORT (no host names): %v", err)
	}
	o.addr = ap
	if o.key, err = loadSeedKey(keyPath); err != nil {
		return nil, err
	}
	if expect != "" {
		if o.expectPub, err = parseHexKey(expect); err != nil {
			return nil, fmt.Errorf("-expect-pub: %v", err)
		}
	} else if o.role == "client" {
		return nil, errors.New("-expect-pub is required for a client")
	}
	return o, nil
}

// maxSeedFile bounds what loadSeedKey reads.
const maxSeedFile = 1024

func loadSeedKey(path string) (*identity.NodeKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("-key: %v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSeedFile+1))
	if err != nil {
		return nil, fmt.Errorf("-key: %v", err)
	}
	defer clear(data)
	seed, err := parseSeed(data)
	if err != nil {
		return nil, fmt.Errorf("-key %s: %v", path, err)
	}
	defer clear(seed)
	return identity.NodeKeyFromSeed(seed)
}

// parseSeed reads the README's seed file format: exactly 32 raw bytes, or 64
// hex digits followed by optional white space.
func parseSeed(data []byte) ([]byte, error) {
	if len(data) == 32 {
		return bytes.Clone(data), nil
	}
	if len(data) > maxSeedFile {
		return nil, errors.New("seed file too large")
	}
	h := bytes.TrimRight(data, " \t\r\n\v\f")
	if len(h) != 64 {
		return nil, errors.New("seed file is neither 32 raw bytes nor 64 hex digits")
	}
	seed := make([]byte, 32)
	if _, err := hex.Decode(seed, h); err != nil {
		return nil, errors.New("seed file: bad hex")
	}
	return seed, nil
}

// parseHexKey parses a 32-byte key given as 64 hex digits (either case).
func parseHexKey(s string) ([]byte, error) {
	if len(s) != 64 {
		return nil, errors.New("need 64 hex digits")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, errors.New("bad hex")
	}
	return b, nil
}

func writeReport(path string, rep *report) error {
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
