package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"mymule/ed3k/identity"
	quic "mymule/ed3k/third_party/gen/quic"
	tls "mymule/ed3k/third_party/gen/tls"
	"mymule/ed3k/transport"
)

// judge fills the report from the state of a completed handshake (values
// read from tls.ConnectionState; cert types as transport.CertTypes reports
// them) and returns the first check that fails (README: "ok").
func judge(rep *report, cs tls.ConnectionState, o *options) error {
	if !cs.HandshakeComplete {
		return errors.New("handshake not complete")
	}
	rep.Version = tls.VersionName(cs.Version)
	rep.ALPN = cs.NegotiatedProtocol
	rep.Curve = cs.CurveID.String()
	st, ct, inferred := transport.CertTypes(cs)
	rep.CertTypeServer, rep.CertTypeClient = st, ct
	if inferred {
		rep.Inferred = []string{"cert_type_server", "cert_type_client"}
	}
	pub, id, err := transport.PeerIdentity(cs)
	if err == nil {
		rep.PeerPub = hex.EncodeToString(pub)
		rep.PeerNodeID = hex.EncodeToString(id[:])
	}
	switch {
	case cs.Version != tls.VersionTLS13:
		return fmt.Errorf("version %s, not TLS 1.3", rep.Version)
	case st != "rpk" || ct != "rpk":
		return fmt.Errorf("certificate types server=%s client=%s, not raw public keys", st, ct)
	case len(cs.PeerCertificates) != 0:
		return errors.New("peer sent an X.509 certificate")
	case err != nil:
		return err
	case o.expectPub != nil && !bytes.Equal(pub, o.expectPub):
		return fmt.Errorf("peer key %s is not the expected one", rep.PeerPub)
	case cs.NegotiatedProtocol != transport.ALPN:
		return fmt.Errorf("ALPN %q, not %q", cs.NegotiatedProtocol, transport.ALPN)
	case cs.CurveID != tls.X25519:
		return fmt.Errorf("group %s, not X25519", rep.Curve)
	}
	return nil
}

// expectedNodeID is the node ID of -expect-pub, for a dialler.
func expectedNodeID(o *options) ([identity.NodeIDSize]byte, error) {
	return identity.NodeID(ed25519.PublicKey(o.expectPub))
}

func announce(stdout io.Writer, a net.Addr) {
	fmt.Fprintf(stdout, "listening %s\n", a)
	if f, ok := stdout.(*os.File); ok {
		f.Sync()
	}
}

// ---- TLS 1.3 over TCP ----

func tlsServer(o *options, rep *report, stdout io.Writer) error {
	ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(o.addr))
	if err != nil {
		return err
	}
	defer ln.Close()
	announce(stdout, ln.Addr())
	ln.SetDeadline(time.Now().Add(acceptTimeout))
	raw, err := ln.AcceptTCP()
	if err != nil {
		return fmt.Errorf("accept: %v", err)
	}
	defer raw.Close()
	conn := tls.Server(raw, transport.ServerTLSConfig(o.key))
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := conn.Handshake(); err != nil {
		return fmt.Errorf("handshake: %v", err)
	}
	if err := judge(rep, conn.ConnectionState(), o); err != nil {
		return err
	}
	// Wait for the client to close; an alert now is a failure.
	if err := waitTLSClose(conn, serverLinger); err != nil {
		return err
	}
	conn.Close()
	rep.OK = true
	return nil
}

func tlsClient(o *options, rep *report) error {
	want, err := expectedNodeID(o)
	if err != nil {
		return fmt.Errorf("-expect-pub: %v", err)
	}
	raw, err := net.DialTimeout("tcp", o.addr.String(), handshakeTimeout)
	if err != nil {
		return err
	}
	defer raw.Close()
	conn := tls.Client(raw, transport.ClientTLSConfig(o.key, want))
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := conn.Handshake(); err != nil {
		return fmt.Errorf("handshake: %v", err)
	}
	if err := judge(rep, conn.ConnectionState(), o); err != nil {
		return err
	}
	// The server judges our key after our Finished: wait for a late alert.
	if err := waitTLSClose(conn, clientLinger); err != nil {
		return err
	}
	conn.Close()
	rep.OK = true
	return nil
}

// waitTLSClose reads until the peer closes or d passes. A clean close
// (close_notify or EOF) or the timeout is fine; an alert or another error
// means the peer aborted after the handshake.
func waitTLSClose(conn *tls.Conn, d time.Duration) error {
	conn.SetDeadline(time.Now().Add(d))
	buf := make([]byte, 512)
	for {
		_, err := conn.Read(buf)
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.Is(err, io.EOF) || (errors.As(err, &ne) && ne.Timeout()) {
			return nil
		}
		return fmt.Errorf("peer aborted after the handshake: %v", err)
	}
}

// ---- QUIC ----

func udpListen(o *options, local bool) (*net.UDPConn, error) {
	if local {
		return net.ListenUDP("udp", net.UDPAddrFromAddrPort(o.addr))
	}
	any := net.IPv4zero
	if o.addr.Addr().Is6() && !o.addr.Addr().Is4In6() {
		any = net.IPv6unspecified
	}
	return net.ListenUDP("udp", &net.UDPAddr{IP: any})
}

func quicServer(o *options, rep *report, stdout io.Writer) error {
	pc, err := udpListen(o, true)
	if err != nil {
		return err
	}
	defer pc.Close()
	rejected := make(chan error, 1)
	tr, err := newPeerTransport(pc, o.key, transport.Config{
		OnRejected: func(_ net.Addr, err error) {
			select {
			case rejected <- err:
			default:
			}
		},
	})
	if err != nil {
		return err
	}
	defer tr.Close()
	ln, err := tr.Listen()
	if err != nil {
		return err
	}
	defer ln.Close()
	announce(stdout, ln.Addr())

	ctx, cancel := context.WithTimeout(context.Background(), acceptTimeout)
	defer cancel()
	accepted := make(chan *transport.Conn, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err == nil {
			accepted <- c
		}
	}()
	var c *transport.Conn
	select {
	case c = <-accepted:
	case err := <-rejected:
		return fmt.Errorf("handshake: %v", err)
	case <-ctx.Done():
		return errors.New("no client came")
	}
	if err := judge(rep, c.TLSState(), o); err != nil {
		code := transport.CodeProtocol
		if o.expectPub != nil && rep.PeerPub != "" && rep.PeerPub != hex.EncodeToString(o.expectPub) {
			code = transport.CodeWrongPeer
		}
		c.Close(code, "")
		return err
	}
	if err := waitQUICClose(c, serverLinger); err != nil {
		return err
	}
	c.Close(transport.CodeClosed, "")
	rep.OK = true
	return nil
}

func quicClient(o *options, rep *report) error {
	want, err := expectedNodeID(o)
	if err != nil {
		return fmt.Errorf("-expect-pub: %v", err)
	}
	pc, err := udpListen(o, false)
	if err != nil {
		return err
	}
	defer pc.Close()
	tr, err := newPeerTransport(pc, o.key, transport.Config{})
	if err != nil {
		return err
	}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	c, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(o.addr), want)
	if err != nil {
		return err
	}
	if err := judge(rep, c.TLSState(), o); err != nil {
		c.Close(transport.CodeProtocol, "")
		return err
	}
	if err := waitQUICClose(c, clientLinger); err != nil {
		return err
	}
	c.Close(transport.CodeClosed, "")
	// Give the CONNECTION_CLOSE a moment to leave before the socket closes.
	time.Sleep(100 * time.Millisecond)
	rep.OK = true
	return nil
}

// waitQUICClose waits up to d for the peer to close. CLOSED or the timeout
// is fine; any other close means the peer aborted after the handshake.
func waitQUICClose(c *transport.Conn, d time.Duration) error {
	select {
	case <-c.Context().Done():
	case <-time.After(d):
		return nil
	}
	err := context.Cause(c.Context())
	var ae *quic.ApplicationError
	if errors.As(err, &ae) && ae.Remote && ae.ErrorCode == transport.CodeClosed {
		return nil
	}
	var it *quic.IdleTimeoutError
	if errors.As(err, &it) {
		return nil
	}
	return fmt.Errorf("peer aborted after the handshake: %v", err)
}
