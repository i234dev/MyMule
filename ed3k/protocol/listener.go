package protocol

import (
	"context"
	"net"

	wire "mymule/ed3k/proto"
	"mymule/ed3k/transport"
)

// Listener accepts authenticated peers that finished their Hello exchange.
type Listener struct {
	raw    *transport.Listener
	ctx    context.Context
	cancel context.CancelCauseFunc
	ready  chan *Session
}

// Listen starts accepting connections and exchanging Hello independently for
// each admitted peer. The transport applies its admission budget first.
func Listen(t *transport.Transport, hello *wire.Hello) (*Listener, error) {
	local, err := prepareHello(hello)
	if err != nil {
		return nil, err
	}
	return listen(t, func(net.Addr) (*wire.Hello, error) { return local, nil })
}

// ListenWithHello chooses the local Hello for each authenticated remote
// address. The callback may run concurrently.
func ListenWithHello(t *transport.Transport, hello func(net.Addr) *wire.Hello) (*Listener, error) {
	if hello == nil {
		return Listen(t, nil)
	}
	return listen(t, func(addr net.Addr) (*wire.Hello, error) {
		return prepareHello(hello(addr))
	})
}

func listen(t *transport.Transport, hello func(net.Addr) (*wire.Hello, error)) (*Listener, error) {
	raw, err := t.Listen()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	l := &Listener{raw: raw, ctx: ctx, cancel: cancel, ready: make(chan *Session)}
	go l.accept(hello)
	return l, nil
}

func (l *Listener) accept(hello func(net.Addr) (*wire.Hello, error)) {
	for {
		conn, err := l.raw.Accept(l.ctx)
		if err != nil {
			l.cancel(err)
			return
		}
		go func() {
			local, err := hello(conn.RemoteAddr())
			if err != nil {
				_ = conn.Close(transport.CodeClosed, "")
				return
			}
			session, err := exchangeHello(l.ctx, conn, local, false)
			if err != nil {
				return
			}
			select {
			case l.ready <- session:
			case <-session.Context().Done():
			case <-l.ctx.Done():
				_ = session.Close()
			}
		}()
	}
}

// Accept waits for a peer to complete Hello. Invalid Hello exchanges are
// handled at the connection level and never become sessions.
func (l *Listener) Accept(ctx context.Context) (*Session, error) {
	for {
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-l.ctx.Done():
			return nil, context.Cause(l.ctx)
		case session := <-l.ready:
			if session.Context().Err() == nil {
				return session, nil
			}
		}
	}
}

// Addr returns the address on which the listener accepts connections.
func (l *Listener) Addr() net.Addr { return l.raw.Addr() }

// Close stops accepting connections and closes any session still waiting for
// Accept. Sessions already returned to the caller remain open.
func (l *Listener) Close() error {
	l.cancel(net.ErrClosed)
	return l.raw.Close()
}
