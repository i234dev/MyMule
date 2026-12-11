package transport

import (
	"context"
	"errors"
	"testing"
	"time"

	quic "mymule/ed3k/third_party/gen/quic"
)

func TestPendingHelloUsesProtocolCloseOnIdle(t *testing.T) {
	for _, pending := range []bool{true, false} {
		name := "completed"
		if pending {
			name = "pending"
		}
		t.Run(name, func(t *testing.T) {
			setHooks(t, func(_ bool, config *quic.Config) {
				config.MaxIdleTimeout = 250 * time.Millisecond
			}, nil, nil)
			ctx := ctxT(t, 5*time.Second)
			server := newNode(t, Config{})
			client := newNode(t, Config{})
			if _, err := client.tr.Dial(ctx, server.addr(), server.key.NodeID()); err != nil {
				t.Fatal(err)
			}
			conn, err := server.ln.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			received := conn.ExpectHello()
			if !pending {
				received()
			}
			select {
			case <-conn.Context().Done():
				err := context.Cause(conn.Context())
				if pending {
					var closeErr *quic.ApplicationError
					if !errors.As(err, &closeErr) || closeErr.ErrorCode != CodeProtocol || closeErr.Remote {
						t.Fatalf("idle while Hello pending: %v", err)
					}
				} else {
					var idleErr *quic.IdleTimeoutError
					if !errors.As(err, &idleErr) {
						t.Fatalf("idle after Hello completed: %v", err)
					}
				}
			case <-ctx.Done():
				t.Fatal("idle transport did not close")
			}
		})
	}
}
