package node

import (
	"errors"
	"net"
	"testing"

	"mymule/ed3k/identity"
)

// The tests of the experimental ROUTER role run in every build.
func init() { routerAllowed = true }

// Review K20: Config.Router cannot be enabled by accident in a build that
// is no conforming ROUTER.
func TestRouterNeedsBuildTag(t *testing.T) {
	defer func(old bool) { routerAllowed = old }(routerAllowed)
	routerAllowed = routerBuild
	if routerBuild {
		t.Skip("built with ed3k_router")
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := Start(pc, key, Config{NetworkName: "runtime-test", Router: true}); !errors.Is(err, ErrRouterUnsupported) {
		if n != nil {
			n.Close()
		}
		t.Fatal(err)
	}
}
