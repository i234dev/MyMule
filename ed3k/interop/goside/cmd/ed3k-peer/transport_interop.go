//go:build ed3k_interop

package main

import "mymule/ed3k/transport"

var newPeerTransport = transport.NewInteropTransport

const plainPeerTransport = true
