package transport

import quic "mymule/ed3k/third_party/gen/quic"

// CloseCode is an ed3k application close code (Protocol.md §4.1), carried in
// a QUIC CONNECTION_CLOSE frame of type 0x1d.
type CloseCode = quic.ApplicationErrorCode

// The close codes of §4.1. A code not in this table reads as CodeProtocol
// (see ReadCloseCode).
const (
	CodeClosed    CloseCode = 0 // CLOSED: normal end, idle, or node shuts down
	CodeNoKey     CloseCode = 1 // NO_KEY: handshake carried no client key
	CodeWrongPeer CloseCode = 2 // WRONG_PEER: peer's node ID not the expected one
	CodeDenied    CloseCode = 3 // DENIED: peer banned or refused by policy
	CodeProtocol  CloseCode = 4 // PROTOCOL: protocol violation (§4.1, §5)
	CodeBusy      CloseCode = 5 // BUSY: out of connections, or address over budget
)

// ReadCloseCode maps a received application close code onto the §4.1 table:
// a code outside it reads as CodeProtocol.
func ReadCloseCode(c CloseCode) CloseCode {
	if c > CodeBusy {
		return CodeProtocol
	}
	return c
}
