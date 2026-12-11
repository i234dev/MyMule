package protocol

import (
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Type is the message number in a frame tag (§5.1).
type Type uint64

// The message numbers of wire version 1.
const (
	TypeHello             Type = 1
	TypeError             Type = 2
	TypeKadRequest        Type = 3
	TypeKadAnswer         Type = 4
	TypeFileRequest       Type = 5
	TypeFileStatus        Type = 6
	TypeBlockRequest      Type = 7
	TypeBlock             Type = 8
	TypeHashRequest       Type = 9
	TypeHashAnswer        Type = 10
	TypePunch             Type = 11
	TypeRelay             Type = 12
	TypeReachTest         Type = 13
	TypeBrowse            Type = 14
	TypeBrowseAnswer      Type = 15
	TypeChat              Type = 16
	TypeSlotOffer         Type = 17
	TypeChatAck           Type = 18
	TypeLiveJoin          Type = 19
	TypeLiveState         Type = 20
	TypeLiveGet           Type = 21
	TypeTopicJoin         Type = 22
	TypeTopicState        Type = 23
	TypeLanQuery          Type = 24
	TypeLanAnswer         Type = 25
	TypeHopCreate         Type = 26
	TypeHopCreated        Type = 27
	TypeHopGate           Type = 29
	TypeHopLookup         Type = 30
	TypeHopLookupAnswer   Type = 31
	TypeHopStream         Type = 32
	TypeHopConnect        Type = 33
	TypeHopJoin           Type = 34
	TypeReceipt           Type = 35
	TypeCreditRelay       Type = 36
	TypeCreditRelayAnswer Type = 37
	TypeBadBlock          Type = 38
	TypeHopOk             Type = 39
	TypeKeyRequest        Type = 40
	TypeKeyAnswer         Type = 41
	TypeRoomJoin          Type = 42
	TypeRoomState         Type = 43
	TypeNameQuery         Type = 44
	TypeNameAnswer        Type = 45
	TypeMarket            Type = 46
	TypeMarketAck         Type = 47
	TypeGwRequest         Type = 64
	TypeGwEvent           Type = 65
	TypeRoomListQuery     Type = 66
	TypeRoomList          Type = 67
	TypeSvcRequest        Type = 68
	TypeSvcEvent          Type = 69
)

var wireTypes = map[protoreflect.FullName]Type{
	"ed3k.v1.Hello":             TypeHello,
	"ed3k.v1.Error":             TypeError,
	"ed3k.v1.KadRequest":        TypeKadRequest,
	"ed3k.v1.KadAnswer":         TypeKadAnswer,
	"ed3k.v1.FileRequest":       TypeFileRequest,
	"ed3k.v1.FileStatus":        TypeFileStatus,
	"ed3k.v1.BlockRequest":      TypeBlockRequest,
	"ed3k.v1.Block":             TypeBlock,
	"ed3k.v1.HashRequest":       TypeHashRequest,
	"ed3k.v1.HashAnswer":        TypeHashAnswer,
	"ed3k.v1.Punch":             TypePunch,
	"ed3k.v1.Relay":             TypeRelay,
	"ed3k.v1.ReachTest":         TypeReachTest,
	"ed3k.v1.Browse":            TypeBrowse,
	"ed3k.v1.BrowseAnswer":      TypeBrowseAnswer,
	"ed3k.v1.Chat":              TypeChat,
	"ed3k.v1.SlotOffer":         TypeSlotOffer,
	"ed3k.v1.ChatAck":           TypeChatAck,
	"ed3k.v1.LiveJoin":          TypeLiveJoin,
	"ed3k.v1.LiveState":         TypeLiveState,
	"ed3k.v1.LiveGet":           TypeLiveGet,
	"ed3k.v1.TopicJoin":         TypeTopicJoin,
	"ed3k.v1.TopicState":        TypeTopicState,
	"ed3k.v1.LanQuery":          TypeLanQuery,
	"ed3k.v1.LanAnswer":         TypeLanAnswer,
	"ed3k.v1.HopCreate":         TypeHopCreate,
	"ed3k.v1.HopCreated":        TypeHopCreated,
	"ed3k.v1.HopGate":           TypeHopGate,
	"ed3k.v1.HopLookup":         TypeHopLookup,
	"ed3k.v1.HopLookupAnswer":   TypeHopLookupAnswer,
	"ed3k.v1.HopStream":         TypeHopStream,
	"ed3k.v1.HopConnect":        TypeHopConnect,
	"ed3k.v1.HopJoin":           TypeHopJoin,
	"ed3k.v1.Receipt":           TypeReceipt,
	"ed3k.v1.CreditRelay":       TypeCreditRelay,
	"ed3k.v1.CreditRelayAnswer": TypeCreditRelayAnswer,
	"ed3k.v1.BadBlock":          TypeBadBlock,
	"ed3k.v1.HopOk":             TypeHopOk,
	"ed3k.v1.KeyRequest":        TypeKeyRequest,
	"ed3k.v1.KeyAnswer":         TypeKeyAnswer,
	"ed3k.v1.RoomJoin":          TypeRoomJoin,
	"ed3k.v1.RoomState":         TypeRoomState,
	"ed3k.v1.NameQuery":         TypeNameQuery,
	"ed3k.v1.NameAnswer":        TypeNameAnswer,
	"ed3k.v1.Market":            TypeMarket,
	"ed3k.v1.MarketAck":         TypeMarketAck,
	"ed3k.v1.GwRequest":         TypeGwRequest,
	"ed3k.v1.GwEvent":           TypeGwEvent,
	"ed3k.v1.RoomListQuery":     TypeRoomListQuery,
	"ed3k.v1.RoomList":          TypeRoomList,
	"ed3k.v1.SvcRequest":        TypeSvcRequest,
	"ed3k.v1.SvcEvent":          TypeSvcEvent,
}

// TypeOf returns the frame type for m, or zero if it is not a top-level wire message.
func TypeOf(m proto.Message) Type {
	if m == nil {
		return 0
	}
	r := m.ProtoReflect()
	if !r.IsValid() {
		return 0
	}
	return wireTypes[r.Descriptor().FullName()]
}
