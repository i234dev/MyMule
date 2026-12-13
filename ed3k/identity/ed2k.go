package identity

// ED2KUserHash derives the optional, publicly linkable eD2K identity (§14.2).
// This is never applied to an existing client's identity automatically.
func ED2KUserHash(id [NodeIDSize]byte) [16]byte {
	check := H("ed3k v1 ed2k user hash", id[:12])
	var user [16]byte
	copy(user[:5], id[:5])
	copy(user[6:13], id[5:12])
	user[5], user[13], user[14], user[15] = 14, check[0], 111, check[1]
	return user
}

// ED2KHint recognizes an obfuscation hint, never a proof of peer identity.
func ED2KHint(user [16]byte) ([ObfIDSize]byte, bool) {
	var id [NodeIDSize]byte
	copy(id[:5], user[:5])
	copy(id[5:12], user[6:13])
	if ED2KUserHash(id) != user {
		return [ObfIDSize]byte{}, false
	}
	return ObfID(id), true
}
