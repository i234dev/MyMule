# ed3k test vectors, wire version 1 (excerpt)

Sections of `tests/vectors-v1.md` of the ed3k specification (public domain) used by phases 1
and 2. Supplied by the eMuleQt developer on 2026-12-11, because the file was missing from the
public ed3k-spec repository. The text is reproduced as received.

## Sample inputs (excerpt)

| Name | Value |
|---|---|
| node public key | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` (RFC 8032 test 1) |
| sample file | the 16 ASCII bytes `ed3k test vector` |
| salt | `0102030405060708` |
| network name | the 9 ASCII bytes `ed3k test` |
| second key | `3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c` (RFC 8032 test 2; its seed is `4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb`) |

## Identity (§6.1, §4.3)

```
NodeID = H("ed3k v1 node id", public key)[0..16)  = cf617f4479e97358c9d31741900a90ae
obf_id = NodeID[0..12)                            = cf617f4479e97358c9d31741
```

Node ID of the second key (from other sections): `017da93e9fc9e3079a462d8b461dfc9b`.

## Signed record (§10.7)

A `KEYWORD` record for the sample file under the keyword `sleep`, signed with the sample key
(RFC 8032 test 1; its seed is `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`).

```
body      = 08808cbbd60612460a20453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48fc4a0e9bc3e394
            10101a205468652e4269675f536c65657020283139343629205b31303830705d2e6d6b76      (78 bytes)
kind      = 02 (KEYWORD)
target    = f797b920611f6bebcb89cad846086177                                    (`sleep`, level 0)
signed    = "ed3k v1 record" ‖ kind ‖ target ‖ body                             (109 bytes)
          = 6564336b207631207265636f7264 02 f797b920611f6bebcb89cad846086177 ‖ body
signature = b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b
            7960c6196eec9e53ef5430e4ba978024b30bec48f02861507ce71c8d67b25102
```

### Signatures and forms that are rejected

The same `signed` bytes, 109 of them, under the sample key unless a key is given. For each of
the five signatures the equation `[S]B = R + [k]A` holds, with `k` taken over the bytes as
they are sent, once the check named is skipped: a verifier that skips it accepts. §10.7
rejects every one, and so does `verify_strict` of ed25519-dalek 2.2.0. L is the group order,
p = 2²⁵⁵ − 19.

```
S not below L: the signature above with S + L
  R ‖ S     = b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b
              6634bc76884fb1abc5f1278799915f39b30bec48f02861507ce71c8d67b25112
R of small order: the identity, S = k · a (a = the secret scalar of the sample key)
  R ‖ S     = 0100000000000000000000000000000000000000000000000000000000000000
              a466c59a42f6107cb6af91b61f753b1f0637a80cace2234de45f5254eb8da90d
R not canonical: the identity written as y = 1 + p, S = k · a with k over these bytes
  R ‖ S     = eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
              ef4e5f0ad5f8dcc6e01eceeca12eab1b0621a0be115e2a07239f73b87403a90c
A of small order: the point of order 8, S = 6, R = [S]B; k · A is the identity
  A         = c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
  R ‖ S     = f47e49f9d07ad2c1606b4d94067c41f9777d4ffda709b71da1d88628fce34d85
              0600000000000000000000000000000000000000000000000000000000000000
A not canonical: the point of order 4 (y = 0) written as y = p, S = 4, R = [S]B
  A         = edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
  R ‖ S     = 2f1132ca61ab38dff00f2fea3228f24c6c71d58085b80e47e19515cb27e8d047
              0400000000000000000000000000000000000000000000000000000000000000
```

## Key conversion (§6.4)

```
x_public  = d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e
x_private = 307c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de94f
```

## Obfuscation (§4.3)

```
net_id("ed3k test") = H("ed3k v1 net", name)[0..16) = 19f07e3be153aed603e15b7c7c50ee13

public network, dir 0x00 (to the node that accepted):
  key           = H("ed3k v1 obfs", obf_id ‖ 00 ‖ salt)
                = 015bc0e543423a9ede489325944e161ff19848369026217d2944ecd547e08588
  stream[0..16) = a2fc1a781aeacf37ad1b0d2e1112db08
public network, dir 0x01:
  key           = 044d7656afac36bcaf6015a915045f7c3ce8f1da93d2cde4edfcde8285b62fe2
  stream[0..16) = 483efeb0ed02110f46e2e17ffb58c1ee
test network "ed3k test", dir 0x00:
  key           = H("ed3k v1 obfs", net_id ‖ obf_id ‖ 00 ‖ salt)
                = cf09d12875ae26aa9753d30b2841f2114549a29eb7e82ea736bc60f223c5009a
  stream[0..16) = 465a4533e297e694061ded909b6cc21a
```

A `HANDSHAKE` header `65 33 6b 01 40` (magic, `kp` = kind 1 with `pad_len` 0) masked with
the public-network dir 0x00 stream is `c7 cf 71 79 5a`.

### Whole datagrams

Public network, `obf_id` of the sample node. `plain` is `magic ‖ kp ‖ pad ‖ body` before the
mask; `datagram` is what goes on the wire, the salt first. The QUIC bytes are stand-ins: a first
byte with the long-header bit (`c3`) or without it (`40`), then a counter.

```
HANDSHAKE, dir 0x00, salt 0102030405060708, pad_len 3 (aa bb cc), body 40 bytes
  key      = 015bc0e543423a9ede489325944e161ff19848369026217d2944ecd547e08588
  plain    = 65336b0143aabbccc30102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627
  datagram = 0102030405060708c7cf7179594074fb6e1a0f2d1517dd0fc6ac011ab50118d11530787ba50a25e1c3b67728c5e44ded
             1e3831c44199cce8

FRAGMENT, piece 0 of 2 of that body (its first 15 bytes), msg_id 5c, frag 02,
dir 0x00, salt 1112131415161718, pad_len 2 (dd ee)
  key      = 506b7aec409126d72815e85f19cfcaef22efe41cc2ce719987597b4cff65d647
  plain    = 65336b0182ddee5c02c30102030405060708090a0b0c0d0e
  datagram = 11121314151617187465c88fdaad03a9b0d3143a5d81e2e0c07e666be20cccf3

FRAGMENT, piece 1 of 2 (the other 25 bytes), msg_id 5c, frag 12,
dir 0x00, salt 2122232425262728, pad_len 0
  key      = 450d789930daca47a27dd8307195e287efc7a9ec5cf77305a8f7bcb2a8c675ae
  plain    = 65336b01805c120f101112131415161718191a1b1c1d1e1f2021222324252627
  datagram = 2122232425262728f46df8f16fb1babe6be0094bff77f58100c67e8956f37dc665d51fade09f5560

DATA, dir 0x01, salt 3132333435363738, pad_len 2 (f0 0f), packet of 80 bytes
  key      = 7559c75c7150e28bad66ad0a61adf1d9123006828c6d0fb19936386ba4ad61ce
  plain    = 65336b0102f00f400102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728
             292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f
  datagram = 313233343536373859688f3efab84209604dd4fd78a27e225d9ee2a2a657f09908f07d24c828bba0d4f507ad8a602368
             2e43353f3168ba6744fbaf11f4265723f45897db07a553529bb86c05f5e723404142434445464748494a4b4c4d4e4f

PROBE, dir 0x00, salt 4142434445464748, pad_len 1 (99), nonce a1a2a3a4a5a6a7a8
  key      = e816031163738ff21eb55341389114518e74e1dc849a3a0f3c4e6d51ecc89666
  plain    = 65336b01c199a1a2a3a4a5a6a7a8
  datagram = 414243444546474860859be56816b55f2f5d527512f3
```

The two pieces, put together in the order of `idx`, are the body of the `HANDSHAKE` above. Of
the `DATA` datagram 71 bytes are masked: the 5 of the header, the 2 of the padding and the
first 64 of the packet. Its last 16 bytes are the packet's own (`40` … `4f`).
