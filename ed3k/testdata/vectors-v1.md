# Test vectors, wire version 1

Every value below was computed with the reference BLAKE3 implementation (the `blake3` crate,
1.8.7: `derive_key` for `H`, keyed XOF for the mask stream, the `hazmat` chaining values for
the tree) and a bitwise CRC32C. An implementation that reproduces them has the derivations of
`Protocol.md` §4.3, §5.3, §6.1, §6.3, §6.4, §7.4, §10.1, §10.7, §12.3, §12.4 and §14.2 right, and those of the
extensions named in the headings. Ed25519 signatures were made with `ed25519-dalek` 2.2.0 and pass its
`verify_strict`, except the five of the section on rejected signatures, which it rejects; X25519 and the key conversion are `curve25519-dalek` 4.1.3, ChaCha20 and
ChaCha20-Poly1305 the `chacha20` 0.9 and `chacha20poly1305` 0.10 crates, SHA-1, SHA-256 and
SHA-512 the `sha1` and `sha2` crates, Argon2id the `argon2` crate 0.5.3 (the two outputs also
with OpenSSL 3.6), UTS 46 the `idna` crate 1.1.0, keccak256 the `sha3` crate 0.10.9, ECDSA on secp256k1 the `k256`
crate 0.13.4 (the credit values also with a second, independent implementation). zstd frames are libzstd 1.5.7 (`zstd-safe` 8.1.0), which also checked every accepted and refused frame of that section. The words of the tokeniser cases were made with the Unicode 16.0.0
tables (`unicodedata` of Python 3.14). Every serialised message below is in the canonical
serialisation of §0 and was read back with `protoc`. Hex is lower case; `‖` is
concatenation; integers in a layout are big-endian (§0).

Random values (salts, padding, nonces, X25519 private values) are fixed here so that the
results can be reproduced. An implementation draws them at random.

The values from the second routing ID on, the edge cases of the tokeniser, the rejected
signatures and forms, the whole datagrams and everything after the first tree are printed by the generator in
[`vectors-gen/`](vectors-gen/) (`tok.py`, then `cargo run --release -- words.txt`). The
sections from the version 2 torrent on, and those after the live segment record, are its
output as it stands. The eD2K hashes (§7.4) are not from the generator; they were checked with a
separate RFC 1320 MD4 in Python.

## Sample inputs

| Name | Value |
|---|---|
| node public key | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` (RFC 8032 test 1) |
| address | `124.31.75.21` |
| sample file | the 16 ASCII bytes `ed3k test vector` |
| set `id` | the 4 ASCII bytes `sid1` |
| issuer key | 32 bytes, byte *i* = `0xa5 XOR i`: `a5a4a7a6a1a0a3a2adacafaea9a8abaab5b4b7b6b1b0b3b2bdbcbfbeb9b8bbba` |
| secret | 32 bytes, byte *i* = `0x37 XOR i`: `37363534333231303f3e3d3c3b3a393827262524232221202f2e2d2c2b2a2928` |
| request value `r` | `1122334455667788` |
| alias `id` | scheme `ed2k` (alias.md §2): a 16-byte hash, byte *i* = `0x5a XOR i`, ‖ the size of the sample file as 8 bytes: `5a5b58595e5f5c5d52535051565754550000000000000010` |
| period | day 20739 (2026-10-13 UTC) as 8 bytes: `0000000000005103` |
| salt | `0102030405060708` |
| network name | the 9 ASCII bytes `ed3k test` |
| second key | `3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c` (RFC 8032 test 2; its seed is `4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb`) |
| X25519 pair `(x, e)` | `77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a`, `8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a` (RFC 7748 §6.1, Alice) |
| X25519 pair `(y, f)` | `5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb`, `de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f` (RFC 7748 §6.1, Bob) |
| nonce (12 bytes) | `000102030405060708090a0b` |
| time | 1791849600 (2026-10-13 00:00 UTC, the start of day 20739) |

The one sample key serves as the node key and as the key of a set, a channel or a topic: `key`
in the preimages below is it. This reuse is for the vectors only: hidden-set.md §1 forbids a node key
as the key of a hidden set.

## Identity (§6.1, §4.3)

```
NodeID = H("ed3k v1 node id", public key)[0..16)  = cf617f4479e97358c9d31741900a90ae
obf_id = NodeID[0..12)                            = cf617f4479e97358c9d31741
```

## Routing ID (§6.3)

`r = NodeID[15] & 7 = 6`. For the sample address:

```
masked    = c0 0f 0b 15                (ip AND 03 0F 3F FF; byte 0 OR r << 5)
CRC32C    = 719c3fe1                   top 21 bits = 0e3387
RoutingID = 719c3f4479e97358c9d31741900a90ae
```

With the same node ID at `21.75.31.124` the third byte differs from the CRC's and from the
node ID's: its top 5 bits come from the CRC (`e9` → `e8`), its low 3 bits from the node ID
(`7f` → `07`).

```
masked    = c1 0b 1f 7c
CRC32C    = 5a3ce9b0                   top 21 bits = 0b479d
RoutingID = 5a3cef4479e97358c9d31741900a90ae
```

The four rows of §6.3 (address, `r`, CRC32C, top 21 bits):

| Address | `r` | masked | CRC32C | top 21 bits |
|---|---|---|---|---|
| 124.31.75.21 | 1 | `20 0f 0b 15` | `5fbfbdb2` | `0bf7f7` |
| 21.75.31.124 | 6 | `c1 0b 1f 7c` | `5a3ce9b0` | `0b479d` |
| 65.23.51.170 | 6 | `c1 07 33 aa` | `a5d4344a` | `14ba86` |
| 2001:db8:1234:5678::1 | 3 | `60 01 05 08 12 34 00 00` | `32b2d72e` | `06565a` |

## Record targets (§10.1)

The sample file's root is `453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48fc4a0e9bc3e394`.

| Kind | Preimage | Target |
|---|---|---|
| `SOURCE`, `NOTE`, `MEMBER` | `root[0..16)` | `453b9482e0d4f14e084be18f10b4b16b` |
| `HEAD` | `H("ed3k v1 set head", key ‖ id)` | `db35cab4ac16050fa47f13fbcc4fe600` |
| `LIVE` | `H("ed3k v1 live", key ‖ id)` | `d6c1deaa5cf816f5f5430d7dd6c0e59a` |
| `PART` | `H("ed3k v1 parts", key ‖ id ‖ issuer key)` | `804fa4f5ecc00a2337fc07d81ac0510c` |
| `GATE` | `H("ed3k v1 gate", NodeID)` | `65c28351371c965dc864a4e0f14ef72d` |
| `SUB` | `H("ed3k v1 topic", 01 ‖ key ‖ id)` (type 1) | `f48c084b69dab97e1a4beaa74d48bb1f` |
| `ALIAS` | `H("ed3k v1 alias", 04 ‖ "ed2k" ‖ alias id)` | `9f8d46b06d714c56e4648bf6aa932c32` |
| `PROXY` | `H("ed3k v1 proxy", "example.com")` | `5237c9f9b9485e7fe17dbc339f4841fe` |
| `SVC` | `H("ed3k v1 service", "jsonrpc/eth@1" ‖ 07)` (shard = sample node ID[0] mod 8 = `07`; not the `r` of §6.3) | `cc298f6b2818804d98128a444f76785c` |
| `HIDDEN` base | `H("ed3k v1 hidden head", key)[0..16)` | `08299d3a4b291d676e0ecd0d39db534a` |
| `HIDDEN` | `H("ed3k v1 hidden head target", base(16) ‖ period(8))` | `3566278da07fab366afdbc5f4d76265c` |

`FRIEND`, open link (friend.md §2 and §4):

```
k      = H("ed3k v1 friend", secret ‖ key)            = 4ca05ced9e1dc7091e0b2677e874d201c4d1fb3dac1934ebe8fef2f80b5e69da
k_rec  = H("ed3k v1 friend record", k)                = 2bcb004f2be3afb67b17062739acc35606912f4bc2eef1a2337dd3ea99ad16ce
target = H("ed3k v1 friend target", k ‖ period)[0..16) = 7974cd2b5ffa64e851517666b7a460ec
```

`FRIEND` request (friend.md §3), `r` as its 8 raw bytes:

```
H("ed3k v1 friend request target", key ‖ r ‖ period)[0..16) = 482ed5f410de42fb81f27a6ceb39c827
```

## Keyword targets (§10.1)

`H("ed3k v1 keyword", 00 ‖ word)[0..16)`, level 0, for the words of the examples in §10.1:

| Word | Target |
|---|---|
| `the` | `ebac9c8ff16567f5ea601eb083446933` |
| `big` | `4f39e4225918bc8b814d4a22f5b293ac` |
| `sleep` | `f797b920611f6bebcb89cad846086177` |
| `1946` | `44ea18a56cdfdd6ea2cd49ecc0ace001` |
| `1080p` | `3f2df8c6648f2a1c8ba36b380a91d5c1` |
| `ça` | `d5f217031899040bcd0304b1c67536b2` |
| `va` | `5ce5a7ac339dee564ffbc48b031bfc35` |
| `été` | `aa5038d6eb60080247c35b751a004695` |
| `strasse` | `6fbd6277e369c70ebb8f1ed7f00c02af` |
| `final` | `7c1c05bfcc0e8de2e77021cf8408423e` |
| `tokyo` | `fa5db173fc4ae2f9bf101849de1f8ed9` |
| `story` | `4fb0dea3e88250d48db1ab4145d6009d` |
| `東京` | `988b051341ac734878ffb07e7c97c1d9` |
| `京物` | `c5ad4b45ff9cc3d17e09986f98e6711a` |
| `物語` | `bbcb1d1e2730b4a844019e9d9d67e705` |

### Edge cases of the tokeniser

`<U+…>` stands for that code point.

| Name | Words | Keywords | What it shows |
|---|---|---|---|
| `Avi.Love.avi` | `avi` `love` | `love` | the word of the extension is no keyword, wherever it occurs |
| `AC/DC` | `ac` `dc` | `ac` `dc` | no `.`, so no extension; keywords of 2 bytes |
| `a.b` | `a` `b` | none | words of 1 byte |
| `notes.` | `notes` | `notes` | nothing after the last `.`: no extension |
| `archive.tar.backup123` | `archive` `tar` `backup123` | all three | 9 code points after the last `.`: no extension |
| `co<U+00AD>op.TXT` | `coop` `txt` | `coop` | a code point of category Cf is removed |
| `e<U+0301>te<U+0301> à la carte` | `été` `à` `la` `carte` | all four | NFKC composes; `à` is 2 bytes and a keyword |
| `ＦＵＬＬ<U+3000>Ｗｉｄｔｈ` | `full` `width` | both | NFKC of the full-width forms |
| `İstanbul` | `i<U+0307>stanbul` | that word | full case folding of U+0130; the mark stays in the word |
| `x² ½` | `x2` `1` `2` | `x2` | NFKC makes `½` into `1`, U+2044, `2`; U+2044 separates |
| `don't` | `don` `t` | `don` | |
| `abc東京物def.mkv` | `abc` `東京` `京物` `def` `mkv` | `abc` `東京` `京物` `def` | an unspaced run inside a word |
| `x東y` | `x` `東` `y` | `東` | a run of 1 |
| `ｶﾞｰﾄﾞ` (U+FF76 U+FF9E U+FF70 U+FF84 U+FF9E) | `ガー` `ード` | both | NFKC gives U+30AC U+30FC U+30C9 |
| `映画.日本語` | `映画` `日本` `本語` | `映画` | the pairs of an unspaced extension are no keywords |
| `ab.x日本` | `ab` `x` `日本` | `ab` | the extension `x日本` gives a word and a pair; neither is a keyword |
| `น้ำ` (U+0E19 U+0E49 U+0E33) | U+0E19 U+0E49, U+0E49 U+0E4D, U+0E4D U+0E32 | all three | NFKC splits U+0E33 into U+0E4D U+0E32; a pair may begin with a mark |
| `song.m<U+200D>p3` | `song` `mp3` | `song` | Step 1 strips `Cf` (U+200D) before Step 4 extracts extension `mp3` |

Targets of the keywords above that the first table does not have:

| Keyword | UTF-8 | Target |
|---|---|---|
| `love` | `6c6f7665` | `941e0056ab2573fb531870cd5030f4a6` |
| `ac` | `6163` | `e9440af0a794dce72ecbb72d520fe685` |
| `dc` | `6463` | `e94991eaabb37d934b0279a77a6708f7` |
| `notes` | `6e6f746573` | `cf5757ddcc76ae0dd9d3de7d489f5b3d` |
| `archive` | `61726368697665` | `f01af38391144eda688455db29fab626` |
| `tar` | `746172` | `92bfac102106e33584b03feebe2e7d75` |
| `backup123` | `6261636b7570313233` | `3a43e6811853b730f36173cda25e0142` |
| `coop` | `636f6f70` | `2b4e85e3303a56834fb0381eb9e6a990` |
| `à` | `c3a0` | `cea931f9a697dde28c881129ad1edcae` |
| `la` | `6c61` | `0123a91f34f98c78ae22df2db0b3e2a5` |
| `carte` | `6361727465` | `7c495f05e9a35ea309897967321bc95b` |
| `full` | `66756c6c` | `d6a2b7096c83f17c45b06cb67eea8f04` |
| `width` | `7769647468` | `23fa46598f82bec3ff3c816f45b26cac` |
| `i<U+0307>stanbul` | `69cc877374616e62756c` | `e3ee3b59a82510462b54b9831ed8fdc4` |
| `x2` | `7832` | `f69557aa1f9e282cd7d2a2376e77b967` |
| `don` | `646f6e` | `57280ed7fa13c24471dc97654e527482` |
| `abc` | `616263` | `6f18af9272b3006e77704c60012c3e95` |
| `def` | `646566` | `2c6d713c8a3654d8390de95b4e833821` |
| `東` | `e69db1` | `a278d22aab3582777ae987fd45329504` |
| `ガー` | `e382ace383bc` | `e032996bbf74f08c39b8f940a356e148` |
| `ード` | `e383bce38389` | `8bcf978742dbf241af20edb47b71fc0d` |
| `映画` | `e698a0e794bb` | `bf766cfad784a465d50b9f8b947200e9` |
| `ab` | `6162` | `93c14af517fc93a1f297b673dbfcdf02` |
| U+0E19 U+0E49 | `e0b899e0b989` | `a0be856da3f5177812406bec4c03e87a` |
| U+0E49 U+0E4D | `e0b989e0b98d` | `e101155a875aba1c1123760f7c8b0f9f` |
| U+0E4D U+0E32 | `e0b98de0b8b2` | `ca09fb4602c9a001b290474ccb41deac` |
| `song` | `736f6e67` | `54131643138c0268b4bfb1e72bbab2dc` |

## Signed record (§10.7)

A `KEYWORD` record for the sample file under the keyword `sleep`, signed with the sample key
(RFC 8032 test 1; its seed is `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`).
Ed25519 signatures are deterministic, so the signature is reproducible.

```
Record    = { expires = 1791936000, file = { root, size = 16, name = "The.Big_Sleep (1946) [1080p].mkv" } }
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

A verifier that skips the check in question computes the same `k` and the same point on each
side; it is the rule of §10.7 alone that rejects. The `Signed` forms below carry the valid
signature; the `body` is the 78 bytes above, written as `0a4e ‖ body`.

```
valid               Signed{ body, sigs = [ { alg = 1, sig } ] }
  after the body    = 1a4408011240b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b7960c6196eec9e53ef54
                    30e4ba978024b30bec48f02861507ce71c8d67b25102
alg = 0             Signed{ body, sigs = [ { sig } ] }: invalid, `alg` 0
  after the body    = 1a421240b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b7960c6196eec9e53ef5430e4
                    ba978024b30bec48f02861507ce71c8d67b25102
two Ed25519         Signed{ body, sigs = [ { alg = 1, sig }, { alg = 1, sig } ] }: invalid, one per algorithm
  after the body    = 1a4408011240b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b7960c6196eec9e53ef54
                    30e4ba978024b30bec48f02861507ce71c8d67b251021a4408011240b1c5bcac6211b9e588444546096a6b4a817476d8
                    103a32084162df8641ce5f8b7960c6196eec9e53ef5430e4ba978024b30bec48f02861507ce71c8d67b25102
key out of range    Signed{ body, key = 1, sigs = [ { alg = 1, sig } ] } in a KadAnswer with one key: dropped
  after the body    = 10011a4408011240b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b7960c6196eec9e53
                    ef5430e4ba978024b30bec48f02861507ce71c8d67b25102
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

## eD2K hash (§7.4)

Files of zero bytes:

| Size | eD2K hash |
|---|---|
| 0 | `31d6cfe0d16ae931b73c59d7e0c089c0` (MD4 of the empty input) |
| 9,727,999 | `ac44b93fc9aff773ab0005c911f8396f` (one part: MD4 of the file) |
| 9,728,000 | `fc21d9af828f92a8df64beac3357425d` (MD4 of the part hash ‖ `MD4("")`) |
| 19,456,000 | `114b21c63a74b6ca922291a11177dd5c` (two parts ‖ `MD4("")`) |

## Derived eD2K user hash (§14.2)

```
(c0, c1) = H("ed3k v1 ed2k user hash", NodeID[0..12))[0..2) = (c1, 2e)
user hash = cf617f4479 0e e97358c9d31741 c1 6f 2e
          = cf617f44790ee97358c9d31741c16f2e        byte 5 = 14, byte 14 = 111
```

## Hash tree and proof (§12.4)

File: 5 blocks of 256 KiB (1,310,720 bytes), byte *i* = `(i / 256) mod 251`.

```
root       = 103f4e723c6f36531b9d0be6e48c8c9187dfd7a6f98917a9ca878b43bc52859b
block 0 cv = 55fa1e24fe29ec733b4284907b56f6edbd29953e05ddeda395c1884a29c4f629
block 1 cv = c2327d70dd6e9a16c8051575c71c3adae1af7d9b0736f4c570dcaffe1f843217
block 2 cv = c72ee4be107d937ea63c084d0096fc27e88db20f1227969b81d5e78df4e26106
block 3 cv = 4fdce0b1b798a557dc132967756a01110658514a0318049cf95a782e67723c5b
block 4 cv = ef30e2d4dcfd7ba4a87bd65cb623dec592128ef71fe9f249c8e6c9d9fa362454
```

A block's chaining value is computed with the chunk counter of its first chunk in the whole
file (block *b* starts at chunk 256 *b*), not from 0.

`HashRequest{first = 1, count = 3}` is answered with `cvs` = block 1, 2, 3 and

```
proof = block 0 cv        level 0: a(0) = 1 is odd, left sibling
      ‖ block 4 cv        level 2: b(2) = 0 is even and node(2, 1) exists; it is block 4 carried up
```

Level 1 contributes nothing: a(1) = 0, b(1) = 1. The receiver rebuilds
`parent(parent(b0, b1), parent(b2, b3))`, then `parent_root(that, b4)` = root.

### Other sizes

The same byte pattern. Blocks 0 to 4 have the chaining values above wherever they are full
blocks of the file; `node(k, j)` is the node of §12.4.

**n = 1**, 100,000 bytes. No hash exchange; the root is the hash of the file:

```
root = f3eadfdb1a885faeaf4de1e409a3bc50ad12c2f6f9264014b208d4ed87233318
```

**n = 2, last block of 1 byte**, 262,145 bytes:

```
root       = fad1c29152879b677f8ca0b2f7cae5a934bc0ebfb5ee642095723f09e5caa752
block 1 cv = 008be304b1866b26902531c83fedb08abe9562846894bdabd10b65dc1e7d4092
```

`HashRequest{first = 0, count = 1}` has `proof` = block 1 cv; `{first = 1, count = 1}` has
`proof` = block 0 cv. The root is `parent_root(b0, b1)`.

**n = 6, last block of 1,000 bytes**, 1,311,720 bytes:

```
root       = 366dcda67caf63f9543a3f491264b7d5940cffbda5cae4545e3c8b60b4e1f07c
block 5 cv = 3deff90b9cee8a4d628340dfef60012d2eb4b3612151f7d669d414b26e75ed03
node(1, 0) = b995408e0a6ca938a3edc97104bed5fe6ad5874b7258c60c1b528cbd156f9b46      parent(b0, b1)
node(1, 1) = cda2d0b3b269d459ef7ab19fd910369ade8c6069619d9d37c34e75ff5e549c3b      parent(b2, b3)
node(1, 2) = 0dc1265adedc6f1edb4ecc06a4573c4f22fc823eb4e86c863d356532907275cc      parent(b4, b5); carried up as node(2, 1)
node(2, 0) = 4fc7bcf5a5e19a22ea31568aedf995deb92e6958fccbbe9a321a5bab2ab3229c      parent(node(1, 0), node(1, 1))
```

| Request | `proof` |
|---|---|
| `first = 4, count = 1` | block 5 cv ‖ node(2, 0). Level 1 gives nothing: b(1) = 2 is even, but node(1, 3) does not exist |
| `first = 5, count = 1` | block 4 cv ‖ node(2, 0) |
| `first = 2, count = 2` | node(1, 0) ‖ node(2, 1). Level 0 gives nothing |

**n = 7**, 1,835,008 bytes, all blocks full:

```
root       = 9d4d65ac18d289c0d8e9ef167f9b617c597e4b5ecf33c8694c66eb18ff716850
block 5 cv = a9f6c52110a54d213b4b3d27f5cb4c1b505ebcfbaa1ee76a1bdf30dc471131b4
block 6 cv = 7baa8a204d9b5e9dbfe9126412dce614161d2e2f177d421f9864d33243aebbd6      carried up as node(1, 3)
node(1, 2) = 355174190d08ecb96bc7fc429f2cea030a7a5b317916fa22edf322e1a2026726      parent(b4, b5)
node(2, 1) = f8115cfd612632625f36304c774e3f6721b1bca575fe9db87595bbdd88122598      parent(node(1, 2), b6)
```

`node(1, 0)`, `node(1, 1)` and `node(2, 0)` are those of n = 6. Block 5 is full here and has
another value than the short block 5 there.

| Request | `proof` |
|---|---|
| `first = 6, count = 1` | node(1, 2) ‖ node(2, 0). Level 0 gives nothing: block 7 does not exist |
| `first = 5, count = 1` | block 4 cv ‖ block 6 cv ‖ node(2, 0) |
| `first = 0, count = 7` | empty |

## Key conversion (§6.4)

The sample key and its seed, converted for X25519:

```
x_public  = d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e
x_private = 307c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de94f
X25519(x, x_public) = X25519(x_private, e)
          = 90f395580ca33f3c54390ac1d7210220b6a336de2c47a61ac90ff56e6be11f18
```

## Hop keys (hops.md §2.3)

The owner's pair is `(x, e)`, the hop's pair is `(y, f)`, and the hop's node key is the sample
key.

```
ss1        = 90f395580ca33f3c54390ac1d7210220b6a336de2c47a61ac90ff56e6be11f18      the value of §6.4 above
ss2        = 4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742
k          = H("ed3k v1 hop", ss1 ‖ ss2 ‖ e ‖ f ‖ node key)
           = 9903bea8a1e5f2dfc053bf0fd268d18ed9b2b222c28a8f884c659ac77ea09620
k_out      = 8426c27cc34b7c52cdaa8e8a710d0948c2684f0dd662b6788a609dffe96a0680
k_in       = 098de99f8d9fc72089113d45daabf5c5f61fb1d35f6fad9ebc46bccdf5c687ac
```

Directional cell keys (`k_h ‖ k_f ‖ k_s = H("ed3k v1 hop cell", k_dir)`, 96 bytes):

```
k_out:
  k_h = b6ccb2eb5e4c244df55c8cd6fb04e5d9bcfeea83c216dd50d321718efc1ba4d4
  k_f = 1c7f04590a17b04d5947b4c177c0518e4c07e97b53c9cb08cd35f6ccba9b2423
  k_s = 12e168691d2ee0b429df525e1dd2763f1c159fa7745f5ae5295a9a0ad842b9b2
k_in:
  k_h = a0138211bc246e3fc9a49896d15fd639ea079aae857bb050a8e4aae290d4c8d8
  k_f = 215cd886b39de784043e3179256d62b8dc612a3b3a646e73b377cbbb81bb7c79
  k_s = 0d006a5d832c8554134692799888cd1d08fc5c989a09a767ae4bf7f0f647878e
```

Build keys and one slot (hops.md §2.2, §2.3). The record sits in slot `1` (`aad = 01`), says
`end` = 1, `time` = 1791849600 (`6acd7480`), no `next`, no relays; the hop is the sample node.

```
kr ‖ ka ‖ kb = H("ed3k v1 hop build", ss1 ‖ e ‖ node key), 96 bytes
kr    = 6d5fcf561c00e429a0be36a0ba0f40df00d17b19cf1e21644ed4d9c6cc2f56c2
ka    = 50d6849b46616d78561729b5ee72c1d70cc2726375bef4a17f32ad82945d1897
kb    = 58af10ad87f5fb186c4bab381f0d1f63b3f8fee9bb20a62eb0af517af5ed9007
body  = 01 ‖ 000000006acd7480 ‖ 183 zero bytes      (192 bytes)
record = node ID ‖ e ‖ seal(kr, body, 01)      (256 bytes)
      = cf617f4479e97358c9d31741900a90ae8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
        20995f84b86124d98d190ca460459654d862bb92df496c7c1ed66fe4b7c69254e41d4d0d03a8336bbec3703cb7ed0ead
        42e6a200182c701eb030001764634f618f27786309bae53022acebd21ac393bf247fad9cc3f6842a8bfe8bc338d4a733
        5ff7e863fe6f2356a35e425bd51bac664ecde89b4086904bf9c76f02661079b45c85753812bd3dfc3175ebb588272bfd
        a3c185fd1202f1b19114f9272366dbac9d882085073f21b920f890c63210cfcf47b0c54a4d4137c1483ff9c200d0d952
        0a3b15d22da654402b5331adce99cef5
answer = 48 random bytes (here zero) ‖ seal(ka, 00 ‖ f ‖ 159 zero bytes, 01)      (256 bytes)
      = 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
        a97240ce3578c785d362563a0b3ad0d468fc9d68f0142087d9712e94e3890bfca1892cdaf5579a60537280f27910b52f
        5337677efd0946db2862394e5eee7377b477aef9d30627a0a1d36942b14efe1286c2eb1d9ef5294b0931960cb996b51f
        16de971de56b5dc5843b480ccbc6847b4597dff73af52676e126c9a71f9d47b07305c7d428832634676338071acbc965
        ee42e16aeaee94996ce69f6df04fea9c427793ead55cdfefb9ff20faf11d5d49993c5e880f618cb31ccb9ff5a86fd1d0
        b31a459cb7788fd981bf7954c3b4f54f
```

First 16 bytes of the forward (`00000000`) and backward (`00000001`) build layers (ChaCha20 under
`kb`, counter 0):

```
forward  slot 0 (nonce 000000000000000000000000) = 617cc5ceb043ff6ec9857d6f372a0dae
backward slot 0 (nonce 000000010000000000000000) = e544cb615762f231079dd39b906970a8
forward  slot 2 (nonce 000000000000000000000002) = 9a54f1077c693421e5948d6cf0f55671
backward slot 2 (nonce 000000010000000000000002) = 63975400e4625cccae56f831a23cf09f
```

Chained 1,024-byte wide-block cells (hops.md §2.3). Stream 0 under `k_out`: cell 0 carries an empty
`HopGate` request frame (`3a 00`, `len = 2`) with initial `chain = 0x00³²`, producing `chain ← S₀`;
cell 1 carries `"hi"` (`68 69`, `len = 2`) under `chain = S₀`. Stream 5 under `k_in`: cell 0 carries
`"ed3k"` (`65 64 33 6b`, `len = 4`) with initial `chain = 0x00³²`:

```
k_out, stream 0, seq 0 (data = 3a00, chain = 00…00):
  S₀           = 4d2e5bcd4d38aa53b160a8e43ca44dd1070ea2acbea9e25df72f626f9db377d5
  C[0..32)     = 3e530da878638009ea5e1e67223d91b9097f85efbc62b3853a02248475e6e2a9
  C[32..64)    = 67064d3c632eaa076d5fc1837af91359da4f43e3cc6b97f609fc1125ea370947
  C[992..1024) = 6140bb59539a549d7f2f6119914c1a22f61fe49cb13da3fa17d4e0ab242a3c75
  BLAKE3(C)    = ea2bfb3bb73b3cbf8d439c3a13ef5dde1b6dca9abd4b6581ffd47299628436b2

k_out, stream 0, seq 1 (data = 6869, chain = S₀):
  S₁           = 68e7556224b056494cdeb19945635ecb6e7843709e0c6ad805d94a37e09efb5a
  C[0..32)     = 70e8094e1a504876cc7c0fadd2663b2d0b8055d493a1d30cb387e63d85c74a69
  BLAKE3(C)    = 00abe7ef70327d2277df7f40cdc38a99324d05dae78e8c0377f9ba2309950503

k_in, stream 5, seq 0 (data = 6564336b, chain = 00…00):
  S₀           = ec54c912048dce1fe2e3c95e404c4e480a76cf604f72008bac10c8e453e36966
  C[0..32)     = 7d6342dcff0c95c7486558c1663fa9ff88f3ac1b117cf9b3a9ee6eb5f5256993
  BLAKE3(C)    = fdd01c2c04920ae5157eb8a35f811777631b3de7264bc29a0c09444da081035b
```

## Hop session (hops.md §3.2 and §3.3)

A opens. It has the second key and the pair `(x, e)` as `(a, e_A)`; B has the sample key and
the pair `(y, f)` as `(b, e_B)`. Neither hides, so the keys are their node keys. `seal` has
the nonce `000000000000000000000000`.

```
ss              = X25519(x, f) = 4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742      ss2 of the hop keys above
k_b ‖ k_a ‖ k_s = H("ed3k v1 hop session", ss ‖ e ‖ f), 96 bytes
k_b             = d6f158d1eafe7c1f3e50a75c8c5092cd714679bfa1c3c3016a52145eeb73a3be
k_a             = 0a6e616eb111d1ad12d140ba6b258f417414bc5d556dbb1b7dc58d1a02751157
k_s             = c4b3546c6d4e751d674e029f18a76a34ec437b13406b7c0f180b4147f664060c
sid             = H("ed3k v1 hop session id", k_s)[0..16) = 6be352aebdbad146e0354822aded8424
signed by B     = "ed3k v1 hop session sig" ‖ 02 ‖ e ‖ f      (88 bytes)
sig_B           = 2e5cecbcd748e44eb99004a15dee0b52b78dd4357bb1140c78093f9a595ec484
                  3b72b3554ee0ee3e7f8036f9986d3447fd1aeb714514271bcf0654d0ba46580d
signed by A     = "ed3k v1 hop session sig" ‖ 01 ‖ e ‖ f ‖ sample key      (120 bytes)
sig_A           = 609128a8d7ab1c57aba36f37f98a364c7a4d13091b882ce0651c972aff354c69
                  6e284d9818722e047bb00a9cf6a16efe14eb74c582c16eb9da20f536a3487509
```

The three messages that open the first stream:

```
A → B  = 01 ‖ e      (33 bytes)
B → A  = f ‖ seal(k_b, sample key ‖ sig_B)      (144 bytes)
       = de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4fa255d8ba50da95c2f23f61a093e496df
         c38249df165804c72e9b82c5ad50829d4b6ebf2d2fdac1b46e468cfbeda87ba54b1f786fbab5a1272554dd9846642243
         4e02515a68df4ec71cf6d9a80fbbf2146de6fd2aa4ec052c4e299368129e6ae1fb5b0f124090ddc58ca9a746c6445f7e
A → B  = seal(k_a, second key ‖ sig_A)      (112 bytes)
       = 266172ae77ae9a2197d2f915f0e8f6333773cea67eaee0d4760d91b0fb790de65fefdfb35d486aa03dd79ff962833cc0
         686d048ff96a65b47833f11ac349c6e229c842b07790b0013b470c3729a591a62fc2d59e91340fdbdbf421aee9cd3b90
         5752de6241349d54fea5ba64decc4b65
```

The first stream has the number 0. A sends one record with the plaintext `ed3k` and then ends
its direction:

```
key(0, 00) = H("ed3k v1 hop session stream", k_s ‖ 0000000000000000 ‖ 00)
           = b52308a85d7729bf8e1ca487a35dee6df411d662c70d48c67d865e3f9b3a2b79
key(0, 01) = H("ed3k v1 hop session stream", k_s ‖ 0000000000000000 ‖ 01)
           = faef2f7bc78d9aed7864747c889b1a3a9e818fc30e5a7314c87e1eb8062208b1
record 0   = len ‖ ChaCha20-Poly1305(key(0, 00), nonce 000000000000000000000000, "ed3k")
           = 0014e8914ea1cc541c33b0f04ad0be43851c3e03c0bb      (22 bytes)
record 1   = len ‖ ChaCha20-Poly1305(key(0, 00), nonce 000000000000000000000001, empty)
           = 001066a8412fcf6e7cb3d585d7d1129af45f      (18 bytes, the end of A's direction)
```

A further stream that A opens with the number 2 starts with

```
02 ‖ sid ‖ 0000000000000002 = 026be352aebdbad146e0354822aded84240000000000000002      (25 bytes)
```

## Manifest and signatures (file-set.md §1 and §2.4, multi-author-set.md §1)

```
FileSet = { title = "vectors", files = [ { root, size = 16, name = "sample.txt" } ], id = "sid1", seq = 1 }
body    = 0a07766563746f72731a300a20453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48fc4a0e9bc3e39410101a
          0a73616d706c652e7478743204736964313801      (67 bytes)
```

**One author.** Signed with the sample key over `"ed3k v1 set manifest" ‖ body`:

```
signature = 5d4e80e6e2b206a768a4eaee864adf527c0ae9d62714887fb5f5f42c8a5023d6
            bb0573fa82234a740e739c80d4a43ebc26fb774101f69c50ad72067031d0ee0f
file      = "ed3kset" ‖ 01 ‖ SetFile{ body, key, sigs }      (181 bytes)
          = 6564336b736574010a430a07766563746f72731a300a20453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48
            fc4a0e9bc3e39410101a0a73616d706c652e74787432047369643138011220d75a980182b10ab7d54bfed3c964073a0e
            e172f3daa62325af021a68f707511a1a44080112405d4e80e6e2b206a768a4eaee864adf527c0ae9d62714887fb5f5f4
            2c8a5023d6bb0573fa82234a740e739c80d4a43ebc26fb774101f69c50ad72067031d0ee0f
root      = 75bda0e39c1bc81d7b13381e17606ce7f793a06d2469248e9f5ad3f0a5d2ee3d
```

**Grant.** Owner = the sample key; signers = the sample key (index 0) and the second key
(index 1):

```
Grant     = { id = "sid1", number = 1, keys = [sample key, second key], required = 2 }
          = 0a047369643110011a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1a203d4017c3
            e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c2002      (78 bytes)
signature = by the sample key, over "ed3k v1 set grant" ‖ Grant
          = 97479f5ed38efb3beddd796db271a70578d9ef9dbb4ba7844afec30b407983f8
            7d8a68dc8cec622e3db2409d9cfb18abd80ae7de66be93db7923c5c2e5548e0c
```

**Cosignatures of the manifest**, each over `"ed3k v1 set cosig" ‖ key(32) ‖ Grant.number(8) ‖ body`:

```
signer 0  = 5b18c4c8af9b4000e0202e8c418a530024aa826664e891ee1086a2974ca0e587
            823a6730a790b4d3f554e70f15729dd4db5c11cc2cce3815b8bc4e3fa9b5c109
signer 1  = 945e83085225ebabf48e12ef8d2b9f678efdc8a3746e6d697657bef8e8f7ee67
            ae0cbd542fd34dd2d6564ab391a715d69bd6addca55583147fe12d2a06a5570d
file      = "ed3kset" ‖ 01 ‖ SetFile{ body, key, grant, cosigs }      (444 bytes)
          = 6564336b736574010a430a07766563746f72731a300a20453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48
            fc4a0e9bc3e39410101a0a73616d706c652e74787432047369643138011220d75a980182b10ab7d54bfed3c964073a0e
            e172f3daa62325af021a68f707511a22b8010a4e0a047369643110011a20d75a980182b10ab7d54bfed3c964073a0ee1
            72f3daa62325af021a68f707511a1a203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
            20021220d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1a440801124097479f5ed38e
            fb3beddd796db271a70578d9ef9dbb4ba7844afec30b407983f87d8a68dc8cec622e3db2409d9cfb18abd80ae7de66be
            93db7923c5c2e5548e0c2a461244080112405b18c4c8af9b4000e0202e8c418a530024aa826664e891ee1086a2974ca0
            e587823a6730a790b4d3f554e70f15729dd4db5c11cc2cce3815b8bc4e3fa9b5c1092a480801124408011240945e8308
            5225ebabf48e12ef8d2b9f678efdc8a3746e6d697657bef8e8f7ee67ae0cbd542fd34dd2d6564ab391a715d69bd6addc
            a55583147fe12d2a06a5570d
root      = a80531673365774930793ff75c00db1c6d63db429100c74f81a8ee4a962312fa
```

`signer` = 0 is the default value and is left out of the first `CoSig`.

**Joint head** (`multi-author-set.md` §1.3) for that manifest:

```
Head      = { id = "sid1", seq = 1, root = the root above, size = 444 }
          = 0a047369643110011a20a80531673365774930793ff75c00db1c6d63db429100c74f81a8ee4a962312fa20bc03      (45 bytes)
target    = db35cab4ac16050fa47f13fbcc4fe600                     (`HEAD`, above)
signed    = "ed3k v1 joint head" ‖ target ‖ Grant.number(8) ‖ Head      (87 bytes)
          = 6564336b207631206a6f696e742068656164db35cab4ac16050fa47f13fbcc4fe60000000000000000010a0473696431
            10011a20a80531673365774930793ff75c00db1c6d63db429100c74f81a8ee4a962312fa20bc03
signer 0  = ea212f46078aaa85ff739ba5c103c46792fead1d0711d2e161e67525bad3755e
            70ca121de7b7bcd5b801eb59d9ab6fcaaeb2e7d0fd68bedebfd2d26dbd3b6b01
signer 1  = 320c99101c980817915256b1a4213aff11cfaa1cb02bf8f65af8d3b7c3fe3613
            ac2787b77d0f947bbcb092bc0f81d006b170a0557c84168a970b9e2ca92f6001
```

## Canonical manifest of a torrent (torrent.md §2)

A version 1 torrent of two files: `a.txt`, the sample file, and `sub/b.bin`, the 5 ASCII bytes
`hello`. Its name is `ed3k vec`, its piece length 16,384, so it has one piece.

```
pieces    = SHA-1(sample file ‖ "hello") = 6baaebb2aa53d8167df0b11aa619a984d604d89b
info      = d5:filesld6:lengthi16e4:pathl5:a.txteed6:lengthi5e4:pathl3:sub5:b.bineee
            4:name8:ed3k vec12:piece lengthi16384e6:pieces20:<pieces>e      (142 bytes)
btih      = SHA-1(info)  = c83efbfc519022f307890901503501749e6164a5
info root = BLAKE3(info) = ee7d5ae5dc7e83b8d7c1288b9c7b8ec9c3dd54d1ac9f61afe053b4d37cca1517
root of `b.bin`          = ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f

FileSet   = { title = "ed3k vec", dirs = ["sub"],
              files = [ { root, size = 16, name = "a.txt" }, { root, size = 5, name = "b.bin", dir = 1 } ],
              torrent = { btih, info = info root, info_size = 142 } }
file      = "ed3kset" ‖ 01 ‖ SetFile{ body }      (179 bytes)
          = 6564336b736574010aa8010a086564336b2076656312037375621a2b0a20453b9482e0d4f14e084be18f10b4b16b0f61
            bfa2ffae0f6e48fc4a0e9bc3e39410101a05612e7478741a2d0a20ea8f163db38682925e4491c5e58d4bb3506ef8c14e
            b78a86e908c5624a67200f10051a05622e62696e20014a3b0a14c83efbfc519022f307890901503501749e6164a51a20
            ee7d5ae5dc7e83b8d7c1288b9c7b8ec9c3dd54d1ac9f61afe053b4d37cca1517208e01
root      = df88bce194ec658e1b8272c3badd2dd0e7d3bfff452b1a41022e2dc61756bea3
```

### Version 2 and hybrid

The same name and piece length, with three files: `a.txt` (the sample file), `empty` (no
bytes) and `sub/b.bin` (`hello`). A file of one block has the SHA-256 of its bytes as its
`pieces root`.

```
pieces root of a.txt = 0886c695dae60df00b3f7fea5c42c2622359996e666a3ea16dac09c4a448b9af
pieces root of b.bin = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
file tree = d5:a.txtd0:d6:lengthi16e11:pieces root32:<root of a.txt>ee
            5:emptyd0:d6:lengthi0eee
            3:subd5:b.bind0:d6:lengthi5e11:pieces root32:<root of b.bin>eeee      (180 bytes)
root of `empty` = af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262      (BLAKE3 of the empty input)
```

**Version 2:**

```
info      = d9:file tree<file tree>12:meta versioni2e4:name8:ed3k vec12:piece lengthi16384ee      (249 bytes)
btmh      = SHA-256(info) = 3d4ab798dfbcec5f58d27288da7146c916cb2f519a2e8ce2a8a5106b7d284ff4
info root = BLAKE3(info)  = 56ad98ea5369bb6b9d65915fdf6a2c4b0741425ddd2b6e43bfc0eb0042662cbe
FileSet   = { title = "ed3k vec", dirs = ["sub"],
              files = [ { root, size = 16, name = "a.txt" }, { root, name = "empty" }, { root, size = 5, name = "b.bin", dir = 1 } ],
              torrent = { btmh, info = info root, info_size = 249 } }
file      = "ed3kset" ‖ 01 ‖ SetFile{ body }      (234 bytes)
          = 6564336b736574010adf010a086564336b2076656312037375621a2b0a20453b9482e0d4f14e084be18f10b4b16b0f61
            bfa2ffae0f6e48fc4a0e9bc3e39410101a05612e7478741a290a20af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9ad
            c112b7cc9a93cae41f32621a05656d7074791a2d0a20ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908
            c5624a67200f10051a05622e62696e20014a4712203d4ab798dfbcec5f58d27288da7146c916cb2f519a2e8ce2a8a510
            6b7d284ff41a2056ad98ea5369bb6b9d65915fdf6a2c4b0741425ddd2b6e43bfc0eb0042662cbe20f901
root      = 8b43b66fde37c05d035e5a18fccf8c61aa2bd642ce57f76ef220e2fbc56b5b8b
```

**Hybrid.** The version 1 list has a padding file after `a.txt`, so that the next file starts
a piece. It is no member. The two pieces are `a.txt` ‖ 16,368 zero bytes, and `hello`.

```
pieces    = 30955fe0c6691fb99c41a7757708f73f12480367
            aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d
info      = d9:file tree<file tree>
            5:filesl d6:lengthi16e4:pathl5:a.txtee
                     d4:attr1:p6:lengthi16368e4:pathl4:.pad5:16368ee
                     d6:lengthi0e4:pathl5:emptyee
                     d6:lengthi5e4:pathl3:sub5:b.binee e
            12:meta versioni2e4:name8:ed3k vec12:piece lengthi16384e6:pieces40:<pieces>e      (446 bytes; shown with spaces and line breaks that the dictionary does not have)
btih      = SHA-1(info)   = 891e05c57896f770335e33948a508027b1523dd5
btmh      = SHA-256(info) = 4dd6ef3a18cc15b7987a9af960cc8eba7d4a0a1a66eac41dc6aa96985cd28256
info root = BLAKE3(info)  = 376c50bd8a69de439dcc8a0be9b55d9c556b9cdc34ce8ae14e52eb1c6fe98deb
FileSet   = as for version 2, with torrent = { btih, btmh, info = info root, info_size = 446 }
file      = "ed3kset" ‖ 01 ‖ SetFile{ body }      (256 bytes)
          = 6564336b736574010af5010a086564336b2076656312037375621a2b0a20453b9482e0d4f14e084be18f10b4b16b0f61
            bfa2ffae0f6e48fc4a0e9bc3e39410101a05612e7478741a290a20af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9ad
            c112b7cc9a93cae41f32621a05656d7074791a2d0a20ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908
            c5624a67200f10051a05622e62696e20014a5d0a14891e05c57896f770335e33948a508027b1523dd512204dd6ef3a18
            cc15b7987a9af960cc8eba7d4a0a1a66eac41dc6aa96985cd282561a20376c50bd8a69de439dcc8a0be9b55d9c556b9c
            dc34ce8ae14e52eb1c6fe98deb20be03
root      = c7fdd17e8a7066ab72ee3feb85b093b55979c51766c2a3fe01569b7665b0c100
```

`size` = 0 is the default value and is left out of the member `empty`.

## Hidden set (hidden-set.md §2 and §3)

Secret and key are the samples.

```
k      = H("ed3k v1 hidden set", secret ‖ key) = 75b6d42747dffa6ae895ac559d3d26c370f22232a47fce582dcffebbe0c347b3
k_head = H("ed3k v1 hidden set head", k)       = 2875f8fc31f3563b982468ef40edcf12e42f88e4d2192ccda94e74eb58fc7ad4
k_data = H("ed3k v1 hidden set data", k)       = 697f5c6d1a00f8b6b41ea8d1a5796c509fc4124e5d7690fcb0e890b0e9251639
```

A sealed head. The root and size of the sample file stand in for those of a sealed manifest:

```
Head      = { id = "sid1", seq = 1, root, size = 16 }
          = 0a047369643110011a20453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48fc4a0e9bc3e3942010      (44 bytes)
nonce     = H("ed3k v1 hidden head nonce", k_head ‖ Head)[0..12) = b81b93758f089f47e99ae423
data      = nonce ‖ ChaCha20(k_head, nonce, Head)      (56 bytes)
          = b81b93758f089f47e99ae423ecda105d0268efe788885c6d2cffd65f54435648df77ac45a168e87e5d641e021cd5e5d3
            22373dfff756c292
Record    = { expires = 1791936000, sealed = { seq = 1, data } }
body      = 08808cbbd6063a3c08011238b81b93758f089f47e99ae423ecda105d0268efe788885c6d2cffd65f54435648df77ac45
            a168e87e5d641e021cd5e5d322373dfff756c292      (68 bytes)
signed    = "ed3k v1 record" ‖ 08 (HIDDEN) ‖ base ‖ body      (99 bytes; base = 08299d3a4b291d676e0ecd0d39db534a, above)
signature = fb249f4f0b79d42d17b83e2700ca1c6bf86a8c50e7a4406575e933520ec68beb
            164e76ae78fb6448adc00697a01c162796f00e72877c197e88f06aa789f6ff0a
```

## Friend records (friend.md §1, §3 and §4)

**Friend pair** (§1). The sample key and the second key are friends. `ss` is the one of the
Kad datagrams below, from the two keys converted as in §6.4; `period` is the sample period.

```
ss     = X25519(x_private of one key, x_public of the other)
       = 5166f24a6918368e2af831a4affadd97af0ac326bdf143596c045967cc00230e

the sample key publishes, the second key reads:
k      = H("ed3k v1 friend pair", ss ‖ sample key ‖ second key)
       = 041bf93e4d30d38e1822a32758952c5e2e2b35407b8669026f921fe79fb2f919
k_rec  = H("ed3k v1 friend record", k)                = af463f1cf603f96ec36077c354f69af5fc17f4e093c0b655155d51bf5f9fef3e
target = H("ed3k v1 friend target", k ‖ period)[0..16) = 735cbdd394801aaef437da8b1bbe52e5

the second key publishes, the sample key reads:
k      = H("ed3k v1 friend pair", ss ‖ second key ‖ sample key)
       = d1a8dafa28cb4651a8a30ad1a82b60efc7b486873a07f5d935fe5c41886acfbc
k_rec  = H("ed3k v1 friend record", k)                = 9e816bbc054e07e3a439b51f2f46fee2bbb64c864ba8b6482c62909ca523b924
target = H("ed3k v1 friend target", k ‖ period)[0..16) = 6f25eb0112ae1a9fde17b1f0d7c07458
```

**Record of the open link** (`k_rec` above), sealed with the sample nonce:

```
FriendRecord = { peer = { ep4 = 124.31.75.21 port 4672 }, issued = 1791849600 }
             = 0a0812067c1f4b1512401080e9b5d606      (16 bytes)
plain        = 0010 ‖ FriendRecord ‖ 338 zero bytes      (356 bytes)
sealed       = nonce ‖ ChaCha20-Poly1305(k_rec, nonce, plain)      (384 bytes)
             = 000102030405060708090a0b871a3a4e82fa95e1e469cbf9b46c5912d30dd649fee2d157e3c093d629304ef36e48a60b
               1d93407d536587f8f802acb188edfcb31a9135f0cbf8af9840e2786522bf2543cfd55fe5aba95e4e10a2411e390aca76
               a114f03e27c8811cb87eec14b8f2fbfb4a9fed34e0dd69bdb9f80dbbb4c02f7212af54406e7c06e5b48de36853c3bc15
               6dc1e46af90b3a7e8fb2a3952f0e92a5c02c28c04f332bd73db5c11764deadfc0c80b49ec32b8aa9e289f2967b3f5429
               87114a6cfcccce10faac034a4d34f7df66b71e00e289c75d2efb3f4be0dfc76a61108b3cea32285d068e85245cfbe9ad
               92f47ade24a80f18f9cd88f637e3668303841c1659e06408c784ba6bb93fc6a55c06f52cc7de33b7f35c164f191f0194
               1472d5026e92b48272be94d974ba5f1161e868a4897f6ea03f7544a84fd3f9592c4609e14fff029dd49f3f86baddcfba
               1de305cbf5d27e7e6fe6b73278d73a522e09df26a49bd78d4636e1cf94ebed84c51e0ac00cac3f2954e3aaef98e76409
```

**Request.** The asked node has the sample key and `r` of the samples (its target is above).
The asking node has the second key and uses `(x, e)` as the pair of this one record.

```
signed        = "ed3k v1 friend request signature" ‖ sample key ‖ 000000006acd7480 ‖ "hi from the vectors"      (91 bytes)
signature     = e15f08a0a1116de5040934920cae86927a949a0c9aa052ebfb639a5b6eb1c094
                b5aaf9b7e7b287e03383743b4cf7740f4d358ad0e4f097ceadf68c981f3ade07
FriendRequest = { key = second key, text = "hi from the vectors", issued = 1791849600, sigs }
              = 0a203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c121368692066726f6d2074686520
                766563746f72731880e9b5d606224408011240e15f08a0a1116de5040934920cae86927a949a0c9aa052ebfb639a5b6e
                b1c094b5aaf9b7e7b287e03383743b4cf7740f4d358ad0e4f097ceadf68c981f3ade07      (131 bytes)
k_req         = H("ed3k v1 friend request", X25519(x, x_public of §6.4 above) ‖ e ‖ sample key)
              = 3c2abfb18086184dc37e4c5802f970fa60ef33a037883f24a92c05c70e830cc6
plain         = 0083 ‖ FriendRequest ‖ 191 zero bytes      (324 bytes)
sealed        = e ‖ nonce ‖ ChaCha20-Poly1305(k_req, nonce, plain)      (384 bytes)
              = 8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a000102030405060708090a0b6610ec50
                f344819096b87628a0a3671c885f8b0d0efae459ebaa7ebebf5b6a360f8d1f2d1ebc091a16e1e57f8cac474fbc9c0a01
                1b66802f0c5b56f983586a850647779a6528dfc34d38914474f068954cb3922ff631301b0b333cdc7b1db2028d99efd8
                931e23c30bcad3d9bcc386f5b7e21696c0d9d38691b6a4715f49b5be1a0c21736ac87d96e2c9a253bc4293d8cf29b459
                bc4d08e44a49ae0516e2aaf0cf603887f2b6962f57e05c6271a687c84a2648b53740e37d3c529d7ffe4358f242440bb3
                6d154b551c9a5b946a5aa5ad4f4936bbff5f3270769d48baa02784057ba42e25ced8d337669797e4f67ef9e2e939ae53
                9c08362b31b71ae278de7a06803dae2b4293716e029eb793eb7cdbcf35a5f690fef3dcdcd1f94bd632ccdc2bb60b528f
                2fac1cb5f8231056fec85697732037a91a3dc73ee2dcc6164d983b953419045d2ebb8d91ddd2fbd3fb0a34a1b14f23da
```

## LAN announce (lan-discovery.md §1)

```
LanAnnounce = { id = NodeID, port = 4672 } = 0a10cf617f4479e97358c9d31741900a90ae10c024
plain       = 65336c01 ‖ LanAnnounce      (25 bytes)

public network, salt 0102030405060708:
  key       = H("ed3k v1 lan", salt)
            = 634ccde6786e6587bb378e19e50028d7a36d717d8ec1793bd5592a48a18a5801
  datagram  = 01020304050607080725bca2b354e2cb47d2aff768760f257c6873d61c8902e22d
test network "ed3k test":
  key       = H("ed3k v1 lan", net_id ‖ salt)
            = c6acd147e1aee83928b01737128af785ceb6501161554d73b4c44aecb05d4d6f
  datagram  = 0102030405060708dc1004d30ddabf7ca75c7628929f113b6b89bd8ca4dc1d7e14
```

## Live segment record (live.md §2.2)

The channel has the sample key and the `id` `sid1`; `stream` is the `LIVE` target above.

```
LiveSegment = { start = 1791849600, seq = 7, root, size = 16, ms = 4000 }
body        = 0880e9b5d60610071a20453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48fc4a0e9bc3e394201028a01f      (47 bytes)
signed      = "ed3k v1 live segment" ‖ d6c1deaa5cf816f5f5430d7dd6c0e59a ‖ body      (83 bytes)
signature   = 7061b642997bc4e26f71b1b4af9f3c06d0012b3da81134ee5f7c8cf6c001344e
              a984ebded051fd914d3575ad927402c04d300c4cda29e81f0ec5fb0c1c983207
```

## Node list (bootstrap.md §2)

```
net_tag("ed3k test") = H("ed3k v1 nodes net", net_id)[0..16) = 81f17b149485f8a972430b537f981072

NodeList  = { created = 1791849600, nodes4 = sample node at 124.31.75.21 port 4672, net_tag }
          = 0880e9b5d6061216cf617f4479e97358c9d31741900a90ae7c1f4b1512402a1081f17b149485f8a972430b537f981072
            (48 bytes)
signed    = "ed3k v1 nodes" ‖ NodeList      (61 bytes)
signature = 2016f812ea867cc7933f6eabd71524a720f1a4e0ad9729d69306037c6296ed7d
            1007dc5f79e8948738d80a796c6aec19904b0d10a5670c277ae310d64722910b
file      = "ed3knod" ‖ 01 ‖ NodeFile{ body, key, sigs }      (162 bytes)
          = 6564336b6e6f64010a300880e9b5d6061216cf617f4479e97358c9d31741900a90ae7c1f4b1512402a1081f17b149485
            f8a972430b537f9810721220d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1a440801
            12402016f812ea867cc7933f6eabd71524a720f1a4e0ad9729d69306037c6296ed7d1007dc5f79e8948738d80a796c6a
            ec19904b0d10a5670c277ae310d64722910b
```

## Kad datagrams (kad-datagram.md §2 and §3; discarded, reference only)

The responder has the sample key. The requester has the second key and sends from
`21.75.31.124`, port 4672. `txid` is `0a0b0c0d`. All four datagrams are masked with the
responder's `obf_id`, in the public network.

```
second key, converted (§6.4): x_public  = 25c704c594b88afc00a76b69d1ed2b984d7e22550f3ed0802d04fbcd07d38d47
                              x_private = 68bd9ed75882d52815a97585caf4790a7f6c6b3b7f821c5e259a24b02e502e51
ss            = 5166f24a6918368e2af831a4affadd97af0ac326bdf143596c045967cc00230e
k_req ‖ k_ans = H("ed3k v1 kad dgram", ss ‖ second key ‖ sample key), 64 bytes
k_req         = aaa0820b1803ae1b58914452430685dbe933211ed53b80e2cd5f0357c0f3d633
k_ans         = e0b1517900a7ab7095e291500406a11c0c6d6423e02c851e50559f4ee3ee8907

secret_e      = 32 bytes, byte i = 0xc3 XOR i
cookie        = BLAKE3_keyed(secret_e, 154b1f7c ‖ 1240)[0..8) = 437575e0ef5186ac

INIT, dir 0x00, salt 5152535455565758, pad_len 52 (pad byte i = i)      (70 bytes)
  datagram    = 51525354555657584351db368cc4a2c478f438c0f9e6688fe0ae800ffbbb146af8606e468871fe8a5d249403185edaed
                9463432dcc178607cbcf1f97256675b067cc50abf271

CHALLENGE, dir 0x01, salt 6162636465666768, pad_len 0, payload = cookie ‖ sample key      (58 bytes)
  datagram    = 61626364656667685b1b8ee037947c8e49201a1697834a9b88dd1795c4ca53e2f7d05b461aaa76a77622735ad9ed221b
                4adf8a893c8bd8b3b1b0

REQUEST, dir 0x00, salt 7172737475767778, pad_len 0
  KadRequest  = { target = root[0..16) of the sample file, want = 1 } = 0a10453b9482e0d4f14e084be18f10b4b16b1001
  plaintext   = nf 00 ‖ tag 06 ‖ KadRequest      (22 bytes)
  nonce       = 71727374757677780a0b0c0d
  aad         = 32 ‖ txid ‖ second key ‖ cookie      (45 bytes)
  sealed      = 4ab4fb803855f673e873e03a8c57489d9f61bd494902eb32a5a9ae0128e76176d6c24090ad4e
  payload     = second key ‖ cookie ‖ sealed      (78 bytes)
  req_hash    = H("ed3k v1 kad req", 32 ‖ txid ‖ payload)[0..8) = 4616e05bbe6f7f1b
  datagram    = 717273747576777834e58cd25b51d00b984cb4f70f3bd6a38868e780018bc0221d89bfc5bf5c719816a60c7b2a986c28
                9f9edafff279289eefbaeef3dc218f671d10cc4060ed2380ee31da6669e8ca20bb68dc790435037082037790464d2f5d

ANSWER, dir 0x01, salt 8182838485868788, pad_len 0
  KadAnswer   = { nodes4 = node ID of the second key ‖ 65.23.51.170 port 4672, responsible = true }
              = 0a16017da93e9fc9e3079a462d8b461dfc9b411733aa12401801
  plaintext   = nf 01 ‖ tag 08 ‖ KadAnswer      (28 bytes)
  nonce       = 81828384858687880a0b0c0d
  aad         = 33 ‖ txid ‖ req_hash      (13 bytes)
  sealed      = 016ddf8db465ccb0fa584dcad8f0b8d2bc668b7d372abf6c2b65c96a4e65582421902b741024c948c1ca4779
  datagram    = 8182838485868788678444984e63c893590fafd126f868b901fc951534744cb84905a3c01b60b5879e469b77a0ef1e91
                b2020e975b5bc19d0d9d9297c1fb

ANSWER (with key puzzle, nf bit 6), dir 0x01, salt 9192939495969798, pad_len 0
  plaintext   = nf 41 ‖ puzzle (000002b30000000000000532) ‖ tag 08 ‖ KadAnswer      (40 bytes)
  nonce       = 91929394959697980a0b0c0d
  aad         = 33 ‖ txid ‖ req_hash      (13 bytes)
  sealed      = 8a39f045c07b35124c3d365738cae08ea46bb13bb2bcaeb86f8ac7ba0a61e767a7924e5a812ad313f99f38b3f101b0df
                249db7602fc0fcac
  datagram    = 9192939495969798f10e6ff326a7d4e4a941f726573655b2234a315b6c13e15da4a8ec1db040b83ec3930148608ffb4d
                48eccf8e775111870e78b72c6f0475e436e350ea2a2fcaaf39cd
```

## Key puzzle (key-puzzle.md §2 and §3)

The sample key at `124.31.75.21`, on day 20739: epoch 691.

```
password = public key ‖ 04 ‖ 7c1f4b000000 ‖ 000002b3 ‖ nonce      (51 bytes)
salt     = "ed3k v1 puzzle", t = 1, m = 65536 KiB, p = 1, 32 bytes out, Argon2id version 0x13

nonce 0000000000000000: out = 425043cad580924beee55026a2eb93e523793e0bb2fe42e1c8c8594784e62e75      1 zero bits, not valid
nonce 0000000000000532: out = 00056d47e5ab341a93ebbb37ec1295f29ba9743b574de52b9bbf666d66c1adc3      13 zero bits, valid
Hello.puzzle = 000002b30000000000000532
```

The second nonce is the lowest one, counted as a big-endian number from 0, that gives 13 zero
bits.

## Usenet post (usenet.md §1 to §3)

A post of two files. The articles of `sample.txt` (the sample file, 16 bytes) have the message
IDs `p1.sample@vectors.invalid` and `p2.sample@vectors.invalid`, parts 1 and 2; the one
article of the second file (the 5 ASCII bytes `hello`) has `p1.hello@vectors.invalid`. Its yEnc
header gives the name as the bytes `68 e9 6c 6c 6f 2e 62 69 6e`, which are not UTF-8: they are
read as ISO 8859-1 and written as `héllo.bin` (`68 c3 a9 6c 6c 6f 2e 62 69 6e`).

```
file id of sample.txt = H("ed3k v1 nzb file", m₁ ‖ 00 ‖ m₂ ‖ 00) = 44a6f4e05a5e79d302673c02ac19fa6f20cfd2a13e20c9665ce003bcd5eb7b57
file id of héllo.bin  = H("ed3k v1 nzb file", m₁ ‖ 00)          = 2785bbf8e4b6d424e24346e1323454861a266b4a0dc592c56d5d86104c915604
order of the files    = héllo.bin, then sample.txt
post id               = H("ed3k v1 nzb", f₁ ‖ f₂) = 7c37dc64de7b1233ac765c68f55322a6ee24a4840abf80ebe5d338c0343e1608

article list = "ed3knzb" ‖ 01 ‖ ArticleList      (120 bytes)
             = 6564336b6e7a62010a280a0a68c3a96c6c6f2e62696e10051a1870312e68656c6c6f40766563746f72732e696e76616c
               69640a440a0a73616d706c652e74787410101a1970312e73616d706c6540766563746f72732e696e76616c69641a1970
               322e73616d706c6540766563746f72732e696e76616c6964
its root     = 31da26308dda2e12cdda54a45a7ad347374d378d78c9287465862e31d9a13e45

manifest     = "ed3kset" ‖ 01 ‖ SetFile{ body }, FileSet = { files, usenet = { id, list, list_size } }      (183 bytes)
             = 6564336b736574010aac011a300a20ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f10
               051a0a68c3a96c6c6f2e62696e1a300a20453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48fc4a0e9bc3e3
               9410101a0a73616d706c652e74787452460a207c37dc64de7b1233ac765c68f55322a6ee24a4840abf80ebe5d338c034
               3e1608122031da26308dda2e12cdda54a45a7ad347374d378d78c9287465862e31d9a13e451878
its root     = 3184070839b8235c2812381efd8564172321bf1c4e5621cfdc6232056f55f3e9
```

A `=ypart` glued onto the `=ybegin` line (§2). Both lines give the same values:

```
=ybegin part=2 total=2 line=128 size=16 name=sample.txt=ypart begin=9 end=16
=ybegin part=2 total=2 line=128 size=16 name=sample.txt =ypart begin=9 end=16

name = sample.txt     (73 61 6d 70 6c 65 2e 74 78 74; the space before =ypart is trailing whitespace)
size = 16
part = begin 9, end 16: 8 bytes at offset 8
```

## Hoster links (hoster.md §4)

| Link | `canonical` | `id` = H("ed3k v1 url", canonical) |
|---|---|---|
| `http://example.com` | `example.com/` | `5bb3c229423d62708c114b8b86b0c1936764a01050874ecb08e3f0f9c25b539d` |
| `https://example.com/?#` | `example.com/` | `5bb3c229423d62708c114b8b86b0c1936764a01050874ecb08e3f0f9c25b539d` |
| `HTTPS://User:p@ss@WWW.Example.COM:8443/a/../B%7e%2f?x=1#Frag` | `example.com/a/../B~%2F?x=1#Frag` | `05ea36eb68d685c3e292aee998b004dc37406a96251f193d9a6b7852ba115c5b` |
| `https://www.www.example.com:/` | `example.com/` | `5bb3c229423d62708c114b8b86b0c1936764a01050874ecb08e3f0f9c25b539d` |
| `http://www.www/` | `www/` | `a02d447a438ab4d8e6ee578157519eb452641e483339dfdde739152cb7ee31f7` |
| `https://example.com/100%25/%2541/%41?a+b=c d` | `example.com/100%25/%2541/A?a+b=c%20d` | `7faedf95933a273bb4481ba8ab1978f5f2bdf335fb75ff82410f398fd0ab5666` |
| `https://example.com/a b"<é>{}` | `example.com/a%20b%22%3C%C3%A9%3E%7B%7D` | `56ba782066df690f981146df5ab7b1f570ee59d17f78073d02901ac17e9b3ad5` |
| `https://example.com/p?a?b#c#d` | `example.com/p?a?b#c#d` | `f768e00638f5e9ab284b27efa08df2e221cb1ea926709164d1c6740a6070a0a9` |
| `https://faß.example./ü` | `xn--fa-hia.example/%C3%BC` | `8915e93cea7c04e931ef1f321308683c3a83bd483f4c31e0f982eec9fc94d4fb` |
| `https://Bücher.example/` | `xn--bcher-kva.example/` | `1f4ffbec2e2f0bdd5555cb002f4bab3bfdb986eb1b41bfeb8d92d09d52204a44` |
| `https://r3---sn-abc.example/v` | `r3---sn-abc.example/v` | `1ee608141372b3c4b99d1bb253f7c293e36d92a08cc493646245d77992d8261a` |
| `http://[2001:DB8:0:0:0:0:0:1]:8080/x` | `[2001:db8::1]/x` | `a17275fd2613b162fca61e73e5a79af9e91c7edada0fcf3b803232e0c69576b4` |
| `http://[::ffff:1.2.3.4]/` | `[::ffff:102:304]/` | `9b69ad5dfc5324b0c121cf5f910a5022cd44dbe365fde85299464e59ae79e4a3` |
| `http://[2001:db8:0:1:0:0:0:1]/` | `[2001:db8:0:1::1]/` | `62fb2b3bc95354f92ea0bdeab756172a03df7b37313fc8f16bb98a393654750d` |
| `http://192.168.1.1:8080/f` | `192.168.1.1/f` | `23f497b76e378d5bfaf967ba330c3561e35f76ce5d821d256e78b5cb707ed256` |
| `http://192.168.01.1/` | invalid | none |
| `http://192.168.1/` | invalid | none |
| `http://0x7f.0.0.1/` | invalid | none |
| `http://example.com/%zz` | invalid | none |
| `http://example.com/50%` | invalid | none |
| `http://ex%61mple.com/` | invalid | none |
| `http://[fe80::1%25eth0]/` | invalid | none |
| `http:///path` | invalid | none |
| `ftp://example.com/f` | invalid | none |
| `http://exa_mple.com/` | invalid | none |

## Hash body (http-source.md §3.1)

Files of the byte pattern of the tree section. `BLAKE3(body)` is the plain hash of the body
and serves as a check here; the protocol does not use it.

| Size | Blocks | Body | Length | Root of the file | BLAKE3(body) |
|---|---|---|---|---|---|
| 262145 | 2 | block 0 cv ‖ block 1 cv | 64 | `fad1c29152879b677f8ca0b2f7cae5a934bc0ebfb5ee642095723f09e5caa752` | `a9133b11a9b7501080c9f103f468746ad37fafd2aafef59247e8626b2ae2b2bb` |
| 525288 | 3 | node(1, 0) ‖ node(1, 1) ‖ block 0 to 2 cv; node(1, 1) is block 2 cv, carried up | 160 | `96a14a72c5e25de2dc3e81186f0d1d62791351491f41477d17f288b4ba97cc96` | `183573acb52747e76ed44ae952b82f4b9af5685c7dc79027d08f670bbf607ea1` |
| 1310720 | 5 | node(2, 0) ‖ node(2, 1) ‖ node(1, 0) to node(1, 2) ‖ block 0 to 4 cv; the values of the tree section | 320 | `103f4e723c6f36531b9d0be6e48c8c9187dfd7a6f98917a9ca878b43bc52859b` | `e30f4b6b49800f6f5fab779640a5c4ea0c720503fcdddca73f3b607f8c17e26a` |
| 1073741824 | 4096 | levels 11 down to 0 | 262080 | `d7dd364a0856680d3bcc08ce10b9b1a4da2bc6b9cc86baf253f1a7f05a981025` | `59f5234a413cf114a466050379cf836e395169605ebba9f8698acf1b8a91dd47` |

## Credit signatures (credit.md §3, §4.2, §4.3 and §6.5)

The ledger domain is a test domain, not the public network: chain ID 31337 and the address of
the first contract that the first default account of a local test chain creates (nonce 0).
The credit key is the secp256k1 private key 1; it is the issuer and `payer`. The uploader's
address is 20 bytes `b2`. Signatures are ECDSA over the digest with the nonce of RFC 6979
(HMAC-SHA-256), `r ‖ s ‖ v` with `s` in the lower half, and recover to the issuer's address.
The words of the EIP-712 encoding are 32 bytes: an address and an integer padded on the left,
`bytes16` on the right.

```
domain       = { name = "ed3k credit", version = "1", chainId = 31337,
                 verifyingContract = 5fbdb2315678afecb367f032d93f642f64180aa3 }
domain type  = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
             = 8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f
separator    = keccak256(domain type ‖ keccak256(name) ‖ keccak256(version) ‖ chainId ‖ verifyingContract)
             = c5a889472a3440d210993204c686a1fce378293f73da5de5a63d45654d2d3d17
issuer       = keccak256(x ‖ y of the public key)[12..32) = 7e5f4552091a69125d5dfcb7b8c2659029395bdf
digest       = keccak256(1901 ‖ separator ‖ struct hash)
```

**Bid** (§4.2), the `proof` of the first receipt, with the `challenge` `00112233445566778899aabbccddeeff`:

```
type hash    = keccak256("Bid(address payer,address payee,bytes16 challenge)")
             = cf06e57a7dd83cf9b1f5c204e11efcebf75323ed5c8259ede5361417f3b52d09
struct hash  = keccak256(type hash ‖ payer ‖ payee ‖ challenge)
             = 9e825b9ef12b275ccab52d9698f8dc976ef3c31a29be653f58b9a37fe1d773d7
digest       = 0d5e17820d5a72e8614687603b98523285e39f17603bc7d4760cdabbf7d97eda
proof        = d21c085f283e12a11432bd5f50338417d6ac6296d4404f7be911978261d18f4d
               39deda80fad066dc3b15703848f4c0fd9c0e3cd4ad6317aa2397917ed6425b7f1c
```

**Receipt** (§3) for day 20739, `kib` = 4096, `spent` = 0, sent with `proof` as the first
receipt of a queue entry (§3.1). `spent` = 0 is left out of the message:

```
type hash    = keccak256("Receipt(address issuer,address holder,uint32 day,uint64 kib,uint64 spent)")
             = 94d9df924274365a9d330ec8608d7ce7599abb64e425b6b42d1ee291c40b2566
struct hash  = keccak256(type hash ‖ issuer ‖ holder ‖ day ‖ kib ‖ spent)
             = e6d70098b941fae1b6b187df16540cfc633a4a3a7fddafbd2635179692047f7c
digest       = e05abe8c103063e94f122d7d6d1b9d7aa4f88d4b479e6e0dc6293ba1d7bbccdc
sig          = ea5a302dda933e0388e87b65d465e8a292349ecb7b2bdcf2733e3a131a9770d9
               13ebf1ba788a5c2f502a3d7418552582b38b30427d08140220d195d9df6762031b
Receipt      = { day = 20739, kib = 4096, sig, proof }
             = 0883a2011080202241ea5a302dda933e0388e87b65d465e8a292349ecb7b2bdcf2733e3a131a9770d913ebf1ba788a5c
               2f502a3d7418552582b38b30427d08140220d195d9df6762031b2a41d21c085f283e12a11432bd5f50338417d6ac6296
               d4404f7be911978261d18f4d39deda80fad066dc3b15703848f4c0fd9c0e3cd4ad6317aa2397917ed6425b7f1c
               (141 bytes)
```

**Hold** (§6.5), the signature of `holdFor` and the `SignedHold` of a `CreditRelay` (§4.3), for
16 credits (`amount` = 16000000 µ), `nonce` = 1791849600123 (a time in ms) and
`deadline` = 1791850200, 10 min later:

```
type hash    = keccak256("Hold(address payer,address payee,uint256 amount,uint256 nonce,uint256 deadline)")
             = 5d7a8dc02aabd0e73e7b3d076a5123e99852a3ec94a4c646381a4df761c824ea
struct hash  = keccak256(type hash ‖ payer ‖ payee ‖ amount ‖ nonce ‖ deadline)
             = 1d02699c1f47bb05cb3c3c8259f108a3d3754e3d911c783cebe3a05d91542bef
digest       = c7049a77c9f28df00326b79925e53ea36a2cb88ba9b0981c1a47597a96f39f69
sig          = 757fced1a49373539fe6c050b2f449c93bba8889d4fba658857885a9e9cc8eeb
               12363644cc1e9df8e603b0bead450ee85c838b924430ce514ccefbe0822a5e731b
SignedHold   = { payer, payee, amount, nonce, deadline, sig }
             = 0a147e5f4552091a69125d5dfcb7b8c2659029395bdf1214b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b21880c8d0
               0720fba8bc94933428d8edb5d6063241757fced1a49373539fe6c050b2f449c93bba8889d4fba658857885a9e9cc8eeb
               12363644cc1e9df8e603b0bead450ee85c838b924430ce514ccefbe0822a5e731b
               (129 bytes)
```

## Paid subscriptions (subscription.md §2 to §8)

The publisher has the sample key; the channel and the set have the `id` `sid1`. `t0` is
1767225600 (2026-01-01 00:00 UTC) and `period` 86400, so the sample time lies in epoch 285.
The holder key is made from the Ed25519 private key (RFC 8032) byte *i* = `0x6b XOR i`; the viewer's node is the node of
the second key, the receiver the node of the sample key. Messages are canonical (§0).

**Scopes** (§2)

```
scope(1, key, "sid1") = 06d88de43163c009c0f83944f914165d      live channel
scope(2, key, "sid1") = d47b2479f4900c25a6780ab1f052d520      set with an open manifest
scope(3, key, "")     = 3575cab2145043e979c679fb1a42e9f2      hidden set
```

**Season and keys** (§4.1, §4.2). The last key, every chain step and the anchor are bound to
`scope(1)`, and the last key also to the `base` of its season. Season A covers epochs 270 to 299; its seed is 32 bytes, byte *i* = `0x1f XOR i`. A
leak in epoch 284 starts season B at 285, that epoch + 1 (§4.5); its seed is byte
*i* = `0x4e XOR i`, and its last key is `K(314)`. Season A is so abandoned after 284, and its tip is `K(284)`. At the sample
time, epoch 285, B is the current season and A has ended.

```
seed of A   = 1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100
K(299) of A = H("ed3k v1 paid seed", scope(1) ‖ base(8) ‖ seed of A) = a20fdba57c944750d2c2a4e3e387ea87818ffb106c9cf44646a427daed47b1b5
K(285) of A = 13cc837ff9a4417dc4fe06ff2a3bd38cff157fc451ba577439a74e0c23d70cae
K(284) of A = H("ed3k v1 paid chain", scope(1) ‖ K(285) of A) = 918086d9660c03e91a36023d365c8674261e7a8c8b7c8c754b4627b691f72b87
K(270) of A = 558b8faebbce5eb75465cc3ec4f2db6ffe56c3269612d7d6bfbbd22c5fd9848d
anchor A    = H("ed3k v1 paid anchor", scope(1) ‖ K(270)) = d0689bc9fdd0d15b21341c745fc3148a9d3ad9e6b7317926a01db95685181159
tip of A    = K(284) of A
anchor B    = 3dbead082063053e50c9e005229f09af64a441f30791d7eff5b677926e480ffa
K(285) of B = ba0da070a31acc60f6df85dd1fadbd8f4428d912b5342ac2dafde76eace6493d
```

```
Chain A     = { scope = scope(1), base = 270, length = 30, anchor A, seq = 1 }
            = 0a1006d88de43163c009c0f83944f914165d108e02181e2220d0689bc9fdd0d15b21341c745fc3148a9d3ad9e6b73179
              26a01db956851811592801
              (59 bytes)
signed      = "ed3k v1 paid season" ‖ Chain A      (78 bytes)
signature   = ee28b1f678952d0d90fed89930c39c2759d9209cc32f2c7be991ba6e62653fa4
              8756c5d3c5b4bf4940cd0b230a84da6cef69fea7569d4aaf559ad55dcc602007
SignedChain = 0a3b0a1006d88de43163c009c0f83944f914165d108e02181e2220d0689bc9fdd0d15b21341c745fc3148a9d3ad9e6b7
              317926a01db956851811592801124408011240ee28b1f678952d0d90fed89930c39c2759d9209cc32f2c7be991ba6e62
              653fa48756c5d3c5b4bf4940cd0b230a84da6cef69fea7569d4aaf559ad55dcc602007
              (131 bytes)
Chain B     = { scope = scope(1), base = 285, length = 30, anchor B, seq = 2, prev_anchor = anchor A }
            = 0a1006d88de43163c009c0f83944f914165d109d02181e22203dbead082063053e50c9e005229f09af64a441f30791d7
              eff5b677926e480ffa28023220d0689bc9fdd0d15b21341c745fc3148a9d3ad9e6b7317926a01db95685181159
              (93 bytes)
```

**Offer** (§3). `price` "4.99 EUR / month", `pay_url` `https://example.com/pay`,
`pass_url` `https://example.com/pass`, `report_url` `https://example.com/report`,
`devices` 1, `issued` the sample time, `chain` the SignedChain of B, the current season.

```
Offer       = 0a1006d88de43163c009c0f83944f914165d1080e9b5d6061880f2d6ca062080a3052aa5010a5d0a1006d88de43163c0
              09c0f83944f914165d109d02181e22203dbead082063053e50c9e005229f09af64a441f30791d7eff5b677926e480ffa
              28023220d0689bc9fdd0d15b21341c745fc3148a9d3ad9e6b7317926a01db95685181159124408011240438b5373e023
              8ec20f4ed7e77b6884134802ae3bc712aa5049d63da6278b3c7cc9e94eb36c86aee196a909f43ae4d70c0cb745c40c15
              19ca3a72fcbf5ca498063a10342e393920455552202f206d6f6e7468421768747470733a2f2f6578616d706c652e636f
              6d2f7061794a1868747470733a2f2f6578616d706c652e636f6d2f70617373621a68747470733a2f2f6578616d706c65
              2e636f6d2f7265706f72746801
              (301 bytes)
signature   = cff1d159f999fd8e3f19ffe7beaf2c7e63d565c34cf839cf0d0e67aacb7b9cea
              b35d4a00e4f95b9685c406973686f464835d2c4c911ade49267eb6bcf1b6df0f
SignedOffer = 374 bytes
```

**Pass** (§5) for `scope(1)`, signed by the publisher, `until` = 1794441600 (30 days later):

```
holder key  = 8a84b06e1255ac4f98b95041a13cd11f81113da1ac477d4265a8beea51377df0
Pass        = 0a1006d88de43163c009c0f83944f914165d12208a84b06e1255ac4f98b95041a13cd11f81113da1ac477d4265a8beea
              51377df0188083d4d7062880e9b5d606
              (64 bytes)
signature   = ecef872796b6535d1695d0297bd1223c5bc85b18a06a455585b0c0e2cd8bb8cd
              db5003cd5dfcaf73ca2da724c6edb8b182e933a1811dc21f7ad4d0bd430c7d02
SignedPass  = 0a400a1006d88de43163c009c0f83944f914165d12208a84b06e1255ac4f98b95041a13cd11f81113da1ac477d4265a8
              beea51377df0188083d4d7062880e9b5d6061220d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68
              f707511a1a4408011240ecef872796b6535d1695d0297bd1223c5bc85b18a06a455585b0c0e2cd8bb8cddb5003cd5dfc
              af73ca2da724c6edb8b182e933a1811dc21f7ad4d0bd430c7d02
              (170 bytes)
```

**Proof** (§5.2), minute 29864160:

```
viewer node = 017da93e9fc9e3079a462d8b461dfc9b
signed      = "ed3k v1 paid proof" ‖ scope(1) ‖ viewer node ‖ cf617f4479e97358c9d31741900a90ae ‖ 0000000001c7b0e0      (74 bytes)
signature   = 5c9bb5632cc0e1b5329d03e95e3c0a25f86b6319b1135b10fb1ddec574afa586
              9e20cd368822c3f6b2ad34a7bd744bcb1073f01b8ebc543477c6b582d9edc203
PassProof   = 08e0e19e0e1244080112405c9bb5632cc0e1b5329d03e95e3c0a25f86b6319b1135b10fb1ddec574afa5869e20cd3688
              22c3f6b2ad34a7bd744bcb1073f01b8ebc543477c6b582d9edc203
              (75 bytes)
```

**Key exchange** (§6.1). The request is step 2, after the answerer showed its pass: it shows
the pass, holds no key and asks for the offer. The answer gives `K(285)` of season B, the key of the current epoch, the offer, the tip of the
ended season A, and both `SignedChain`s:

```
KeyRequest  = 270 bytes
KeyAnswer   = 0a25089d021220ba0da070a31acc60f6df85dd1fadbd8f4428d912b5342ac2dafde76eace6493d1af6020aad020a1006
              d88de43163c009c0f83944f914165d1080e9b5d6061880f2d6ca062080a3052aa5010a5d0a1006d88de43163c009c0f8
              3944f914165d109d02181e22203dbead082063053e50c9e005229f09af64a441f30791d7eff5b677926e480ffa280232
              20d0689bc9fdd0d15b21341c745fc3148a9d3ad9e6b7317926a01db95685181159124408011240438b5373e0238ec20f
              4ed7e77b6884134802ae3bc712aa5049d63da6278b3c7cc9e94eb36c86aee196a909f43ae4d70c0cb745c40c1519ca3a
              72fcbf5ca498063a10342e393920455552202f206d6f6e7468421768747470733a2f2f6578616d706c652e636f6d2f70
              61794a1868747470733a2f2f6578616d706c652e636f6d2f70617373621a68747470733a2f2f6578616d706c652e636f
              6d2f7265706f72746801124408011240cff1d159f999fd8e3f19ffe7beaf2c7e63d565c34cf839cf0d0e67aacb7b9cea
              b35d4a00e4f95b9685c406973686f464835d2c4c911ade49267eb6bcf1b6df0f2a25089c021220918086d9660c03e91a
              36023d365c8674261e7a8c8b7c8c754b4627b691f72b8732a5010a5d0a1006d88de43163c009c0f83944f914165d109d
              02181e22203dbead082063053e50c9e005229f09af64a441f30791d7eff5b677926e480ffa28023220d0689bc9fdd0d1
              5b21341c745fc3148a9d3ad9e6b7317926a01db95685181159124408011240438b5373e0238ec20f4ed7e77b68841348
              02ae3bc712aa5049d63da6278b3c7cc9e94eb36c86aee196a909f43ae4d70c0cb745c40c1519ca3a72fcbf5ca4980632
              83010a3b0a1006d88de43163c009c0f83944f914165d108e02181e2220d0689bc9fdd0d15b21341c745fc3148a9d3ad9
              e6b7317926a01db956851811592801124408011240ee28b1f678952d0d90fed89930c39c2759d9209cc32f2c7be991ba
              6e62653fa48756c5d3c5b4bf4940cd0b230a84da6cef69fea7569d4aaf559ad55dcc602007
              (757 bytes)
```

**Sealed segment** (§7.1). The sample file, sealed with the sample nonce under `K(285)` of B:

```
k_seg       = H("ed3k v1 paid live", scope(1) ‖ K(285)) = adc48be8e8fc014e5bf38e0fd31f6f14637f42c56d7dc0a5c627d5e547faf493
stored      = 000102030405060708090a0b3d67293410b17104a70b99ffc85114a9      (28 bytes)
root        = be2a7a7cf4f4cd657345fc4521e8d0e2d675e6040667a47f83e9753c52cc1251
LiveSegment = { start = 1791849600, seq = 7, root, size = 28, ms = 4000, epoch = 285 }
            = 0880e9b5d60610071a20be2a7a7cf4f4cd657345fc4521e8d0e2d675e6040667a47f83e9753c52cc1251201c28a01f50
              9d02
              (50 bytes)
signed      = "ed3k v1 live segment" ‖ stream ‖ LiveSegment      (86 bytes)
signature   = 9249bcc398a92d24221c2d75199f86fdeb82acf3549473d7f58aa86a8fe47dbd
              65143700b006697eb8cac496def1f4d5e2edd2bb5ea0d1d250ec1848271a4902
```

**Sealed member and hidden head** (§8.1, §8.3). The head is that of the hidden set section.
The hidden set, `scope(3)`, has a season with the seed and the epochs of B; its chain is bound
to `scope(3)`, so its keys are not those of `scope(1)`:

```
K(285)      = 29999805282078bd402f763f80212b6519dc95fc29fc9c1ae84ef6814591c5ce      season B of scope(3)
k_data      = H("ed3k v1 paid data", scope(3) ‖ K(285)) = a7f6ec59762a565486611ec362b41192de35dd30dfc95c5b2c7f6acfffa26c1e
sealed file = 000102030405060708090a0b62ec3770f71690edf5c63b74b79debd6      (28 bytes)
k_head      = H("ed3k v1 paid head", scope(3) ‖ K(285)) = 4f2fbe96ba792de3d401456fbfec9301bd0b6f8cee1e42c85d93d3d6795a26c1
Sealed      = { seq = 1, data = nonce ‖ ChaCha20(k_head, nonce, Head), epoch = 285 }
            = 08011238000102030405060708090a0b4b46892aec177c4e899469bc090717d73a839ec628637b6a192d801b9ffa86e1
              3c4abac4e5d896aed73c8da8189d02
              (63 bytes)
```

**`optional` at its default** (`Protocol.md` §0, canonical serialisation). Encoding only: the
same `Sealed` with `epoch = 0` present keeps the field (`18 00`); with `epoch` absent (not
sealed) it is left out. Epoch 0 is a valid epoch (subscription.md §4):

```
epoch = 0   = 08011238000102030405060708090a0b4b46892aec177c4e899469bc090717d73a839ec628637b6a192d801b9ffa86e1
              3c4abac4e5d896aed73c8da81800
              (62 bytes)
absent      = 08011238000102030405060708090a0b4b46892aec177c4e899469bc090717d73a839ec628637b6a192d801b9ffa86e1
              3c4abac4e5d896aed73c8da8
              (60 bytes)
```

**Topic of the set** (§8.4), sample day:

```
target      = H("ed3k v1 paid topic", scope(2) ‖ 0000000000005103)[0..16) = e60266fd65e7e95d73d9e85b364b9178
```

**Share report** (§5.3). The holder key shows the pass from the viewer's node at the sample
minute and from a node with ID byte *i* = `0x2c XOR i` three minutes later; `devices` is 1:

```
ShareReport = 0a1006d88de43163c009c0f83944f914165d12aa010a400a1006d88de43163c009c0f83944f914165d12208a84b06e12
              55ac4f98b95041a13cd11f81113da1ac477d4265a8beea51377df0188083d4d7062880e9b5d6061220d75a980182b10a
              b7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1a4408011240ecef872796b6535d1695d0297bd1223c5b
              c85b18a06a455585b0c0e2cd8bb8cddb5003cd5dfcaf73ca2da724c6edb8b182e933a1811dc21f7ad4d0bd430c7d021a
              10cf617f4479e97358c9d31741900a90ae225f0a10017da93e9fc9e3079a462d8b461dfc9b124b08e0e19e0e12440801
              12405c9bb5632cc0e1b5329d03e95e3c0a25f86b6319b1135b10fb1ddec574afa5869e20cd368822c3f6b2ad34a7bd74
              4bcb1073f01b8ebc543477c6b582d9edc203225f0a102c2d2e2f28292a2b2425262720212223124b08e3e19e0e124408
              011240dec38650be6528859ad8069bb343f0ccb2e601af761a22f22188ac1732a33f771ac3d6df40bb3eed3753324094
              6078131db4c3830880788103142e66992a9100
              (403 bytes)
```

## Private channels (live.md §10, subscription.md §6.1 and §7)

The channel has the sample key, the `id` `sid1` and the sample secret. The joiner and
requester is the viewer's node of the paid section, `017da93e9fc9e3079a462d8b461dfc9b`; the peer
and answerer is the node of the sample key, `cf617f4479e97358c9d31741900a90ae`. The sample time lies
in hour 497736 (`0000000000079848`).

**Keys** (live.md §10.1, §10.2). The sample file is encrypted with the sample nonce:

```
k           = H("ed3k v1 live private", secret ‖ key ‖ "sid1") = b8aa7cee2a261690c4bbbc66880f0a37920278b06f46cc13c03f30f2c29c21fc
stream      = H("ed3k v1 live private stream", k)[0..16) = 50423b427d5de6debfa7e446bcb03b95
k_data      = H("ed3k v1 live private data", k) = 11a28d003857a6707a6d2c5e7aa886ce4cb02cb2eb21e81e0349517066b3ef13
stored      = 000102030405060708090a0b47d03f4089ec5fd2117cd85e7d4d515b      (28 bytes)
target      = H("ed3k v1 live private target", k ‖ 0000000000079848)[0..16) = c9ac0b6c0024f53f938fde522686e3a3
next hour   = H("ed3k v1 live private target", k ‖ 0000000000079849)[0..16) = 96a2d38bc00beaab64f7b7796ad26114
```

`stream` is not the `stream` of the open channel, `d6c1deaa5cf816f5f5430d7dd6c0e59a`. The scope
does not change: a private paid channel keeps `scope(1, key, "sid1")` =
`06d88de43163c009c0f83944f914165d` of the paid section, which is made from `key` and `id`, never from
the secret or `stream`.

**Secret proofs** (live.md §10.3, subscription.md §6.1). The joiner's or requester's node ID
comes first, then the peer's or answerer's:

```
LiveJoin.proof           = H("ed3k v1 live private join",   k ‖ 017da93e9fc9e3079a462d8b461dfc9b ‖ cf617f4479e97358c9d31741900a90ae)[0..16) = 24c56268d8dc87d3894978aad793e8bc
LiveState.proof          = H("ed3k v1 live private answer", k ‖ 017da93e9fc9e3079a462d8b461dfc9b ‖ cf617f4479e97358c9d31741900a90ae)[0..16) = bb398c3363c9e94e4010eace48146751
KeyRequest.private_proof = H("ed3k v1 paid private key",    k ‖ 017da93e9fc9e3079a462d8b461dfc9b ‖ cf617f4479e97358c9d31741900a90ae)[0..16) = 4604f3ef18b76c353b107dfabb5dca86
KeyAnswer.private_proof  = H("ed3k v1 paid private answer", k ‖ 017da93e9fc9e3079a462d8b461dfc9b ‖ cf617f4479e97358c9d31741900a90ae)[0..16) = 6aae22f04b9b9e987e0318b3a8f8282a
node IDs swapped         = H("ed3k v1 paid private key",    k ‖ cf617f4479e97358c9d31741900a90ae ‖ 017da93e9fc9e3079a462d8b461dfc9b)[0..16) = f12cb21f70f1b42de51e697b69a4d149      not valid
```

**Key request, step 1** (subscription.md §6.1). Without a pass; the viewer holds the sample
offer, from the purchase answer (`Ed3k-Offer`, subscription.md §9.1), so `offer_issued` is its `issued`:

```
KeyRequest  = { scope = scope(1), offer_issued, private_proof }
            = 0a1006d88de43163c009c0f83944f914165d3880e9b5d60642104604f3ef18b76c353b107dfabb5dca86
              (42 bytes)
```

The same request with the node IDs of its proof swapped is answered with `KEY_UNKNOWN` and
nothing else:

```
KeyRequest  = 0a1006d88de43163c009c0f83944f914165d3880e9b5d6064210f12cb21f70f1b42de51e697b69a4d149
KeyAnswer   = { refusal = KEY_UNKNOWN } = 2003
```

To the valid request the answerer, a node of the publisher, shows its own viewer pass. Its
holder key is made from the Ed25519 private key byte *i* = `0x59 XOR i`; the pass is signed by
the publisher, `until` and `issued` as in the paid section. The answer holds what
subscription.md §6.2 gives without a pass, here only `refusal` = `KEY_NO_PASS`: there is no
released key or tip, and the requester holds the offer (§6.2).

```
holder key  = 2fb9f0ee9c5a71d7338a67edf9546a60dc3eccb559e8da2426fa9f4db6afaf2e
Pass        = 0a1006d88de43163c009c0f83944f914165d12202fb9f0ee9c5a71d7338a67edf9546a60dc3eccb559e8da2426fa9f4d
              b6afaf2e188083d4d7062880e9b5d606
              (64 bytes)
signature   = 46dbb39a04ca8a2509cdee9fa3f9aa0c501a42bdb98582399432a4b85de12670
              d44df70df52a6c35b2f9b0f9fae03b5c27eb2a1f930084e0f1b0bebdad92aa06
SignedPass  = 170 bytes
signed      = "ed3k v1 paid proof" ‖ scope(1) ‖ cf617f4479e97358c9d31741900a90ae ‖ 017da93e9fc9e3079a462d8b461dfc9b ‖ 0000000001c7b0e0      (74 bytes)
signature   = 1a307bdb5dff116d5d688ab5b55c368c58c1712e587997dafe2bd5f7c4c44e14
              0fbcdef1e307bfebaabbe22dc88d940839b7341d0dbac2bf40076f2b1c376b06
PassProof   = 08e0e19e0e1244080112401a307bdb5dff116d5d688ab5b55c368c58c1712e587997dafe2bd5f7c4c44e140fbcdef1e3
              07bfebaabbe22dc88d940839b7341d0dbac2bf40076f2b1c376b06
              (75 bytes)
KeyAnswer   = { refusal = KEY_NO_PASS, pass, pass_proof, private_proof }
            = 20013aaa010a400a1006d88de43163c009c0f83944f914165d12202fb9f0ee9c5a71d7338a67edf9546a60dc3eccb559
              e8da2426fa9f4db6afaf2e188083d4d7062880e9b5d6061220d75a980182b10ab7d54bfed3c964073a0ee172f3daa623
              25af021a68f707511a1a440801124046dbb39a04ca8a2509cdee9fa3f9aa0c501a42bdb98582399432a4b85de12670d4
              4df70df52a6c35b2f9b0f9fae03b5c27eb2a1f930084e0f1b0bebdad92aa06424b08e0e19e0e1244080112401a307bdb
              5dff116d5d688ab5b55c368c58c1712e587997dafe2bd5f7c4c44e140fbcdef1e307bfebaabbe22dc88d940839b7341d
              0dbac2bf40076f2b1c376b064a106aae22f04b9b9e987e0318b3a8f8282a
              (270 bytes)
```

## Rooms (room.md §1.2, §2, §3 and §4)

The room has the sample key as its room key, the `id` `sid1` and the sample secret. The
joiner is the node of the second key, `017da93e9fc9e3079a462d8b461dfc9b`; the peer is the node of the sample key,
`cf617f4479e97358c9d31741900a90ae`. The joiner's member key is the second key as well, so its member ID is its node ID.
room.md §1.1 forbids a node key as a member key; the reuse is for the vectors only. The sample
time lies in hour 497736 (`0000000000079848`) and minute 29864160.

**Names** (room.md §1.2):

```
room (public) = H("ed3k v1 room", key ‖ "sid1")[0..16) = f31316d1f93aad31317a8a3ac9631937
k             = H("ed3k v1 room private", secret ‖ key ‖ "sid1") = 440df090be41e4f7d7ce61dac6d037317b7c7cfa861f60e9b266c9f24a2de3c6
room          = H("ed3k v1 room private name", k)[0..16) = d867a3bb17dd844da2d0a0a09594560f
target        = H("ed3k v1 room private target", k ‖ 0000000000079848)[0..16) = f64d6f59d4c068b5a598d0b8a5f419c4
next hour     = H("ed3k v1 room private target", k ‖ 0000000000079849)[0..16) = 62a3b6a4c073ab2916811c35fcdc823e
k_data        = H("ed3k v1 room private data", k) = d591cc5d4c0ac7b0f5d28d2272a50a218b640531f75c3bd201d3942f3c768e19
```

`room` of the private room is the one every item of the private and the closed room is signed
under below.

**Secret proofs** (room.md §4.1). The joiner's node ID comes first:

```
RoomJoin.proof  = H("ed3k v1 room join",   k ‖ joiner ‖ peer)[0..16) = eb8739ecaf97a3fd76bb45338a7006d9
RoomState.proof = H("ed3k v1 room answer", k ‖ joiner ‖ peer)[0..16) = 695cd277ce63d75d74a67f8ca54f5d2d
```

**Member proof** (room.md §4.2), sent by the joiner:

```
signed      = "ed3k v1 room proof" ‖ room ‖ joiner ‖ peer ‖ 0000000001c7b0e0      (74 bytes)
signature   = cf8a50f90dcc21af08f96d9a3ea7ae7ff628f05d7fbe85e7ba4c167160967146
              98be25ee36c6c13b31b48ebb7590011d833a6fb3552ba16eaf92810a66db6b0f
RoomProof   = 08e0e19e0e124408011240cf8a50f90dcc21af08f96d9a3ea7ae7ff628f05d7fbe85e7ba4c16716096714698be25ee36
              c6c13b31b48ebb7590011d833a6fb3552ba16eaf92810a66db6b0f
              (75 bytes)
```

**Generation 1** (room.md §3.2). `g` is 32 bytes, byte *i* = `0x6b XOR i`. The moderator's
X25519 pair for this `KeyDrop` is `(x, e)` of the sample inputs; the member's X25519 key is the
second key converted (Protocol.md §6.4):

```
g           = 6b6a69686f6e6d6c63626160676665647b7a79787f7e7d7c7372717077767574
key_id      = H("ed3k v1 room key id", k ‖ g)[0..16) = ffed21bf5081085b4774ad9db873d492
k_post      = H("ed3k v1 room generation", k ‖ g) = cfa0e7848bd39539f75281840668b6aa7210cbacd62eeeb2859e5993b321084d
x member    = 25c704c594b88afc00a76b69d1ed2b984d7e22550f3ed0802d04fbcd07d38d47
X25519      = X25519(x, x member) = a7d9a07bbadd1d7eca0e1b1bb7fb003f80ad4195bca2af0cad2eb93898538d36
kw          = H("ed3k v1 room wrap", X25519 ‖ e ‖ member key ‖ 0000000000000001) = c46a57f293af1a975d7512c82498ebbeaf00cbc3b1d80e1dfec512e140c047c8
wrap        = ChaCha20-Poly1305(kw, 000000000000000000000000, g) = 4a87ae909a215c5dbac2cc5d1b145f3e8005ed4f72c7dff8da82167f8a660350147896e5d08b03eaa8289c0729a90ae4
KeyDrop     = { gen = 1, key_id, issued = time, e, wraps = member ID ‖ wrap }
            = 08011210ffed21bf5081085b4774ad9db873d4921880e9b5d60622208520f0098930a754748b7ddcb43ef75a0dbf3a0d
              26381af4eba4a98eaa9b4e6a2a40017da93e9fc9e3079a462d8b461dfc9b4a87ae909a215c5dbac2cc5d1b145f3e8005
              ed4f72c7dff8da82167f8a660350147896e5d08b03eaa8289c0729a90ae4
              (126 bytes)
```

**A sealed post** (room.md §2.5, §3). The text is the 10 ASCII bytes `hello room`, sealed with
the sample nonce under per-post `k_msg = H("ed3k v1 room post key", k_post ‖ member key ‖ nonce)`.
A member signs the item with its member key:

```
RoomText    = 0a0a68656c6c6f20726f6f6d
k_msg       = 42076c84406764ef476b03839252e923ea3ec960b2a1af4366f281609f748404      closed room, from k_post
sealed      = 000102030405060708090a0b3ef2173add53aeccd87821fb      closed room, under k_msg
k_msg       = f9d979aeb3640e7da2090ff8276355d751e09a862acf82c8510506ac02bbabbf      private room, from k_data
sealed      = 000102030405060708090a0b8f888df9af3f121d8bc1626d      private room, under k_msg
RoomPost    = { sent = time, sealed, gen = 1, key_id }
            = 0880e9b5d6061a18000102030405060708090a0b3ef2173add53aeccd87821fb20012a10ffed21bf5081085b4774ad9d
              b873d492
RoomBody    = { post } = 54 bytes
signed      = "ed3k v1 room item" ‖ room ‖ RoomBody      (87 bytes)
signature   = 50bbf69b9d112a4dcc7deba993b52832088f580f853c06a40c18b5471781b409
              25541bf3053a77bc9e2af021946bb4a0649878da566f57ae703636066db4ec01
RoomItem    = 0a362a340880e9b5d6061a18000102030405060708090a0b3ef2173add53aeccd87821fb20012a10ffed21bf5081085b
              4774ad9db873d49212203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c1a4408011240
              50bbf69b9d112a4dcc7deba993b52832088f580f853c06a40c18b5471781b40925541bf3053a77bc9e2af021946bb4a0
              649878da566f57ae703636066db4ec01
              (160 bytes)
post id     = H("ed3k v1 room post", room ‖ member key ‖ RoomBody)[0..16) = 6dbd95626cac38667bc6939e4983d691
```

**A private chat invite** (room.md §2.7), in the public room above, to the second key as member key; the
author's member key is the sample key (for the vectors only: it's the room key too). `(x, e)` as above:

```
RoomInvite  = { key = sample key, id = "sid1", secret = sample secret }
            = 0a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1204736964311a20373635343332
              31303f3e3d3c3b3a393827262524232221202f2e2d2c2b2a2928
              (74 bytes)
kw          = H("ed3k v1 room invite", X25519 ‖ e ‖ member key ‖ author key ‖ room (public)) = e26547ff71df09a1121de6628cf1d0b86d7b599719dd5ee0b085b2ace17852c5
invite      = 8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6afa884ed94d7afdad7b46199761818953
              d5bd233b6ef19ac480fb07699fc62c3c29134219a32f3762dbd110c0e69eb35253e06a19de360cb06c128ab8a485c9c3
              3ba5a1ffcb783f4d194ebeb10a4b889172dffb5c3728c8b6e3f3524ac18937d1742232b8b90d007b59f9ed33132878d0
              b8fefdce91949704b8df088b4d4382ca31b80a4a5c502e61cb9997d78e7aba6d71b916f93dfcb51872a22d672766c934
              17f65e19a3e34733744d5a716f5c5489a83b1d15fcaa9d0632d04457c92078795b74e1f5f87526a9bff7f3e5f57beed7
              16d36be7cb29f4075c7a02b6c33c6e807726ddef53dbf1a483449ee875226b77beeae2da94a7482cbe238f004a8b9dac
              a40e32c18dfb7b9eff2960e30664c42fb043c18e2ffcadee7b7b658ed6d395ac44f8a8f462f1dd03649f04b04b6d6fae
              6501be101465f851b6c9e68d78afe24cc6d305dd692a03be11c241f57cf1596e8e230789bedfbe77e30646bb06f9a53d
              (384 bytes)
RoomText    = { text = "Private chat invitation", invite }      (412 bytes)
            H("ed3k v1 room post", RoomText)[0..16) = 9b5add08d0fc61e8a22134a501fa6095      checksum only
```

## Names (name.md §2, §3.2 and §4.2)

The zone has the sample key as its root key and the second key as its signing key. The sample
time is `issued` of the delegation.

**Keys in links:**

```
sample key  25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkena
second key  hvabpq7iioevvevxbktu2g36xsojqlgpf3cjndgazvk7ckxumyga
```

**Targets:**

```
apex          = H("ed3k v1 name", key)[0..16) = 9b51720e8f48435a6aa8fa89a9c6f1ed
"blog"        = H("ed3k v1 name", key ‖ "blog")[0..16) = 80e8e94c80bf0dcdfdc391068e11d91c
"shop.blog"   = H("ed3k v1 name", key ‖ "shop.blog")[0..16) = 5d7b8c2b7f7bcb03ab1c3f687fa7a39c
claim "alice" = H("ed3k v1 name claim", "alice")[0..16) = baad53bb0da6b905a555699f20d3e90d
```

**Delegation**, `issued` 1791849600, `expires` 1794441600, `scope` 1:

```
signed by the root key (106 B)
    6564336b2076312064656c65676174696f6ed75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707
    511a3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c000000006acd7480000000006af5
    01800000000000000001
signature c3db1fdbcd2ce72c6bf3a9f59ac0b5678b555a2c4114570a4e631b6c0299b6b026151c568af38a1166c852375f4ebb6a161cdea7174a80b8e6b37748cf5bcd0b
Delegation (118 B)
    0a203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c1080e9b5d606188083d4d7062001
    2a4408011240c3db1fdbcd2ce72c6bf3a9f59ac0b5678b555a2c4114570a4e631b6c0299b6b026151c568af38a1166c8
    52375f4ebb6a161cdea7174a80b8e6b37748cf5bcd0b
```

**`NAME` record** for `blog`, `seq` 1, the link `ed3k:set?key=25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkena&id=mjwg6zy`,
`expires` 1792454400, signed by the signing key under the target of `blog`:

```
body (249 B)
    0880dedad60662f0010a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1204626c6f
    671801224c6564336b3a7365743f6b65793d32356e6a71616d637765666c70766b6c37336a34737a61686869686f6334
    7874336b7463676a6e7061696e67723579686b656e612669643d6d6a7767367a7932760a203d4017c3e843895a92b70a
    a74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c1080e9b5d606188083d4d70620012a4408011240c3db1fdbcd2ce7
    2c6bf3a9f59ac0b5678b555a2c4114570a4e631b6c0299b6b026151c568af38a1166c852375f4ebb6a161cdea7174a80
    b8e6b37748cf5bcd0b
signature 8dd07a5ee5c272a93f5f8050cb3a47aff5394c646d24725e5b97f973d534049268a610126e881012955054671bcabcce2c6badfbe062f435537194a8e587e107
Signed (322 B)
    0af9010880dedad60662f0010a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1204
    626c6f671801224c6564336b3a7365743f6b65793d32356e6a71616d637765666c70766b6c37336a34737a6168686968
    6f63347874336b7463676a6e7061696e67723579686b656e612669643d6d6a7767367a7932760a203d4017c3e843895a
    92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c1080e9b5d606188083d4d70620012a4408011240c3db1fdb
    cd2ce72c6bf3a9f59ac0b5678b555a2c4114570a4e631b6c0299b6b026151c568af38a1166c852375f4ebb6a161cdea7
    174a80b8e6b37748cf5bcd0b1a44080112408dd07a5ee5c272a93f5f8050cb3a47aff5394c646d24725e5b97f973d534
    049268a610126e881012955054671bcabcce2c6badfbe062f435537194a8e587e107
```

**`CLAIM` record** by the second key: `alice` is the zone of the sample key, `expires` 1791936000:

```
body (49 B)
    08808cbbd6066a290a05616c6963651220d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f70751
    1a
signature da7930db483cca619828202501b1865634fbda7b2612ff19e3d4d56b8d9631239c3b3c4693f19b99e4638a185ae0ac6e3251078c448877ad63cd4e41035ee30a
Signed (121 B)
    0a3108808cbbd6066a290a05616c6963651220d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f7
    07511a1a4408011240da7930db483cca619828202501b1865634fbda7b2612ff19e3d4d56b8d9631239c3b3c4693f19b
    99e4638a185ae0ac6e3251078c448877ad63cd4e41035ee30a
```

## Offline messages (mail.md §1 to §3)

The recipient's mailbox key is the sample key; the sender is the second key. Period is the
sample period, `sent` the sample time. `msg` is 16 bytes, byte *i* = `0x4d XOR i`.

**Mailbox** (mail.md §1):

```
box  = H("ed3k v1 mail box", key)[0..2) = e697
target = H("ed3k v1 mail target", b(1) ‖ bucket(2) ‖ period(8))[0..16)
  b = 8   bucket e600  target bdd3d1cecf81905fdeaa101e950b033c
  b = 9   bucket e680  target 6e8546f0b89dbc6c9401a8a9288a3b5d
  b = 10  bucket e680  target 69e2f0cb26018c49dfe75a07004cf932
  b = 0   bucket 0000  target 50604bad70061e24faa538f2cc769b33
  b = 16  bucket e697  target 33d4b978779825bc6a2e83ca6f3c6ac0
  b = 8, next day (period 20740)  target 3b8184e4d23a1fe0bb44098b10e66017
box of the second key = 8baf
```

`b` = 9 and 10 are the spill targets of `b` = 8 (mail.md §1).

**A two-part message** (mail.md §2, §3.1). Payload = `Chat` with `text` = 1,200 ASCII bytes
`abc…z` repeated and `id` = `0102030405060708`; `type` `chat`, `reply` 8. Part 0 holds as much
of the payload as fits in 962 bytes:

```
payload     = 1212 bytes, starts 0ab0096162636465666768696a6b6c6d…
hash        = H("ed3k v1 mail payload", payload) = 7eebc513bd96a80463a4457346ab491d023c84702dfcfd83e959ca5e5f0e3ad6
signed      = "ed3k v1 mail signature" ‖ to ‖ msg ‖ 02 ‖ 00000000000004bc ‖ hash ‖ 000000006acd7480 ‖ 08 ‖ 04 ‖ "chat"      (125 bytes)
signature   = 68bfe3ad0584393ccde931b32e95acb8f4b11d96ea039e9c93bfd7ccf350c0d1
              8db8719132275b28d7731db0a858c9b6018b500ea5180bec18a96896b1f06c06
MailHead    = 0a203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c10bc091a207eebc513bd96a80463
              a4457346ab491d023c84702dfcfd83e959ca5e5f0e3ad62080e9b5d6062a046368617430083a440801124068bfe3ad05
              84393ccde931b32e95acb8f4b11d96ea039e9c93bfd7ccf350c0d18db8719132275b28d7731db0a858c9b6018b500ea5
              180bec18a96896b1f06c06
              (155 bytes)
part 0      = { msg, index 0, count 2, data = payload[0..781), head }      (962 bytes)
            = 0a104d4c4f4e49484b4a45444746414043421802228d060ab0096162636465666768696a6b6c6d6e6f70717273747576
              7778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172
              737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e
              6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a
              6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a616263646566
              6768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162
              636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778
              797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f7071727374
              75767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f70
              7172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c
              6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768
              696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a61626364
              65666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a
              6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f70717273747576
              7778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172
              737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e
              6f707172737475767778797a6162636465666768696a6b6c6d6e6f7071727374757677782a9b010a203d4017c3e84389
              5a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c10bc091a207eebc513bd96a80463a4457346ab491d023c
              84702dfcfd83e959ca5e5f0e3ad62080e9b5d6062a046368617430083a440801124068bfe3ad0584393ccde931b32e95
              acb8f4b11d96ea039e9c93bfd7ccf350c0d18db8719132275b28d7731db0a858c9b6018b500ea5180bec18a96896b1f0
              6c06
part 1      = { msg, index 1, count 2, data = payload[781..1212) }      (456 bytes)
            = 0a104d4c4f4e49484b4a45444746414043421001180222af03797a6162636465666768696a6b6c6d6e6f707172737475
              767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f7071
              72737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d
              6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a616263646566676869
              6a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465
              666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a61
              62636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f7071727374757677
              78797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f70717273
              7475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f
              707172737475767778797a61626364110807060504030201
```

Part 0 is sealed with `(x, e)` and the sample nonce, part 1 with `(y, f)` and the nonce
`101112131415161718191a1b`. The recipient's X25519 key is the sample key converted
(Protocol.md §6.4), `d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e`:

```
part 0
X25519      = X25519(x, recipient) = 90f395580ca33f3c54390ac1d7210220b6a336de2c47a61ac90ff56e6be11f18
k_mail      = H("ed3k v1 mail", X25519 ‖ e ‖ key) = 1cc88b3f87fc9b4f5559cd78a29099cd81b6b70eb5f9981dc93cc13829981b1a
plain       = 03c2 ‖ part 0 ‖ 0 zero bytes      (964 bytes)
sealed      = e ‖ nonce ‖ ChaCha20-Poly1305(k_mail, nonce, plain)      (1024 bytes)
              8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a000102030405060708090a0bad98280d
              a44b037e420494154a0de25ddd5b740046bc2243085b1ad9615c69b504906d2d491be327cf05d6013856db978166e661
              ddea1ce3929111243e1d7ebc3514f22ed160174d0e2178062dfa395a1bb72a75b8b3b0fb7240fa78f829daa0fdd7685e
              d3407d89cf6a2d8276fbc39decba535d358758641ad95df6022a216e5ce9fe558d95b801ae50441bda85765e99d22964
              cd9da5860a67cbe6ae89baeb7492448df1e141bb6bf1448d5c5eb3a8831495d6dff4b7e85a1672c4e7c033c9f143e5ee
              41e1d5803c5a018108ee64b0438c8851b02e22e1719fc10cbe3670ef3a0f595ab4c82884b2f2b4023afd8d7359ecddd4
              1fb5c079bed5dddb04d9804062ada18b8ca29874fe013fe4fb55c07f1b49e920638e7858203888d9941c59c7a67f88b8
              02f750af148be35664d79a4869c69dd4cb7209ec6422e2c50ad0efb5d1018c6ecb30267b4e4f677219bb91257ae6c35a
              30fe9ee92e4998e86f81b4eee13bbffcf5f6d899020b7cf9e44bf3a4e4b0e017e1a8aa1c107227e2ff5f6bd7cd0790ab
              be664bfbebcfd76b68cc7fb8c450c051b04ae9271678ede0efdbbf4e8d993d5eb214ec03828778f647241a81d82b1a78
              97c4e5f68ab0d50e72d87fe579bd3915d59c2771ff211b8eecf6ee3a72af9a98ce36e6814fc9154c609c43cf0c0646e5
              ff08c45167e8faccb9393d3814a99ad620f7a2ad09e2812b3325104ba66c744379676839353945288d811ec849e61d55
              aa9aaca0ef26a196eea99dc295ad7d982efeb04576db1211a5da203693d3d5143539f65bf763cc653328f18be6a992d7
              c11becb6886b73d3a6480c846189c0f9c71f05753d4c2fce242eee93644959412857fddeefd86ef3e8a283b085046a4e
              f42f9e006ee5f8193c2d32d9ff4399c57b8abf0da543384ca219c08013f791ec640fc59cffe41e9041a5fb7b32583e65
              8ba9d0bc807a83cd3da5b6f333b0192c5322e74b9dfb65907a03243afcb991273fdde3ee2df5747d607ce657d5810d35
              57c9fd02aba865b58379ac35953e2176c37ebc9c512a8bfbe46c99311a5d8334041cadeaa6010e9656ea628743896ae2
              d1465a027bac5184c6207e3abcb415e58385c853efec59fbe0eccf024188e63bfe3723cf2f8b06bcc5338eadc569bbaa
              71b28dd6365a698833e2f236dd551718a2171529ade5e0a9847c39710d9644779e77a35e61e2f6e4b9c7edf98feaef51
              97d9f3524e56b007b9935c6bead8103b30b7db376b7c25705c3d2d2ae8f7ce1fa759373fd81e02d5ffc49970de15d7d1
              ddc27ef3c5ec4ddf74896602da8a3b373b460a971001c4a000422f8296c5ec5164e903d1ffcf41edfcdb56d0f5e34a8a
              06d43791da4c53e5717f94435aff846b

part 1
X25519      = X25519(y, recipient) = b51414dc5538c9e61534e158a2c804bf4174e3f253366715bb3d6775f5c81a3d
k_mail      = 1ce65ae452f3d07917dcc51f50cb7c1e5865e8b77c55293da2a26eb8ff6d2700
plain       = 01c8 ‖ part 1 ‖ 506 zero bytes      (964 bytes)
sealed      = de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f101112131415161718191a1bb2b403eb
              d2cfcf43af585b9383a13983ea48fb7cca6b952a40e045f0dc2f746a38e87ac8a42f68d98f42c1f48ef37cddbc8dc92b
              7d3cf1bb274b81d9352b2b78e2ea15caa462216458b47d1aa53b3fc26dcd0b760be850fb61e06e0421800712c49f827a
              a1a0f55ca995f26d22497b43fdc0f73923bf64fd1131042b2019a0d1bed394dfaa1a5da2a10b79745b3c4cb3b39840eb
              436e2494f367162d37e8668d1bca7d63f43cb25aa1221cab37b4dab18555f99719f3d5df937bc7aee7b42e140dfb2abc
              c26db69c79e98d3a8e3045a06813aa93414f6fca3476db7bcdc09f35005b249c79aa2f211b66c2c553628de5d7463028
              f4ccb906f44d0fcb948b097ef78d519ed11bc614e891195ec3a02a5fbb7a182f88a54ccd389e5a328f27191e28f1d487
              c50bf95ccaedd219dafec3e375cfd13c09f6f77a033c44c2d298fb80af2cda0b2daa053d03674ad76918a31d87b32808
              cd5f9b68aebb970196ff5bc796a6fa619b3243ca65f7dd80453d1800b97ebc057d0c8343d1d2c698419a598dded66fc1
              0307b5d2ac03fae30a6ba3f64aa12dcf69f1b3fcc08d93d4ac3236e0497bfd3c7ffff7c9161aa40d71c20062a17c2cff
              47df3bec9217806838a173e39e9a69d38bf99b8f377ec0d20824c19ad8228eb7bda129d8080c56e2b1893daadfbf6720
              a9eb37ecf41b21313e1f0c9bd5d7f15e53dd6e858b65d2620e444dba2c9f523e8794f39e02720fec1c1806c11bffdd27
              dcc83b52d300a9aa1b72418d06029608f9c9676b9ce8a944c9323803add112aff1c4abf8cff5893422e54ee7b1c1394c
              f962fa253825ca9a02b9c9b7d1f033d2db5d7f8e51c4bf0d3d59facd5582422abe253be0cf4a26b399c7dde58022bb80
              a868d0f8a6db1042a9d8f8652abb7167f8c4771270fd6edf18c5c886b75996edc1c630dc7adc575c5b37f0dc9190d810
              80b14f7ebef3c0b07683bdac983ba189185d148a072856d9a656c1e758ef85115d08148149e44735f9ea06534b368140
              145b60f8e1c8d681b516882f290a6a1cee84c999e33ac306c51f52580e87d61364a0de9345ad3f37f930298c4002f320
              38f6119ac3e7884bb6bd67cebfe672abc7d7d9c1e8d4be478712f23a6d86257cec6408bfe3bbcc0025ea01c69cfcdca9
              b1a11e64c62d945ccab27f7184a556cf123544a9b73826ea09d1976542ea3f2155d8e29cbf0bf5e542217b7d3ba8285c
              01fd041fc471763890b82ad3ac9cc9851b23cc8569385ee280df2c0f3d7fe001085d3bd76b3b9e7c855be593649436f0
              fe2f9e291071be36ca2475dcdfabab1d50f2b284ecf839f6f659a9715de0062973e62cb6b8df88363a963b96f2ab7bb6
              8c66990f4a258b1501e114d5c5945c5a
```

**Acknowledgement** (mail.md §3.2): `MailAck` = `0a104d4c4f4e49484b4a4544474641404342` (payload of type `ack`).

## Market (market.md §2 to §4, §6 and §6.1)

The store key (vendor) is the sample key; the buyer key is the second key. The rating key has
the Ed25519 seed byte *i* = `0x29 XOR i`. Prices are `{ currency "USD", amount 1250,
divisibility 2 }` = `0a0355534410e2091802`.

**Directory and coupon:**

```
market.moderators.BTC = H("ed3k v1 topic", 04 ‖ 32 zero bytes ‖ "market.moderators.BTC")[0..16) = 1175e89abbe3ec68c0799e2aeb728727
coupon "SAVE10"       = H("ed3k v1 market coupon", store key ‖ "SAVE10") = 0f5a1edf57f514f434ab1f57fb1700323a337a779fb497e1ccc925eaaa836b39
```

**Listing** `{ slug "mug", type PHYSICAL, title "Test mug", price, seq 1 }` (market.md §2.2, §2.3):

```
Listing     = 0a036d756710011a0854657374206d7567420a0a0355534410e2091802b80101
signed      = "ed3k v1 market doc" ‖ 6564336b6c737401 ‖ Listing      (58 bytes)
signature   = 05d298281fdc0c241e0438cccbff0f1afd41d0a53d47560559afaab8324991b7
              16c2135de1f3ad50a871307a9958bbbeeee736de8831cae38fa2cab2c60ad700
file        = magic ‖ MarketDoc { body, key, sigs }
            = 6564336b6c7374010a200a036d756710011a0854657374206d7567420a0a0355534410e2091802b801011220d75a9801
              82b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1a440801124005d298281fdc0c241e0438cccbff
              0f1afd41d0a53d47560559afaab8324991b716c2135de1f3ad50a871307a9958bbbeeee736de8831cae38fa2cab2c60a
              d700
              (146 bytes)
hash        = H("ed3k v1 market listing", file) = 28a1c67a3433cacbcbdea0d907b8f9af1cd03e078685b1b0a0f1869d4f6f8137
```

**Order** (market.md §4.2, §4.3). One item: the listing above, quantity 1, the rating key;
`method` DIRECT, `coin` `BTC`, `issued` = section `time` = the sample time, `total` the price.
The listing has no `shipping` and the item names none, so the order checks of market.md §4.3 would
refuse it: the vector covers encoding, hashes and signatures only:

```
rating key  = cb340cda6596a2a200ab67a24fac09b486a72790e0eb1f098750975792431752
Item        = 0a2028a1c67a3433cacbcbdea0d907b8f9af1cd03e078685b1b0a0f1869d4f6f813710013220cb340cda6596a2a200ab67a24fac09b486a72790e0eb1f098750975792431752
Order       = 0a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1292016564336b6c7374010a200a
              036d756710011a0854657374206d7567420a0a0355534410e2091802b801011220d75a980182b10ab7d54bfed3c96407
              3a0ee172f3daa62325af021a68f707511a1a440801124005d298281fdc0c241e0438cccbff0f1afd41d0a53d47560559
              afaab8324991b716c2135de1f3ad50a871307a9958bbbeeee736de8831cae38fa2cab2c60ad7001a460a2028a1c67a34
              33cacbcbdea0d907b8f9af1cd03e078685b1b0a0f1869d4f6f813710013220cb340cda6596a2a200ab67a24fac09b486
              a72790e0eb1f09875097579243175220012a034254436080e9b5d6066a0a0a0355534410e2091802
              (280 bytes)
order id    = H("ed3k v1 market order", buyer key ‖ Order) = 1788bab6c441684f18e6dac77c9034ba065b98389adcd9b9216d5b03692c29fa
signed      = "ed3k v1 market section" ‖ 32 zero bytes ‖ 01 ‖ time ‖ Order      (343 bytes)
signature   = 7c509a9795d9b1ea9898d5e0ac74c34ac8e54ade9a9066016791aa0b4feb6d97
              98dc3b3823077da77af11a5debda4cf111ade314898786d7720389fd7cf49a0d
Section     = 08011298020a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1292016564336b6c73
              74010a200a036d756710011a0854657374206d7567420a0a0355534410e2091802b801011220d75a980182b10ab7d54b
              fed3c964073a0ee172f3daa62325af021a68f707511a1a440801124005d298281fdc0c241e0438cccbff0f1afd41d0a5
              3d47560559afaab8324991b716c2135de1f3ad50a871307a9958bbbeeee736de8831cae38fa2cab2c60ad7001a460a20
              28a1c67a3433cacbcbdea0d907b8f9af1cd03e078685b1b0a0f1869d4f6f813710013220cb340cda6596a2a200ab67a2
              4fac09b486a72790e0eb1f09875097579243175220012a034254436080e9b5d6066a0a0a0355534410e20918021a203d
              4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c2244080112407c509a9795d9b1ea9898d5
              e0ac74c34ac8e54ade9a9066016791aa0b4feb6d9798dc3b3823077da77af11a5debda4cf111ade314898786d7720389
              fd7cf49a0d2880e9b5d606
              (395 bytes)
```

**Market frame** carrying the `ORDER`, `id` `1112131415161718`, from the buyer to the store; `head` = the
chain hash of the `ORDER`, which is the order id:

```
Market      = 09181716151413121112203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c1a20d75a98
              0182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a22201788bab6c441684f18e6dac77c9034ba06
              5b98389adcd9b9216d5b03692c29fa2a8b0308011298020a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa623
              25af021a68f707511a1292016564336b6c7374010a200a036d756710011a0854657374206d7567420a0a0355534410e2
              091802b801011220d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1a440801124005d2
              98281fdc0c241e0438cccbff0f1afd41d0a53d47560559afaab8324991b716c2135de1f3ad50a871307a9958bbbeeee7
              36de8831cae38fa2cab2c60ad7001a460a2028a1c67a3433cacbcbdea0d907b8f9af1cd03e078685b1b0a0f1869d4f6f
              813710013220cb340cda6596a2a200ab67a24fac09b486a72790e0eb1f09875097579243175220012a034254436080e9
              b5d6066a0a0a0355534410e20918021a203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af466
              0c2244080112407c509a9795d9b1ea9898d5e0ac74c34ac8e54ade9a9066016791aa0b4feb6d9798dc3b3823077da77a
              f11a5debda4cf111ade314898786d7720389fd7cf49a0d2880e9b5d6064a201788bab6c441684f18e6dac77c9034ba06
              5b98389adcd9b9216d5b03692c29fa
              (543 bytes)
```

**The chain on.** Each section signed over `"ed3k v1 market section" ‖ prev ‖ kind ‖ time ‖ body`;
the next `prev` = `H("ed3k v1 market chain", prev ‖ kind ‖ key ‖ time ‖ body)`. `CONFIRM`
(vendor, sample time + 600, `chain` = `bc1qtestaddress`, `total` the price), `PAYMENT` (buyer,
+ 1,200, `coin` `BTC`, `txids` `txid-0001`, `amount` 25,000), `FULFILL` (vendor, + 3,600, one
`Delivery { carrier "Post", tracking "TRACK1" }`, `rating_sigs` one `RatingKeySig` holding the rating signature of item 0):

```
CONFIRM     prev = order id
Confirm     = 0a0f6263317174657374616464726573731a0a0a0355534410e2091802
signed      = (92 bytes)
signature   = 552240c95ecdf64632cf5715a9e63f3c9d50a36a246a1b3247ec482ee725ff6b
              1f5fa4b335a9b057f14a45f889c62dd3c57067f7f5fb528a32e1c3a4284cb602
Section     = 0802121d0a0f6263317174657374616464726573731a0a0a0355534410e20918021a20d75a980182b10ab7d54bfed3c9
              64073a0ee172f3daa62325af021a68f707511a224408011240552240c95ecdf64632cf5715a9e63f3c9d50a36a246a1b
              3247ec482ee725ff6b1f5fa4b335a9b057f14a45f889c62dd3c57067f7f5fb528a32e1c3a4284cb60228d8edb5d606
              (143 bytes)

PAYMENT     prev = dc1db6e87346637a30197486b302891450049ba2020c81c297a132ef4330a287
Payment     = 0a034254431209747869642d3030303118a8c301
signed      = (83 bytes)
signature   = ff3b9f1ee8f4c7519ab256e66b6b125f13168bbde54f732c74d67343ebd53eec
              5879f3b2d7e158ad9630169cb4f8f5189e4d27eca157ca338e3ec2050abac309
Section     = 080512140a034254431209747869642d3030303118a8c3011a203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4
              968cc0cd55f12af4660c224408011240ff3b9f1ee8f4c7519ab256e66b6b125f13168bbde54f732c74d67343ebd53eec
              5879f3b2d7e158ad9630169cb4f8f5189e4d27eca157ca338e3ec2050abac30928b0f2b5d606
              (134 bytes)

FULFILL     prev = 47e71c146327a432f232a881b0ed9dbc0db649271096121792a5a7de805b58b0
rating_sig  = Ed25519 by the vendor over "ed3k v1 market rating key" ‖ order id ‖ 00000000 ‖ listing hash ‖ rating key      (125 bytes)
            = 1516f9aa6381654c1100cbd5720dd7d629879bb8dec54d5ed4fa15138889a4ff
              a656e5bb94ece2afe70a467fa4eeafb22c0c035f10fe8b3f9fbd3d5ad513fb01
Fulfill     = 0a0e0a04506f73741206545241434b3122460a44080112401516f9aa6381654c1100cbd5720dd7d629879bb8dec54d5e
              d4fa15138889a4ffa656e5bb94ece2afe70a467fa4eeafb22c0c035f10fe8b3f9fbd3d5ad513fb01
signed      = (151 bytes)
signature   = 8f3c5e01d6236e848789cbe8df4b1d4c3004e231418a8e8987373caa14fbcbbb
              9093143df0fb6de01172af88264e5d0531cec29bef17eebce941a7ebd9a76107
Section     = 080612580a0e0a04506f73741206545241434b3122460a44080112401516f9aa6381654c1100cbd5720dd7d629879bb8
              dec54d5ed4fa15138889a4ffa656e5bb94ece2afe70a467fa4eeafb22c0c035f10fe8b3f9fbd3d5ad513fb011a20d75a
              980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a2244080112408f3c5e01d6236e848789cbe8
              df4b1d4c3004e231418a8e8987373caa14fbcbbb9093143df0fb6de01172af88264e5d0531cec29bef17eebce941a7eb
              d9a76107289085b6d606
              (202 bytes)
next prev   = c3be24b0126632df0d95c13635f788c9604d7e2227848d85bcffcd449c1d3eb1
```

Buyer's `MarketAck` on taking the `FULFILL`: `have` 4, `head` = the chain hash of the `FULFILL`
(the `next prev` above). The vendor acts on it once `head` is that value (market.md §4.2):

```
MarketAck   = 10042a20c3be24b0126632df0d95c13635f788c9604d7e2227848d85bcffcd449c1d3eb1
              (36 bytes)
```

**Rating** of item 0, `overall` 5, `review` `good mug`, `issued` one day after the sample time,
`listing` the listing hash, `vendor_sigs` the rating signature of item 0, signed by the rating key (market.md §6):

```
Rating      = 0a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a12201788bab6c441684f18e6dac7
              7c9034ba065b98389adcd9b9216d5b03692c29fa2244080112401516f9aa6381654c1100cbd5720dd7d629879bb8dec5
              4d5ed4fa15138889a4ffa656e5bb94ece2afe70a467fa4eeafb22c0c035f10fe8b3f9fbd3d5ad513fb012a036d756730
              055a08676f6f64206d756760808cbbd6067a2028a1c67a3433cacbcbdea0d907b8f9af1cd03e078685b1b0a0f1869d4f
              6f8137
              (195 bytes)
signed      = "ed3k v1 market doc" ‖ 6564336b72617401 ‖ Rating      (221 bytes)
signature   = 1795571e28db0f0a91141c611b8b162a7a0229348388b71991a2680076f12fac
              144e34b56224b8c2e309871928d2f56ff1124170f04c32e73bf4bfd40b813303
file        = 6564336b726174010ac3010a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a122017
              88bab6c441684f18e6dac77c9034ba065b98389adcd9b9216d5b03692c29fa2244080112401516f9aa6381654c1100cb
              d5720dd7d629879bb8dec54d5ed4fa15138889a4ffa656e5bb94ece2afe70a467fa4eeafb22c0c035f10fe8b3f9fbd3d
              5ad513fb012a036d756730055a08676f6f64206d756760808cbbd6067a2028a1c67a3433cacbcbdea0d907b8f9af1cd0
              3e078685b1b0a0f1869d4f6f81371220cb340cda6596a2a200ab67a24fac09b486a72790e0eb1f098750975792431752
              1a44080112401795571e28db0f0a91141c611b8b162a7a0229348388b71991a2680076f12fac144e34b56224b8c2e309
              871928d2f56ff1124170f04c32e73bf4bfd40b813303
              (310 bytes)
```

**Moderator rating key** (market.md §6.1). The moderator key has the Ed25519 seed byte *i* =
`0x71 XOR i`; the buyer's `mod_rating_key` the seed byte *i* = `0x3b XOR i`; `party` 1 (buyer).
The order id is the one above, for the vector only (that order is `DIRECT`):

```
moderator   = 2c5e2331a2942dae01634fa1498ceace2ddb1058979c8e476ca5c565561e32aa
mod rating key = d650e4df3f2c7da1835dc173d87da1356d20882cfee3cd77ac9cc7f0a5904cfa
signed      = "ed3k v1 market moderator rating key" ‖ order id ‖ 01 ‖ mod rating key      (100 bytes)
signature   = c66f92ed2af21eaf7c0af21c50c9a4ed3e0632aa7f6c4262ab423dfbc1611f48
              6325e43b06514990739a4af37b7baf4f14d55a8aacfa5a7640f2e809d0d51d09
RatingKeySig = 0a4408011240c66f92ed2af21eaf7c0af21c50c9a4ed3e0632aa7f6c4262ab423dfbc1611f486325e43b06514990739a
              4af37b7baf4f14d55a8aacfa5a7640f2e809d0d51d09
              (70 bytes)
```

## Room gateway (gateway.md §1.1, §2, §3)

The room is the private room of *Rooms*. The thin client's member key, and its node key, is the
second key; the gateway is the node of the sample key, `cf617f4479e97358c9d31741900a90ae`. The sample
key is the room key there as well; the reuse is for the vectors only. Sample time as in *Rooms*,
day 20739, epoch 691.

**Delegation** (gateway.md §3), signed by the member key:

```
signed       = "ed3k v1 room delegation" ‖ room ‖ member key ‖ gateway key ‖ issued ‖ not_after      (119 bytes)
issued       = 000000006acd7480
not_after    = 000000006ad6af00      issued + 7 d
signature    = 5df5830f7062ebe04f554b993d84421eeaaf24449ca7d69d7677ad96f38acf7e
               58fb24935b8239064f00dda5d594a90af7bfdc61542489ab90687378df92c303
GwDelegation = 0a10d867a3bb17dd844da2d0a0a09594560f12203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f1
               2af4660c1a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a2080e9b5d6062880deda
               d6063244080112405df5830f7062ebe04f554b993d84421eeaaf24449ca7d69d7677ad96f38acf7e58fb24935b823906
               4f00dda5d594a90af7bfdc61542489ab90687378df92c303
               (168 bytes)
```

**Delegated presence** (gateway.md §3.2). `Presence { issued = time, expires = time + 15 min,
nick "phone", member = member key }`, signed by the gateway's key; `key` is the member key:

```
RoomBody     = 22350880e9b5d6061084f0b5d6061a0570686f6e653a203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0
               cd55f12af4660c
signed       = "ed3k v1 room item" ‖ room ‖ RoomBody      (88 bytes)
signature    = b5063fe2133e5588717908df400d709973ce0827ed5dd66c9b4a614676a36a61
               1f5c135d6b36748148e32a5c46081e1682dcb9acd6635fa45767ba77563e4e0d
RoomItem     = 0a3722350880e9b5d6061084f0b5d6061a0570686f6e653a203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec496
               8cc0cd55f12af4660c12203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c1a44080112
               40b5063fe2133e5588717908df400d709973ce0827ed5dd66c9b4a614676a36a611f5c135d6b36748148e32a5c46081e
               1682dcb9acd6635fa45767ba77563e4e0d22a8010a10d867a3bb17dd844da2d0a0a09594560f12203d4017c3e843895a
               92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c1a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa6
               2325af021a68f707511a2080e9b5d6062880dedad6063244080112405df5830f7062ebe04f554b993d84421eeaaf2444
               9ca7d69d7677ad96f38acf7e58fb24935b8239064f00dda5d594a90af7bfdc61542489ab90687378df92c303
               (332 bytes)
```

**Delegated closed-room proof** (gateway.md §3.2), sent by the gateway (`cf617f4479e97358c9d31741900a90ae`) to the
peer of the second key (`017da93e9fc9e3079a462d8b461dfc9b`) on behalf of `member key`, at minute 29864160:

```
signed       = "ed3k v1 room delegated proof" ‖ room ‖ member key ‖ gateway node ID ‖ peer node ID ‖ 0000000001c7b0e0      (116 bytes)
signature    = 6b991f2d7d440cfb59e9ae7b3cc805d992a39f1fa5bfa338e94a72d78abacbd7
               ae5ba5861c616c5901f50a5809a4a5e26bfb2ac0010c8afe0540c2b3685e5e07
RoomProof    = 08e0e19e0e1244080112406b991f2d7d440cfb59e9ae7b3cc805d992a39f1fa5bfa338e94a72d78abacbd7ae5ba5861c
               616c5901f50a5809a4a5e26bfb2ac0010c8afe0540c2b3685e5e07
               (75 bytes)
```

**Account puzzle** (gateway.md §1.1), at 13 bits:

```
password = account key ‖ gateway node ID ‖ 000002b3 ‖ nonce      (60 bytes)
salt     = "ed3k v1 gw puzzle", t = 1, m = 65536 KiB, p = 1, 32 bytes out, Argon2id version 0x13

nonce 0000000000000000: out = 6d528dddc0b71d3a232cb6aa2b913dd38f9e376852c0cd50d669079866fa7ba5      1 zero bits, not valid
nonce 00000000000019a9: out = 0003a31a626f17e8c399b2edae10837f27f01984b79b1d0c74c7ddd3a6cbde34      14 zero bits, valid
```

The second nonce is the lowest one, counted as a big-endian number from 1, that gives 13 zero
bits. The first `GwRequest` with it, `{ seq = 1, hello { nonce, epoch, paged = true } }`, as a
frame; type 64 takes a two-byte tag (Protocol.md §5.1):

```
frame        = 8001120801120e09a91900000000000010b3052801
```

## Hoster proxy (proxy.md §4, §6.2 and §9)

The proxy is the node of the sample key (`d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`). Sample day is `20739` (`00005103`), `expires`
`1791936000`.

**Proxy ad** (proxy.md §9) for `example.com`: `floor` = 3,000,000 µ/MiB, `max_size` = 1 GiB,
`quota` = 10 GiB, `resumable` = true:

```
target      = H("ed3k v1 proxy", "example.com")[0..16) = 5237c9f9b9485e7fe17dbc339f4841fe
ProxyAd     = 0a0b6578616d706c652e636f6d10c08db7011880808080042080808080282801
              (32 bytes)
Record      = { expires = 1791936000, proxy = ProxyAd }
            = 08808cbbd60672200a0b6578616d706c652e636f6d10c08db7011880808080042080808080282801
              (40 bytes)
signed      = "ed3k v1 record" ‖ 11 (PROXY) ‖ target ‖ Record      (71 bytes)
signature   = b9c5229c319c0d3e7c06ce7ebd3c101abe2e850d61e273c53886f8f4f117e713
              5ad4fe1468aeb5514b88c84e7a5d51017ee134a3663752776aa07f885ae09703
Signed      = 0a2808808cbbd60672200a0b6578616d706c652e636f6d10c08db70118808080800420808080802828011a4408011240
              b9c5229c319c0d3e7c06ce7ebd3c101abe2e850d61e273c53886f8f4f117e7135ad4fe1468aeb5514b88c84e7a5d5101
              7ee134a3663752776aa07f885ae09703
              (112 bytes)
```

**Piece commitment** (proxy.md §6.2) for the 16-byte sample file at `https://example.com/file.bin`
(`canonical` = `example.com/file.bin`), piece `index` = 0, `day` = 20739. For a file of one block
or less, `cv` and `blocks` are both the file's root; `index` = 0 is default and omitted:

```
link id     = H("ed3k v1 url", "example.com/file.bin") = ff7144678641361e3f5d3b272ee5d9676d87801bde909c057a5f72c1f2512b41
signed      = "ed3k v1 proxy commit" ‖ link id ‖ 0000000000000010 ‖ 00000000 ‖ 00005103 ‖ cv      (100 bytes)
signature   = bcd2c9ed4853f6bc88fe1cf065d375d53a067c77470db4a6762cc2931b6aa98e
              1634e1df2e03e7de945f6147b083734f0d1c43011d8f9af6f545a2549d97b602
PieceCommit = { index = 0, cv = root, blocks = root, sigs, day = 20739 }
            = 1220453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48fc4a0e9bc3e3941a20453b9482e0d4f14e084be18f
              10b4b16b0f61bfa2ffae0f6e48fc4a0e9bc3e394224408011240bcd2c9ed4853f6bc88fe1cf065d375d53a067c77470d
              b4a6762cc2931b6aa98e1634e1df2e03e7de945f6147b083734f0d1c43011d8f9af6f545a2549d97b6022883a201
              (142 bytes)
```
## Routed services (service.md §1, §4.4, §4.5, §5.1)

The provider is the node of the sample key, node ID `cf617f4479e97358c9d31741900a90ae`; the consumer, and its balance key,
is the second key, node ID `017da93e9fc9e3079a462d8b461dfc9b`. The reuse of the second key as balance key is for the vectors
only. Sample time as in *Room gateway*, day 20739, epoch 691.

**Targets** (§1). `svc` = `"jsonrpc/eth@1"`, shard = provider node ID[0] mod 8 = 7:

```
target, shard 7  = H("ed3k v1 service", svc ‖ 07)[0..16) = cc298f6b2818804d98128a444f76785c
target, shard 0  = H("ed3k v1 service", svc ‖ 00)[0..16) = b2dc533af1e7002f5e9cb96b499c82e4
```

**Ad** (§5.1). `Record { expires = time + 5 h, service = ServiceAd { svc, unit = CALL, price = 2,000,
ahead = 8, max_units = 1, calls_max = 8, pay = 1 (CREDIT), hold_units = 160 } }`, kind 18, signed by
the provider under the shard-7 target:

```
Record       = 08d0f5b6d6067a1f0a0d6a736f6e7270632f6574684031100118d00f200828013008580170a001
               (39 bytes)
signed       = "ed3k v1 record" ‖ 12 ‖ target ‖ Record      (70 bytes)
signature    = 4facede946684786a80d13e6bdc39ffc0403bc543248d1560ce1060db14feb1d
               06887c40b6c34dcfcf21697d1b336c702bb8e90daa83347d1bb278691266fb0f
Signed       = 0a2708d0f5b6d6067a1f0a0d6a736f6e7270632f6574684031100118d00f200828013008580170a0011a44080112404f
               acede946684786a80d13e6bdc39ffc0403bc543248d1560ce1060db14feb1d06887c40b6c34dcfcf21697d1b336c702b
               b8e90daa83347d1bb278691266fb0f
               (111 bytes)
```

**Balance key proof** (§4.4), by the balance key:

```
signed       = "ed3k v1 svc account" ‖ provider node ID ‖ consumer node ID ‖ 00005103      (55 bytes)
account_sigs = Signature{alg 1}, sig = 983c7fa4f75808e6ec2ec85186db71bd9dcc00741d199cebce7f61b4b294c001
               290e524cdd254f5ef742a2d873f7c9f52080842889be0b0562cea4d33e595004
```

**Free-use puzzle** (§4.5), at 8 bits:

```
password = consumer node key ‖ provider node ID ‖ 000002b3 ‖ nonce      (60 bytes)
salt     = "ed3k v1 svc puzzle", t = 1, m = 65536 KiB, p = 1, 32 bytes out, Argon2id version 0x13

nonce 0000000000000000: out = 404cb71f62ba4bb254399e2c244c7080cdcf5d9556f45fd257629572ef2ddc85      1 zero bits, not valid
nonce 0000000000000003: out = 007c43f1f01aaad7e8a9bc395e163ed607da99898a59956a7592bb29d6efe440      9 zero bits, valid
```

The second nonce is the lowest one, counted from 1, that gives 8 zero bits; nonce 0 means none
and is never valid.

## zstd (§5.3 and §12.3)

libzstd 1.5.7 (`zstd-safe` 8.1.0). Block header = 3 bytes little-endian: bit 0 last,
bits 1–2 type (0 raw, 1 RLE, 2 compressed), bits 3–23 size.

Encoder: level 3, `windowLog` 20, magicless, no checksum, no content size, no dictionary ID.
Input = the sample file 8 times (128 B).

```
frame (28 B) = 0000bd0000806564336b207465737420766563746f720100daa47309
        00   descriptor: no content size, no single segment, no checksum, no dictionary ID
        00   window descriptor: 1 KiB (libzstd shrinks the window to the input)
        bd0000   block header: last, compressed, 23 B
```

Another encoder, version or level may write other bytes; what counts is that the frame decodes
to the input and the header keeps the profile. The frame starts with no `28 b5 2f fd`.

Hand-built frames, read with a limit of 1 MiB (a frame body, §5.3):

| Case | Frame | Expected | libzstd |
|---|---|---|---|
| raw block, 1 KiB window | `00008100006564336b207465737420766563746f72` | sample file | 16 B, BLAKE3 `453b9482e0d4f14e` |
| RLE block: 64 × `61` | `000003020061` | 64 B `61` | 64 B, BLAKE3 `472c51290d607f10` |
| content size 16 + checksum (single segment) | `24108100006564336b207465737420766563746f72d4f3d754` | sample file (accepted) | 16 B, BLAKE3 `453b9482e0d4f14e` |
| dictionary ID 0 written | `0100008100006564336b207465737420766563746f72` | sample file (accepted) | 16 B, BLAKE3 `453b9482e0d4f14e` |
| window 1 MiB | `00508100006564336b207465737420766563746f72` | sample file (accepted) | 16 B, BLAKE3 `453b9482e0d4f14e` |
| standard frame: magic `28b52ffd` first | `28b52ffd00008100006564336b207465737420766563746f72` | `MALFORMED`: reserved bit 3 of `28` | refused (Unsupported frame parameter) |
| window 2 MiB | `00588100006564336b207465737420766563746f72` | `MALFORMED` | refused (Frame requires too much memory for decoding) |
| dictionary ID 1 | `0100018100006564336b207465737420766563746f72` | `UNSUPPORTED` (no dictionary held) | refused (Dictionary mismatch) |
| one byte after the frame | `00008100006564336b207465737420766563746f7200` | `MALFORMED` | refused (bytes after the frame) |
| bad checksum | `24108100006564336b207465737420766563746f72d5f3d754` | `MALFORMED` | refused (Restored data doesn't match checksum) |
| 9 RLE blocks of 128 KiB | `0050020010610200106102001061020010610200106102001061020010610200106103001061` | `MALFORMED`: output > 1 MiB | refused (output above limit) |

The last frame is `00 50` ‖ (`02 00 10 61`) × 8 ‖ `03 00 10 61`. As a `Block` (§12.3) the raw-block
frame is read with `plain = 16`; `plain` 15 or 17 is a protocol fault:

| `plain` | Expected | libzstd |
|---|---|---|
| 16 | sample file | 16 B |
| 15 | protocol fault | refused (output above limit) |
| 17 | protocol fault | 16 B ≠ `plain` |
