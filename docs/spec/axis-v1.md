# AXIS v1 Core Protocol Specification

This v1 draft describes the implementation in `core/` as of 2026-12-11. The [test vectors](axis-v1-vectors.txt) are checked byte for byte by `make test`.

This document specifies the wire protocol. Implementations that follow it and reproduce the test vectors should interoperate with `core/`.

## 1. Scope

AXIS v1 establishes an authenticated, forward-secret encrypted IP tunnel over UDP between two nodes with long-term X25519 identities. The handshake uses hybrid key establishment.

The protocol covers a three-message handshake, cookies for denial-of-service resistance, data packets and replay protection, multiple lanes for parallel processing and multiple outer flows, and a device state machine for peers, rekeying, retransmissions, keepalives, and roaming. Cryptokey routing binds inner address prefixes to peer identities.

Inner address assignment, NAT traversal, relaying, configuration distribution, multi-hop routing, and identity management are outside the scope of v1.

## 2. Notation

- Integers use little-endian encoding. `LE32(x)` and `LE64(x)` encode 4 and 8 bytes, respectively.
- `a || b` denotes byte-string concatenation. `x[i..j)` denotes bytes at offsets i through j−1.
- String constants are ASCII bytes without a terminating zero.
- `0^n` denotes n zero bytes.

## 3. Cryptographic primitives

| Name | Definition |
|---|---|
| `DH(sk, pk)` | X25519 (RFC 7748). Clamp the private key before use with `sk[0] &= 248; sk[31] &= 127; sk[31] \|= 64`. An all-zero result from a low-order input causes the operation to fail. |
| `KEM` | ML-KEM-768 (FIPS 203). The public key, private key, ciphertext, and shared secret are 1184, 2400, 1088, and 32 bytes, respectively. KeyGen uses 64 random bytes `d \|\| z`. Encaps uses 32 random bytes `m`. |
| `HASH(x)` | SHA3-256 |
| `HMAC(k, x)` | HMAC (RFC 2104) with SHA3-256 and a 136-byte block size, the SHA3-256 rate. |
| `MIX(ck, x)` | `HMAC(HMAC(ck, x), 0x01)`, the first output of Noise's HKDF. Returns the next chaining key. |
| `OKEY(ck, label)` | `HMAC(ck, label)`. Derives a 32-byte output key from the chaining key. |
| `MAC16(k, x)` | The first 16 bytes of `HMAC(k, x)`. |
| `AEAD(k, n, ad, p)` | AES-256-GCM with the 96-bit nonce `0^4 \|\| LE64(n)`. Returns the ciphertext followed by a 16-byte tag. |

The construction string is fixed.

```
CONSTRUCTION = "AXIS v1 KEM-first ML-KEM-768 X25519 AES-256-GCM SHA3-256"
```

## 4. Identity and peer configuration

- A node's identity consists of a clamped X25519 private key `S` and the public key `P = DH(S, 9)`.
- Peer configuration includes the peer's public key, an optional 32-byte preshared key `psk` that defaults to `0^32`, and an optional endpoint.
- For a session with responder public key `P_R`, both peers derive the following values.

```
ck0      = HASH(CONSTRUCTION || P_R)
mac1_key = HASH("mac1----" || P_R)
cookie_key = HASH("cookie--" || P_R)
```

The `mac1` tags on all three handshake messages and the key used to protect COOKIE replies derive from the responder's public key alone. The initiator's identity first appears in encrypted form in the third handshake message.

## 5. Message formats

The first four bytes are the one-byte message type, version `0x01`, and two zero bytes. The receiver checks the message type and its length rule before processing the message. It silently discards invalid messages.

| Type | Name | Length (bytes) | Direction |
|---|---|---|---|
| 1 | HELLO (msg1) | 1224 | Initiator I → responder R |
| 2 | RESP (msg2) | 1220 | R → I |
| 3 | COOKIE | 48 | Receiver under load → sender of the triggering message |
| 4 | DATA | ≥ 32 | Both directions |
| 5 | CONF (msg3) | 196 | I → R |

The fixed-size handshake and COOKIE messages fit within a 1232-byte UDP payload, the budget for a 1280-byte IPv6 packet with a base IPv6 header and a UDP header. DATA messages carry variable-length payloads.

### 5.1 HELLO (1224 bytes)

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | `01 01 00 00` |
| 4 | 4 | `sidi`, the nonzero initiator session index selected by I |
| 8 | 1184 | `EK`, the initiator's ephemeral ML-KEM-768 public key |
| 1192 | 16 | `mac1` |
| 1208 | 16 | `mac2` |

### 5.2 RESP (1220 bytes)

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | `02 01 00 00` |
| 4 | 4 | `sidr`, the nonzero responder session index selected by R |
| 8 | 4 | Echoed `sidi` |
| 12 | 32 | `ER`, the responder's ephemeral X25519 public key |
| 44 | 1088 | `CT`, the ML-KEM ciphertext encapsulated to `EK` |
| 1132 | 56 | `biscuit = LE64(no) \|\| AEAD(…)` as defined in §6.2 |
| 1188 | 16 | `mac1` |
| 1204 | 16 | `mac2` |

### 5.3 CONF (196 bytes)

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | `05 01 00 00` |
| 4 | 4 | `sidi` |
| 8 | 4 | `sidr` |
| 12 | 56 | `biscuit`, returned unchanged |
| 68 | 32 | `EI`, the initiator's ephemeral X25519 public key |
| 100 | 48 | `st`, the initiator's encrypted static public key (32 bytes plus a 16-byte tag) |
| 148 | 16 | `auth`, the AEAD tag for an empty plaintext |
| 164 | 16 | `mac1` |
| 180 | 16 | `mac2` |

### 5.4 COOKIE (48 bytes)

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | `03 01 00 00` |
| 4 | 4 | Receiver index copied from bytes at offsets 4 through 7 of the triggering message (`sidi` in HELLO and CONF) |
| 8 | 8 | `nonce` as LE64 |
| 16 | 32 | `AEAD(cookie_key, nonce, triggering_mac1, cookie)`, consisting of 16 bytes of ciphertext and a 16-byte tag |

### 5.5 DATA (16 + n + 16 bytes)

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | `04 01 00 00` |
| 4 | 4 | Receiver index (the receiving peer's local index) |
| 8 | 8 | `counter` as LE64, with the lane in the high 8 bits and the sequence number in the low 56 bits |
| 16 | n | Ciphertext of an inner IP packet. When n is zero, the packet is a keepalive or confirmation. |
| 16+n | 16 | Authentication tag |

`DATA = hdr || AEAD(k, counter, hdr, inner_packet)`. The first 16 bytes form `hdr`. The message type, version, receiver index, and counter are authenticated as associated data. The counter also supplies the AEAD nonce value.

## 6. Handshake

### 6.1 Initiator sends HELLO

```
(EK, dk) = KEM.KeyGen(d || z)                 ; 64 random bytes
msg1[0..1192) = 01 01 00 00 || LE32(sidi) || EK
ck1 = MIX(ck0, msg1[0..1192))
mac1 = MAC16(mac1_key, msg1[0..1192))         ; see §7 for mac2
```

I saves `(sidi, ck1, dk)` and waits up to 5 seconds for RESP before a retry.

### 6.2 Responder sends RESP

On receiving HELLO, R checks `mac1` and silently drops the message if the check fails. When under load, R also applies the cookie check in §7. It then computes the response.

```
no  = next biscuit number                    ; increases monotonically without reuse within a process
eR  = clamp(HMAC(bkey, "axis eph" || LE64(no))) ; bkey is the current biscuit key
ER  = DH(eR, 9)
(CT, k_kem) = KEM.Encaps(EK; m)               ; 32 random bytes
msg2[0..1132) = 02 01 00 00 || LE32(sidr) || LE32(sidi) || ER || CT
ck1 = MIX(ck0, msg1[0..1192))
ck2 = MIX(ck1, msg2[0..1132))
ck3 = MIX(ck2, k_kem)
biscuit = LE64(no) || AEAD(bkey, no, LE32(sidr) || LE32(sidi), ck3)   ; 8 + 32 + 16 = 56
mac1 = MAC16(mac1_key, msg2[0..1188))
```

R keeps no per-handshake state at this stage. The biscuit carries `ck3` and the number needed to recompute `eR` with `bkey`.

R rotates the biscuit key every 120 seconds and retains the current and previous keys.

### 6.3 Initiator sends CONF

I checks that the RESP's `sidi` identifies a pending handshake and verifies `mac1` with the same `mac1_key`. It then computes CONF.

```
ck2 = MIX(ck1, msg2[0..1132))
k_kem = KEM.Decaps(dk, CT);  ck3 = MIX(ck2, k_kem)
eI = clamp(random(32));  EI = DH(eI, 9)
ck4 = MIX(ck3, biscuit)                               ; original 56 bytes
ck5 = MIX(ck4, msg3[0..12) || EI)                     ; header, sidi, sidr, EI
ck6 = MIX(MIX(ck5, DH(eI, ER)), DH(eI, P_R))          ; ee, es
st  = AEAD(OKEY(ck6, "static"), 0, ck6, P_I)          ; 48 bytes
ck7 = MIX(ck6, st)
ck8 = MIX(MIX(MIX(ck7, DH(S_I, ER)), DH(S_I, P_R)), psk)  ; se, ss, psk
auth = AEAD(OKEY(ck8, "auth"), 0, ck8, empty)          ; 16-byte tag
K_ir = OKEY(ck8, "i->r");  K_ri = OKEY(ck8, "r->i")
mac1 = MAC16(mac1_key, msg3[0..164))
```

I installs the new keypair with local index `sidi` and remote index `sidr`. It waits for the first DATA packet from R protected by that keypair before using it to send DATA (§8.3).

### 6.4 Responder completes the handshake

R processes CONF in the following order. A failed check causes a silent drop, except when the cookie check explicitly sends a COOKIE reply (§7).

1. Verify `mac1`.
2. Treat an already accepted biscuit number `no` as a retransmission (§8.3).
3. Apply the cookie check when under load.
4. Try opening the biscuit with the current and then the previous biscuit key, using `LE32(sidr) || LE32(sidi)` as associated data. Recover `ck3` and recompute `eR` using the same key.
5. Compute `ck4–ck6` as in §6.3, using `ee = DH(eR, EI)` and `es = DH(S_R, EI)`, and decrypt `st` to get `P_I`.
6. Check that `P_I` identifies a configured peer and that `sidr` does not collide with an existing index.
7. Compute `ck7` and `ck8`, using `se = DH(eR, P_I)` and `ss = DH(S_R, P_I)`, and verify `auth`.
8. Record `no` for replay protection and install the keypair with local index `sidr`, remote index `sidi`, transmit key `K_ri`, and receive key `K_ir`.
9. Immediately send an **empty DATA packet** under the new keypair to confirm the handshake.

### 6.5 Security properties

The [symbolic handshake model](../../formal/axis_hs3.pvm) uses ProVerif and the Dolev–Yao attacker model. The modeled properties include the following.

- Confidentiality in both directions.
- Forward secrecy against later compromise of both static private keys for completed sessions, subject to biscuit-key erasure.
- Resistance to harvest-now, decrypt-later attacks that later compromise all X25519 private keys.
- Session security under a live compromise of X25519 when the peers use a PSK, and when ML-KEM alone is compromised.
- Mutual authentication as non-injective agreement on identities, both session indices, and session keys, including in the presence of compromised third parties. The model also excludes unknown key-share attacks.

Forward secrecy depends on erasing the biscuit key, which may take up to 4 minutes. Authentication relies on classical X25519. A live compromise of X25519 permits peer impersonation in the absence of a PSK.

## 7. Cookies and denial-of-service resistance

- Every handshake message carries a **mac1** tag keyed with the responder's `mac1_key`. A sender needs R's public key to produce a message that passes this check.
- **mac2** is `MAC16(cookie, msg[0..mac2_off))`. Set it to `0^16` in the absence of a valid cookie. A received cookie is valid for 120 seconds.
- Each implementation determines when it is **under load**. The reference implementation measures responder handshake capacity at startup and enters this state when it receives more than half that number of handshake messages in one second. Under load, HELLO and CONF need a valid `mac2` bound to the source address. On failure, send COOKIE without doing any public-key operations.

```
cookie = MAC16(cookie_secret, source_address_bytes)  ; rotate cookie_secret every 120 seconds
reply  = 03 01 00 00 || triggering_msg[4..8) || LE64(nonce) || AEAD(cookie_key, nonce, triggering_mac1, cookie)
nonce  starts at a random value and increments for each reply
```

- On receiving COOKIE, the receiver index must identify an outstanding HELLO or a CONF awaiting confirmation. Open the reply with `cookie_key`, using the last transmitted `mac1` as associated data. Immediately retransmit the same handshake message with a fresh `mac2`. A COOKIE reply only changes the `mac2` on the next attempt.
- The source address byte representation is implementation-defined and must be consistent within a responder. The reference implementation uses a 28-byte `sockaddr_in6`.

## 8. Device state

### 8.1 Indices and key slots

- Each local index is random, nonzero, and unique on the node. It identifies either a pending initiator handshake or a keypair.
- Each peer has up to six keypair slots. Up to three are active at a time. `cur` is used for sending, `prev` is the previous keypair still accepted for receiving, and `next` is an installed keypair from a locally initiated handshake awaiting confirmation. Install into an empty slot first. If all slots are occupied, reuse the oldest inactive slot that is available.

### 8.2 Timers and limits

| Name | Value | Behavior |
|---|---|---|
| REKEY_AFTER_TIME | 120 s | When `cur` reaches this age, the original initiator starts a rekey on its next data transmission. |
| TAKEOVER_TIME | 165 s | Either side may initiate a rekey when `cur` reaches this age. |
| REJECT_AFTER_TIME | 180 s | Keypairs at or beyond this age are ineligible for sending and receiving. |
| REKEY_TIMEOUT | 5 s | Retransmit an unanswered HELLO or CONF. |
| REKEY_ATTEMPT_TIME | 90 s | Abandon the handshake attempt at this deadline. Try again when there is more data to send. |
| KEEPALIVE | 10 s | Passive keepalive delay. The dead-peer interval is KEEPALIVE + REKEY_TIMEOUT, or 15 s. |
| Biscuit key and cookie secret | 120 s | Rotate on schedule even with no traffic. A biscuit key may remain usable for up to 240 s. |
| Keypair erasure | At REJECT_AFTER_TIME | Expired keypairs become unusable. Wipe them from memory once they are no longer held by a worker. |
| Per-lane sequence number | Rekey at 2^52, reject at 2^56 − 2^13 | In practice the time limits are reached first. |

### 8.3 Confirmation, retransmission, and duplicates

- **Initiator.** After sending CONF, save the new keypair in `next`. On receiving the first DATA packet from R under that keypair, even if empty, promote `next` to `cur` and move the old `cur` to `prev`. Until then, use the old `cur` for sending if one exists. This delays the first data on a new session until two round trips have elapsed. Existing sessions can continue to send during a rekey. The symbolic model shows that sending before confirmation provides only weak forward secrecy.
- **Lost CONF or confirmation.** The initiator retransmits the same CONF every 5 seconds. When the responder sees a previously accepted biscuit number and the matching keypair and indices are still valid, it resends the empty confirmation packet without doing public-key operations.
- **Replayed old CONF.** A previously accepted biscuit number cannot establish a new session. A biscuit from a key that has been rotated out cannot be opened.
- **Simultaneous initiation.** Each side completes a handshake, yielding two keypairs. Each uses the keypair confirmed by its peer for sending and accepts either for receiving.

### 8.4 Keepalives and dead-peer detection

- **Passive keepalive.** After receiving nonempty DATA, send an empty DATA packet if nothing has been sent within 10 seconds. Empty DATA does not trigger a passive keepalive in reply.
- **Dead-peer detection.** Start a new handshake if 15 seconds elapse after sending data without receiving any packet from the peer, including empty DATA.
- **Persistent keepalive.** This optional per-peer timer sends an empty DATA packet N seconds after the previous transmission to keep a NAT mapping alive. As with other data, start a handshake first if there is no usable keypair or the current one is due for rekeying. This also keeps long-idle sessions alive.

### 8.5 Endpoint roaming

Update the peer's endpoint to the source address of a successfully authenticated CONF or an accepted **lane 0** DATA packet. DATA on higher lanes comes from ephemeral ports (§9). A peer with no known endpoint waits for the other peer to initiate.

### 8.6 Allowed IPs and cryptokey routing

Configure each peer with a set of inner IPv4 or IPv6 prefixes. These prefixes define the tunnel's routing and source-address authorization.

- **Transmit.** Apply longest-prefix matching to the inner destination address and send to the matching peer. Drop packets with no matching peer.
- **Receive.** After authenticating a nonempty DATA packet, apply longest-prefix matching to its inner source address. Accept it only if the match identifies the peer that authenticated the packet. Empty keepalives and confirmations bypass this check.
- A prefix belongs to one peer. Configuring the same prefix again replaces its previous assignment. In the reference implementation, a single peer with no configured prefixes defaults to `0.0.0.0/0` and `::/0`. With multiple peers, peers without prefixes neither send nor receive inner packets.

## 9. Data plane

### 9.1 Lanes and replay protection

- `counter = LE64(lane << 56 | seq)`, with `lane ∈ [0, 16)`. Each lane has its own transmit sequence starting at zero and its own receive replay window.
- Reject lane numbers of 16 or higher. Authenticate each packet before recording its sequence number in the lane's 4096-bit replay window. Drop duplicate or too-old packets. Packets that fail authentication do not consume sequence numbers.
- A unique `(lane, seq)` pair gives a unique nonce under a given key. The lane is included in both the associated data and the nonce, so modifying it causes authentication to fail.
- The implementation chooses how to assign flows to lanes. Keep each inner flow on one lane to avoid reordering.

### 9.2 Parallel processing in the reference implementation

These are implementation details rather than wire protocol requirements.

- Each lane maps to a TUN queue and an outer UDP five-tuple. Lane 0 uses the listening port and higher lanes use their own ephemeral ports.
- The Linux receiver uses a group of SO_REUSEPORT sockets. A classic BPF program distributes packets by taking the lane number modulo the number of sockets.
- A symmetric hash keeps each inner flow on the same lane.
- The adaptive crypto pool accepts work only when a worker is idle and there are no more saturated sources than half the worker count.
- Outer sockets are dual-stack IPv6. IPv4 endpoints appear as `::ffff:a.b.c.d`.
- Platforms share the processing structure and differ in TUN operations, sockets, and send and receive calls. macOS utun has one queue, so it uses one lane and can still use the crypto pool.
- The default lane count is the hardware thread count divided by four. Tests observed that a saturated lane uses roughly four hardware threads. The default worker count matches this calculation and disables the pool below two workers.

## 10. Test vectors

`core/tests/test_vectors.c` generates `axis-v1-vectors.txt` from a deterministic random generator. The vectors list the random inputs in consumption order and label their purpose.

- **A** covers a complete handshake with a PSK. It includes both identities, the biscuit key and number, both session indices, all three messages, and both session keys. It then includes DATA packets at sequence zero on lanes 0 and 3 and one empty DATA packet.
- **B** covers a responder under load sending COOKIE and the initiator retransmitting HELLO with `mac2`.

Another implementation supplied with the same random inputs at the same points should produce byte-identical handshake, COOKIE, and DATA packets.

## 11. Versioning

The version byte is 1. Any change to wire encoding or cryptographic computations requires a new version byte and construction string.

Open implementation questions that do not affect v1 interoperability include adjusting lane counts at runtime, moving segmentation into the crypto pool, reassigning lanes under load, and tuning defaults for dedicated hosts.
