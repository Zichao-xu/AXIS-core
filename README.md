# AXIS

AXIS is an embeddable encrypted IP tunnel. It carries IP packets over UDP, combines X25519 and ML-KEM-768 to establish session keys, and protects traffic with AES-256-GCM.

Configure each peer with the other’s public key and allowed IP ranges. Give the initiating peer an endpoint, then send packets through the tunnel interface. AXIS handles handshakes, key rotation, and endpoint roaming.

**The connection is the invariant. Machines and paths are variables.** Linux and macOS share the same packet-processing code. Platform-specific code handles network interfaces and sockets.

AXIS v1 is experimental. Peer authentication uses X25519. NAT traversal, relays, and configuration distribution are outside the scope of v1.

## Build and test

Build from source on macOS (Apple silicon), Linux ARM64, or Linux x86-64 with a C compiler, `make`, and OpenSSL development files.

```sh
make -C core
make -C core test
```

The reference tunnel program is `core/build/axis-tun`. On macOS, the tests look for OpenSSL in the Homebrew `openssl@3` directory. Pass `OPENSSL=/path/to/openssl` to `make` for a different installation. The ARM64 AES backend requires AES and PMULL CPU instructions. The Linux tunnel requires TUN support.

## Protocol

- [AXIS v1 specification](docs/spec/axis-v1.md)
- [Test vectors](docs/spec/axis-v1-vectors.txt)
- [Symbolic handshake model](formal/axis_hs3.pvm)

## Third-party code

- [mlkem-native v2.1.0](https://github.com/pq-code-package/mlkem-native/tree/4d69d6b0358e678e3a694ea1bb8404a41770f68e) implements ML-KEM-768. See its [license](third_party/mlkem-native/LICENSE).
- The X25519 implementation uses fiat-crypto field arithmetic from [ring 0.17.14](https://crates.io/crates/ring/0.17.14), with its accompanying [license](third_party/fiat/LICENSE).
- The ARM64 AES-GCM assembly comes from [OpenSSL 3.5.0](https://github.com/openssl/openssl/tree/openssl-3.5.0). See the [source notes](core/arch/aarch64/README.md) and [license](core/arch/aarch64/LICENSE).

AXIS's own code is available under the [MIT License](LICENSE).
