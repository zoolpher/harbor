# HARBOR

```text
E:\@tech\0ground\harbor\
│
├── env.ps1                            [created - empty right now]
├── .deps\                             [created: cargo\, go\cache\, go\mod\, tmp\]
│   ├── cargo\                         (Rust security crates cache)
│   ├── go\                            (Go build & module cache)
│   ├── tmp\                           (Temp build files)
│   ├── wintun\                        (Added later: official wintun.dll)
│   └── tor\                           (Added later: Tor client for --mode tor)
│
├── Cargo.toml                         (Rust workspace root)
├── CMakeLists.txt                     (C++20 build root)
├── go.mod                             (Go CLI module root)
├── .gitignore
├── README.md
│
├── harbor-core\                       [RUST: Security, Crypto & Stealth Library]
│   ├── Cargo.toml
│   ├── include\
│   │   └── harbor_core.h              (C header so C++ can call Rust)
│   ├── src\
│   │   ├── lib.rs                     (C-ABI bridge functions)
│   │   ├── crypto.rs                  (X25519 + ChaCha20-Poly1305 + 2-min PFS + zeroize)
│   │   ├── handshake.rs               (Auth handshake + Silent Drop)
│   │   ├── replay.rs                  (Anti-replay sliding window)
│   │   └── obfs.rs                    (Random padding + fake HTTPS/TLS framing)
│   └── tests\
│       └── core_tests.rs              (Automated security unit tests)
│
├── harbor-client\                     [C++20: Windows Client Engine]
│   ├── CMakeLists.txt
│   ├── include\harbor\
│   │   ├── client_engine.hpp
│   │   ├── wintun_adapter.hpp
│   │   ├── wfp_killswitch.hpp
│   │   ├── routing.hpp
│   │   └── tor_bridge.hpp
│   └── src\
│       ├── main.cpp
│       ├── client_engine.cpp          (Packet ring-buffer pipeline)
│       ├── wintun_adapter.cpp         (Virtual TUN network card)
│       ├── wfp_killswitch.cpp         (Windows Firewall Kill Switch + IPv6/DNS lock)
│       ├── routing.cpp                (Windows routing table + rollback)
│       └── tor_bridge.cpp             (Lock-1 Tor engine for --mode tor)
│
├── harbor-server\                     [C++20: RAM-Only Linux Server]
│   ├── CMakeLists.txt
│   ├── include\harbor\
│   │   ├── server_engine.hpp
│   │   ├── linux_tun.hpp
│   │   ├── dns_proxy.hpp
│   │   └── local_loop.hpp
│   └── src\
│       ├── main.cpp                   (RAM-only lock + zero disk logs)
│       ├── server_engine.cpp          (Session table + Silent Drop + PFS responder)
│       ├── linux_tun.cpp              (Linux /dev/net/tun + nftables NAT)
│       ├── dns_proxy.cpp              (Encrypted DoH/DoT DNS for direct mode)
│       └── local_loop.cpp             (Local test loopback)
│
├── harborctl\                         [GO: Control CLI & Leak Tester]
│   ├── cmd\harborctl\
│   │   └── main.go                    (keygen, init, up, down, verify)
│   └── internal\
│       ├── config\config.go
│       ├── keys\keys.go
│       └── verify\audit.go            (Checks Silent Drop, PFS, DPI, DNS/IPv6/WFP leaks)
│
├── deploy\                            [Server Setup Scripts]
│   ├── oracle-ubuntu-setup.sh         (Hardens Oracle Free VM)
│   └── wsl-test-setup.sh              (Stage 1 Ubuntu WSL test setup)
│
└── build\                             (Compiled .exe & Linux binaries)
```