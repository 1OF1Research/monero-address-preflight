# monero-address-preflight

Offline, dependency-free Rust preflight for current-format Monero addresses. No keys, no network.

    cargo test --offline
    monero-address-preflight <address> [--net mainnet|testnet|stagenet | --any]

Exit 0 valid, 1 refused address, 2 usage/argument refusal or output failure (including a second address, a second network choice, an unknown option or network, and non-UTF-8). Output is one JSON line: valid, integrated, subaddress, nettype, payment_id, reason. That shares four wallet-RPC `validate_address` field names but is not its field shape: payment_id and reason are added, openalias_address is absent, and no OpenAlias lookup happens.

Checked: exact 95/106 length before decode, no trimming, Monero block Base58 and block overflow, 4-byte Keccak-256 checksum, single-byte network/type prefix, prefix/length agreement, and Ed25519 point validity of both keys — the wallet's check_address: each key must decompress to a curve point, must not be the identity, and must lie in the main subgroup (all-zero keys included, pinned in the tests). A wallet-RPC comparison was first run on 2026-12-19 against an oracle built from Monero's own source: over 40 planted cases the two agreed on every structural check and every payment ID, and differed only on Ed25519 point validity, which this tool did not then check. The point check was built on 2026-12-21 and the comparison re-run against the same oracle: the two now agree on every verdict in both modes and on every shared field in any-network mode (38 of 38 cases, up from 20), and every accepted integrated address reports its planted payment ID exactly. One refusal-shape difference stands, as it did before: when a caller restricts to a network the address is not on, this tool's refusal names the address's actual network, where the RPC returns an empty nettype. Network prefixes, stagenet integrated prefix 25 included, were confirmed firsthand against cryptonote_config.h.

Design settled (Choice A, 2026-12-17): a network choice is required: --net <network> to restrict, --any to accept any. A bare invocation with neither flag is a usage refusal, exit 2, because wallet RPC defaults to the wallet's own network and this tool has no wallet network to default to. Current-format only, no Carrot/Jamtis migration promise. Licence: MIT (see LICENSE).
