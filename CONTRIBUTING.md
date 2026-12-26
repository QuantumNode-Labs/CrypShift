# Contributing to CrypShift

Thank you for contributing to **CrypShift** by **QuantumNode-Labs**.

## Development Principles

1. **Shift-Left Security:** Never relax `require_hybrid` defaults, `minimum_nist_level` checks, or `#![forbid(unsafe_code)]` on pure-Rust crates. Any `unsafe` code belongs strictly in `crypshift-ffi` and must be wrapped in `catch_unwind` with a documented `// SAFETY:` invariant.
2. **Zeroization and Constant-Time Discipline:** Never store private keys, ephemeral secrets, or shared secrets in plain `Vec<u8>` or print them in `Debug`/`Display`. Always use `SecretBytes<N>`, `SecretVec`, or `SharedSecret`.
3. **NatSpec Documentation:** Every public module, struct, enum, trait, function, and test must carry NatSpec doc comments (`@title`, `@author`, `@notice`, `@dev`, `@param`, `@return`, `@custom:security`).
4. **Pure 7-Bit ASCII:** All source files, documentation, and commit messages must remain 100% 7-bit ASCII without emojis.

## Local Verification Checklist

Before opening a pull request, verify all checks pass locally:

```bash
# 1. Strict Clippy lints and NatSpec documentation build with -D warnings
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# 2. Full Rust test suite (core, policy, CLI E2E, Wycheproof, adversarial, concurrency, proptest)
RUSTFLAGS="-D warnings" cargo test --workspace

# 3. Go cgo race-detector and Node.js napi-rs suites
cargo build -p crypshift-ffi -p crypshift-node
(cd bindings/go && LD_LIBRARY_PATH="$PWD/../../target/debug" go test -race -v ./...)
node bindings/node/test.mjs

# 4. Python PyO3 adversarial suite
cargo build -p crypshift-py --features extension-module
```

## Licensing

By contributing, you agree that your contributions are dual-licensed under **MIT** (`LICENSE-MIT`) or **Apache-2.0** (`LICENSE-APACHE`).

