# rust_prebuilt

Shared, zero-dependency prebuilt native Rust library infrastructure for Dart/Flutter build hooks (`hook/build.dart`).

## How it works

1. **Single upstream repository, zero git submodules in consumers**:
   - Consumer repos track the single file `hook/prebuilt.dart` (copied verbatim from `prebuilt.dart` here), so `pubspec.yaml` `git:` dependencies, `pub.dev` releases, git submodules, and plain `git clone` all work identically without requiring recursive submodule initialization.
   - `.github/workflows/prebuilt-rust.yml` checks out this repository at the pinned `prebuilt-ref` SHA, asserts that the consumer's tracked `hook/prebuilt.dart` is byte-identical to upstream `prebuilt.dart`, builds all 12 targets via `scripts/prebuilt.py`, and publishes them.
2. **Deterministic input digest (`inputsBlake3`)**: Both `prebuilt.dart` and `scripts/prebuilt.py` compute the exact same BLAKE3 digest over all Rust source inputs (`rust/` excluding build/test artifacts) plus ABI metadata (`crate`, `lib`, `features`, `ios_min`, `macos_min`, `android_api`, `ndk`).
3. **Single rolling pre-release (`prebuilt`)**: `.github/workflows/prebuilt-rust.yml` uploads `<crate>-<hash16>-<target>.gz` + `<crate>-<hash16>-BLAKE3SUMS` to the caller repo's single rolling `prebuilt` pre-release and prunes batches older than the latest 5. Call it only from trusted events (`push` on protected branches or `workflow_dispatch`), never from `pull_request_target`.
4. **Zero-setup hook fallback**: `tryFetchPrebuiltRustAsset` checks opt-outs (`userDefines['prebuilt'] == false`, `CARGO_BUILD_FROM_SOURCE=1`, `CARGO_NET_OFFLINE=true`, or `.cargo/config*.toml` `offline = true`), verifies local cache or fetches + verifies BLAKE3 of both `.gz` and decompressed binary, and falls back to Cargo automatically on any miss.
