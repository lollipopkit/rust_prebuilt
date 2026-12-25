# rust_prebuilt

Shared, zero-dependency prebuilt native Rust library infrastructure for Dart/Flutter build hooks (`hook/build.dart`).

Mounted as a git submodule at `hook/prebuilt` (no nested `pubspec.yaml`, so packages published to pub.dev bundle `prebuilt.dart` cleanly).

## How it works

1. **Deterministic input digest (`inputsBlake3`)**: Both `prebuilt.dart` and `scripts/prebuilt.py` compute the exact same BLAKE3 digest over all Rust source inputs (`rust/` excluding build/test artifacts) plus ABI metadata (`crate`, `lib`, `features`, `ios_min`, `macos_min`, `android_api`, `ndk`).
2. **Single rolling pre-release (`prebuilt`)**: `.github/workflows/prebuilt-rust.yml` builds all 12 targets in parallel, writes `<crate>-<hash16>-<target>.gz` + `<crate>-<hash16>-BLAKE3SUMS`, uploads to the caller repo's single rolling `prebuilt` pre-release, and prunes batches older than the latest 5. Call it only from trusted events (`push` on protected branches or `workflow_dispatch`), never from `pull_request_target`.
3. **Zero-setup hook fallback**: `tryFetchPrebuiltRustAsset` checks opt-outs (`userDefines['prebuilt'] == false`, `CARGO_BUILD_FROM_SOURCE=1`, `CARGO_NET_OFFLINE=true`, or `.cargo/config*.toml` `offline = true`), verifies local cache or fetches + verifies BLAKE3 of both `.gz` and decompressed binary, and falls back to Cargo automatically on any miss.
