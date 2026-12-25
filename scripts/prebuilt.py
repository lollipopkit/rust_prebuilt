#!/usr/bin/env python3
"""Build, hash, merge, and publish prebuilt Rust native libraries.

Python 3 standard library only (zero pip dependencies).
Computes the exact same `inputsBlake3` digest as `prebuilt.dart`.
"""

from __future__ import annotations

import argparse
import datetime
import gzip
import json
import os
import platform
import re
import shlex
import shutil
import struct
import subprocess
import sys
from pathlib import Path

PREBUILT_FORMAT_VERSION = "rust-prebuilt-v1"
DEFAULT_IOS_MIN = "15.0"
DEFAULT_MACOS_MIN = "12.0"
DEFAULT_ANDROID_API = 24
DEFAULT_NDK_VERSION = "28.2.13676358"
DEFAULT_KEEP_BATCHES = 5
ENCODED_RUSTFLAG_SEPARATOR = "\x1f"

EXCLUDED_DIR_NAMES = frozenset(
    {
        ".git",
        "target",
        "node_modules",
        ".dart_tool",
        "build",
        "__pycache__",
        ".worktrees",
        "tests",
        "examples",
        "benches",
        "proptest-regressions",
    }
)
EXCLUDED_FILE_NAMES = frozenset({".git", ".DS_Store"})

ALL_TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-apple-ios",
    "aarch64-apple-ios-sim",
    "x86_64-apple-ios",
    "aarch64-linux-android",
    "armv7-linux-androideabi",
    "x86_64-linux-android",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
    "aarch64-pc-windows-msvc",
    "x86_64-pc-windows-msvc",
)

HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]*$")
SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
BATCH_ASSET_RE = re.compile(
    r"^([A-Za-z0-9_][A-Za-z0-9_-]*)-([0-9a-f]{16})-(BLAKE3SUMS|(?:[A-Za-z0-9_-]+)\.gz)$"
)

# ---------------------------------------------------------------------------
# Pure-Python BLAKE3 (standard 32-byte hash mode)
# ---------------------------------------------------------------------------

_B3_MASK = 0xFFFFFFFF
_B3_CHUNK_LEN = 1024
_B3_BLOCK_LEN = 64
_B3_CHUNK_START = 1
_B3_CHUNK_END = 2
_B3_PARENT = 4
_B3_ROOT = 8
_B3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)


def _b3_compress(
    cv: tuple[int, ...],
    block_words: list[int],
    counter: int,
    block_len: int,
    flags: int,
) -> list[int]:
    m = list(block_words)
    s0, s1, s2, s3, s4, s5, s6, s7 = cv
    s8, s9, s10, s11 = _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3]
    s12 = counter & _B3_MASK
    s13 = (counter >> 32) & _B3_MASK
    s14 = block_len
    s15 = flags
    mask = _B3_MASK
    for r in range(7):
        s0 = (s0 + s4 + m[0]) & mask; t = s12 ^ s0; s12 = ((t >> 16) | (t << 16)) & mask
        s8 = (s8 + s12) & mask; t = s4 ^ s8; s4 = ((t >> 12) | (t << 20)) & mask
        s0 = (s0 + s4 + m[1]) & mask; t = s12 ^ s0; s12 = ((t >> 8) | (t << 24)) & mask
        s8 = (s8 + s12) & mask; t = s4 ^ s8; s4 = ((t >> 7) | (t << 25)) & mask

        s1 = (s1 + s5 + m[2]) & mask; t = s13 ^ s1; s13 = ((t >> 16) | (t << 16)) & mask
        s9 = (s9 + s13) & mask; t = s5 ^ s9; s5 = ((t >> 12) | (t << 20)) & mask
        s1 = (s1 + s5 + m[3]) & mask; t = s13 ^ s1; s13 = ((t >> 8) | (t << 24)) & mask
        s9 = (s9 + s13) & mask; t = s5 ^ s9; s5 = ((t >> 7) | (t << 25)) & mask

        s2 = (s2 + s6 + m[4]) & mask; t = s14 ^ s2; s14 = ((t >> 16) | (t << 16)) & mask
        s10 = (s10 + s14) & mask; t = s6 ^ s10; s6 = ((t >> 12) | (t << 20)) & mask
        s2 = (s2 + s6 + m[5]) & mask; t = s14 ^ s2; s14 = ((t >> 8) | (t << 24)) & mask
        s10 = (s10 + s14) & mask; t = s6 ^ s10; s6 = ((t >> 7) | (t << 25)) & mask

        s3 = (s3 + s7 + m[6]) & mask; t = s15 ^ s3; s15 = ((t >> 16) | (t << 16)) & mask
        s11 = (s11 + s15) & mask; t = s7 ^ s11; s7 = ((t >> 12) | (t << 20)) & mask
        s3 = (s3 + s7 + m[7]) & mask; t = s15 ^ s3; s15 = ((t >> 8) | (t << 24)) & mask
        s11 = (s11 + s15) & mask; t = s7 ^ s11; s7 = ((t >> 7) | (t << 25)) & mask

        s0 = (s0 + s5 + m[8]) & mask; t = s15 ^ s0; s15 = ((t >> 16) | (t << 16)) & mask
        s10 = (s10 + s15) & mask; t = s5 ^ s10; s5 = ((t >> 12) | (t << 20)) & mask
        s0 = (s0 + s5 + m[9]) & mask; t = s15 ^ s0; s15 = ((t >> 8) | (t << 24)) & mask
        s10 = (s10 + s15) & mask; t = s5 ^ s10; s5 = ((t >> 7) | (t << 25)) & mask

        s1 = (s1 + s6 + m[10]) & mask; t = s12 ^ s1; s12 = ((t >> 16) | (t << 16)) & mask
        s11 = (s11 + s12) & mask; t = s6 ^ s11; s6 = ((t >> 12) | (t << 20)) & mask
        s1 = (s1 + s6 + m[11]) & mask; t = s12 ^ s1; s12 = ((t >> 8) | (t << 24)) & mask
        s11 = (s11 + s12) & mask; t = s6 ^ s11; s6 = ((t >> 7) | (t << 25)) & mask

        s2 = (s2 + s7 + m[12]) & mask; t = s13 ^ s2; s13 = ((t >> 16) | (t << 16)) & mask
        s8 = (s8 + s13) & mask; t = s7 ^ s8; s7 = ((t >> 12) | (t << 20)) & mask
        s2 = (s2 + s7 + m[13]) & mask; t = s13 ^ s2; s13 = ((t >> 8) | (t << 24)) & mask
        s8 = (s8 + s13) & mask; t = s7 ^ s8; s7 = ((t >> 7) | (t << 25)) & mask

        s3 = (s3 + s4 + m[14]) & mask; t = s14 ^ s3; s14 = ((t >> 16) | (t << 16)) & mask
        s9 = (s9 + s14) & mask; t = s4 ^ s9; s4 = ((t >> 12) | (t << 20)) & mask
        s3 = (s3 + s4 + m[15]) & mask; t = s14 ^ s3; s14 = ((t >> 8) | (t << 24)) & mask
        s9 = (s9 + s14) & mask; t = s4 ^ s9; s4 = ((t >> 7) | (t << 25)) & mask

        if r < 6:
            m = [m[i] for i in _B3_PERM]
    return [
        s0 ^ s8,
        s1 ^ s9,
        s2 ^ s10,
        s3 ^ s11,
        s4 ^ s12,
        s5 ^ s13,
        s6 ^ s14,
        s7 ^ s15,
    ]


class Blake3Hasher:
    """Stdlib-only BLAKE3 (standard 32-byte hash mode)."""

    def __init__(self) -> None:
        self._cv: tuple[int, ...] = _B3_IV
        self._chunk_counter = 0
        self._block = bytearray(_B3_BLOCK_LEN)
        self._block_len = 0
        self._blocks_compressed = 0
        self._cv_stack: list[tuple[int, ...]] = []

    def _chunk_len(self) -> int:
        return _B3_BLOCK_LEN * self._blocks_compressed + self._block_len

    def _start_flag(self) -> int:
        return _B3_CHUNK_START if self._blocks_compressed == 0 else 0

    def _chunk_output(self) -> tuple[tuple[int, ...], list[int], int, int, int]:
        if self._block_len < _B3_BLOCK_LEN:
            self._block[self._block_len :] = b"\x00" * (_B3_BLOCK_LEN - self._block_len)
        words = list(struct.unpack("<16I", self._block))
        return (
            self._cv,
            words,
            self._chunk_counter,
            self._block_len,
            self._start_flag() | _B3_CHUNK_END,
        )

    def _add_chunk_cv(self, new_cv: tuple[int, ...], total_chunks: int) -> None:
        while total_chunks & 1 == 0:
            left = self._cv_stack.pop()
            new_cv = tuple(
                _b3_compress(
                    _B3_IV, list(left) + list(new_cv), 0, _B3_BLOCK_LEN, _B3_PARENT
                )
            )
            total_chunks >>= 1
        self._cv_stack.append(new_cv)

    def update(self, data: bytes | bytearray | memoryview) -> None:
        mv = memoryview(data)
        pos = 0
        n = len(mv)
        while pos < n:
            if self._chunk_len() == _B3_CHUNK_LEN:
                cv, words, ctr, blen, flg = self._chunk_output()
                chunk_cv = tuple(_b3_compress(cv, words, ctr, blen, flg))
                total = self._chunk_counter + 1
                self._add_chunk_cv(chunk_cv, total)
                self._cv = _B3_IV
                self._chunk_counter = total
                self._block = bytearray(_B3_BLOCK_LEN)
                self._block_len = 0
                self._blocks_compressed = 0
            want = _B3_CHUNK_LEN - self._chunk_len()
            take = min(want, n - pos)
            end = pos + take
            while pos < end:
                if self._block_len == _B3_BLOCK_LEN:
                    words = list(struct.unpack("<16I", self._block))
                    self._cv = tuple(
                        _b3_compress(
                            self._cv,
                            words,
                            self._chunk_counter,
                            _B3_BLOCK_LEN,
                            self._start_flag(),
                        )
                    )
                    self._blocks_compressed += 1
                    self._block = bytearray(_B3_BLOCK_LEN)
                    self._block_len = 0
                btake = min(_B3_BLOCK_LEN - self._block_len, end - pos)
                self._block[self._block_len : self._block_len + btake] = mv[
                    pos : pos + btake
                ]
                self._block_len += btake
                pos += btake

    def digest(self) -> bytes:
        cv, words, ctr, blen, flg = self._chunk_output()
        for left in reversed(self._cv_stack):
            right = tuple(_b3_compress(cv, words, ctr, blen, flg))
            cv = _B3_IV
            words = list(left) + list(right)
            ctr = 0
            blen = _B3_BLOCK_LEN
            flg = _B3_PARENT
        out_words = _b3_compress(cv, words, ctr, blen, flg | _B3_ROOT)
        return struct.pack("<8I", *out_words)

    def hexdigest(self) -> str:
        return self.digest().hex()


def blake3_bytes(data: bytes | bytearray | memoryview) -> str:
    h = Blake3Hasher()
    h.update(data)
    return h.hexdigest()


def blake3_file(path: Path) -> str:
    h = Blake3Hasher()
    with path.open("rb") as f:
        while True:
            chunk = f.read(64 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Deterministic inputsBlake3 (identical to prebuilt.dart)
# ---------------------------------------------------------------------------


def _normalize_rel_posix(raw: str) -> str:
    posix = raw.replace("\\", "/").strip()
    if not posix or posix.startswith("/"):
        raise ValueError(f"input path must be relative: {raw!r}")
    segments = [s for s in posix.split("/") if s and s != "."]
    if not segments:
        raise ValueError(f"empty input path: {raw!r}")
    for seg in segments:
        if seg == ".." or ":" in seg:
            raise ValueError(f"unsafe input path segment in {raw!r}")
    return "/".join(segments)


def _collect_directory_files(
    dir_path: Path, rel_prefix: str, out: dict[str, Path]
) -> None:
    with os.scandir(dir_path) as it:
        for entry in it:
            name = entry.name
            if entry.is_symlink():
                raise ValueError(f"symlink not allowed in prebuilt inputs: {entry.path}")
            if entry.is_dir(follow_symlinks=False):
                if name in EXCLUDED_DIR_NAMES:
                    continue
                _collect_directory_files(
                    Path(entry.path), f"{rel_prefix}/{name}", out
                )
            elif entry.is_file(follow_symlinks=False):
                if name in EXCLUDED_FILE_NAMES:
                    continue
                out[f"{rel_prefix}/{name}"] = Path(entry.path)


def compute_inputs_blake3(
    *,
    package_root: Path,
    crate_name: str,
    lib_name: str | None = None,
    input_paths: list[str] | tuple[str, ...] = ("rust",),
    features: list[str] | tuple[str, ...] = (),
    default_features: bool = True,
    ios_min: str = DEFAULT_IOS_MIN,
    macos_min: str = DEFAULT_MACOS_MIN,
    android_api: int = DEFAULT_ANDROID_API,
    ndk_version: str = DEFAULT_NDK_VERSION,
) -> tuple[str, list[str]]:
    effective_lib = lib_name if lib_name else crate_name
    if not SAFE_TOKEN_RE.match(crate_name) or not SAFE_TOKEN_RE.match(effective_lib):
        raise ValueError(f"invalid crate/lib name: {crate_name!r} / {effective_lib!r}")

    normalized_features: list[str] = []
    for raw_f in features:
        f = raw_f.strip()
        if not f:
            continue
        if "," in f or "\n" in f or "\x00" in f:
            raise ValueError(f"invalid Cargo feature name: {raw_f!r}")
        normalized_features.append(f)
    normalized_features.sort(key=lambda s: s.encode("utf-8"))

    root = package_root.resolve()
    seen: dict[str, Path] = {}
    for raw_rel in input_paths:
        rel = _normalize_rel_posix(raw_rel)
        segments = rel.split("/")
        cur = root
        for idx, seg in enumerate(segments):
            cur = cur / seg
            if cur.is_symlink():
                raise ValueError(f"symlink not allowed in prebuilt inputs: {cur}")
            if not cur.exists():
                raise FileNotFoundError(f"declared prebuilt input missing: {cur}")
            if idx < len(segments) - 1 and not cur.is_dir():
                raise ValueError(f"non-directory intermediate path: {cur}")
        if cur.is_file():
            seen[rel] = cur
        elif cur.is_dir():
            _collect_directory_files(cur, rel, seen)
        else:
            raise ValueError(f"unsupported input path type: {cur}")

    if not seen:
        raise ValueError("no input files found for inputsBlake3")

    sorted_rel_paths = sorted(seen.keys(), key=lambda p: p.encode("utf-8"))
    manifest_hasher = Blake3Hasher()

    metadata = {
        "android_api": str(android_api),
        "crate": crate_name,
        "default_features": "true" if default_features else "false",
        "features": ",".join(normalized_features),
        "format": PREBUILT_FORMAT_VERSION,
        "ios_min": ios_min,
        "lib": effective_lib,
        "macos_min": macos_min,
        "ndk": ndk_version,
    }
    for key in sorted(metadata.keys(), key=lambda s: s.encode("utf-8")):
        manifest_hasher.update(f"meta\x00{key}\x00{metadata[key]}\n".encode("utf-8"))

    for rel in sorted_rel_paths:
        digest = blake3_file(seen[rel])
        manifest_hasher.update(f"file\x00{rel}\x00{digest}\n".encode("utf-8"))

    return manifest_hasher.hexdigest(), sorted_rel_paths


# ---------------------------------------------------------------------------
# Build helpers
# ---------------------------------------------------------------------------


def _library_filename(lib_name: str, target: str) -> str:
    stem = lib_name.replace("-", "_")
    if "-apple-" in target:
        return f"lib{stem}.dylib"
    if "-windows-" in target:
        return f"{stem}.dll"
    return f"lib{stem}.so"


def _read_toolchain_channel(crate_dir: Path, package_root: Path) -> str | None:
    cur = crate_dir.resolve()
    stop = package_root.resolve()
    while True:
        toml_candidate = cur / "rust-toolchain.toml"
        if toml_candidate.is_file():
            text = toml_candidate.read_text(encoding="utf-8")
            m = re.search(
                r"""^\s*channel\s*=\s*(?:"([^"]+)"|'([^']+)')""",
                text,
                re.MULTILINE,
            )
            if m:
                return m.group(1) or m.group(2)
        legacy_candidate = cur / "rust-toolchain"
        if legacy_candidate.is_file():
            first_line = legacy_candidate.read_text(encoding="utf-8").strip().splitlines()
            if first_line and not first_line[0].startswith("["):
                return first_line[0].strip()
        if cur == stop or (cur / ".git").exists() or cur.parent == cur:
            break
        cur = cur.parent
    return None


def _resolve_cargo_home(env: dict[str, str]) -> str | None:
    configured = env.get("CARGO_HOME")
    if configured:
        return configured
    if os.name == "nt":
        home = env.get("USERPROFILE") or env.get("HOME")
    else:
        home = env.get("HOME")
    if not home:
        return None
    return str(Path(home) / ".cargo")


def _find_android_ndk(ndk_version: str, explicit: str | None) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    for var in (
        "ANDROID_NDK_HOME",
        "ANDROID_NDK_ROOT",
        "ANDROID_NDK_LATEST_HOME",
        "ANDROID_NDK",
    ):
        val = os.environ.get(var)
        if val:
            candidates.append(Path(val))
    for sdk_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(sdk_var)
        if val:
            candidates.append(Path(val) / "ndk" / ndk_version)

    for cand in candidates:
        props = cand / "source.properties"
        if props.is_file():
            content = props.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"^\s*Pkg\.Revision\s*=\s*(\S+)", content, re.MULTILINE)
            rev = m.group(1) if m else ""
            if rev == ndk_version:
                return cand
    raise RuntimeError(
        f"Android NDK {ndk_version} not found; checked {[str(c) for c in candidates]}"
    )


def _android_host_tag() -> str:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    if sys_name == "darwin":
        return "darwin-x86_64"
    if sys_name == "windows":
        return "windows-x86_64"
    if machine in ("aarch64", "arm64"):
        return "linux-aarch64"
    return "linux-x86_64"


def _build_env_for_target(
    *,
    target: str,
    package_root: Path,
    target_dir: Path,
    ios_min: str,
    macos_min: str,
    android_api: int,
    ndk_version: str,
    ndk_home: str | None,
    bindgen: bool,
) -> tuple[dict[str, str], Path | None]:
    env = dict(os.environ)
    ndk_bin_dir: Path | None = None

    # Strip Xcode Developer PATH entries on macOS so host build.rs compiles cleanly.
    if sys.platform == "darwin" and "PATH" in env:
        env["PATH"] = ":".join(
            p for p in env["PATH"].split(":") if "Contents/Developer/" not in p
        )

    rustflags: list[str] = []
    cargo_home = _resolve_cargo_home(env)
    if cargo_home:
        trimmed_cargo = cargo_home.rstrip("/\\")
        rustflags.append(f"--remap-path-prefix={trimmed_cargo}=/cargo")
    trimmed_root = str(package_root.resolve()).rstrip("/\\")
    rustflags.append(f"--remap-path-prefix={trimmed_root}=/source")

    if "-apple-" in target:
        rustflags.extend(["-C", "link-arg=-Wl,-headerpad_max_install_names"])
        if "-apple-ios" in target:
            env["IPHONEOS_DEPLOYMENT_TARGET"] = ios_min
            if bindgen:
                sdk = (
                    "iphonesimulator"
                    if target in ("aarch64-apple-ios-sim", "x86_64-apple-ios")
                    else "iphoneos"
                )
                sdk_path = subprocess.check_output(
                    ["xcrun", "--sdk", sdk, "--show-sdk-path"], text=True
                ).strip()
                clang_arch = "arm64" if target.startswith("aarch64-") else "x86_64"
                sim_suffix = "-simulator" if sdk == "iphonesimulator" else ""
                clang_triple = f"{clang_arch}-apple-ios{ios_min}{sim_suffix}"
                suffix = target.replace("-", "_")
                env[f"BINDGEN_EXTRA_CLANG_ARGS_{suffix}"] = (
                    f"--target={clang_triple} -isysroot {shlex.quote(sdk_path)}"
                )
        elif "-apple-darwin" in target:
            env["MACOSX_DEPLOYMENT_TARGET"] = macos_min

    if "-android" in target:
        ndk_root = _find_android_ndk(ndk_version, ndk_home)
        prebuilt_dir = (
            ndk_root / "toolchains" / "llvm" / "prebuilt" / _android_host_tag()
        )
        bin_dir = prebuilt_dir / "bin"
        sysroot = prebuilt_dir / "sysroot"
        if not bin_dir.is_dir():
            raise RuntimeError(f"NDK LLVM bin dir missing: {bin_dir}")
        ndk_bin_dir = bin_dir

        ndk_triple = (
            "armv7a-linux-androideabi"
            if target == "armv7-linux-androideabi"
            else target
        )
        ext = ".cmd" if os.name == "nt" else ""
        exe_ext = ".exe" if os.name == "nt" else ""
        clang = str(bin_dir / f"{ndk_triple}{android_api}-clang{ext}")
        clangxx = str(bin_dir / f"{ndk_triple}{android_api}-clang++{ext}")
        ar = str(bin_dir / f"llvm-ar{exe_ext}")
        ranlib = str(bin_dir / f"llvm-ranlib{exe_ext}")
        for tool in (clang, clangxx, ar, ranlib):
            if not Path(tool).is_file():
                raise RuntimeError(f"NDK tool missing: {tool}")

        t_lower = target.replace("-", "_")
        t_upper = t_lower.upper()
        env[f"CC_{t_lower}"] = clang
        env[f"CXX_{t_lower}"] = clangxx
        env[f"AR_{t_lower}"] = ar
        env[f"RANLIB_{t_lower}"] = ranlib
        env[f"CARGO_TARGET_{t_upper}_LINKER"] = clang
        sysroot_posix = str(sysroot).replace(os.sep, "/")
        env[f"BINDGEN_EXTRA_CLANG_ARGS_{t_lower}"] = (
            f"--target={ndk_triple}{android_api} --sysroot={shlex.quote(sysroot_posix)}"
        )
        if target in ("aarch64-linux-android", "x86_64-linux-android"):
            rustflags.extend(["-C", "link-arg=-Wl,-z,max-page-size=16384"])

    if target == "aarch64-unknown-linux-gnu" and platform.machine().lower() not in (
        "aarch64",
        "arm64",
    ):
        gcc = shutil.which("aarch64-linux-gnu-gcc")
        gxx = shutil.which("aarch64-linux-gnu-g++")
        ar = shutil.which("aarch64-linux-gnu-ar")
        if gcc:
            env["CC_aarch64_unknown_linux_gnu"] = gcc
            env["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"] = gcc
        if gxx:
            env["CXX_aarch64_unknown_linux_gnu"] = gxx
        if ar:
            env["AR_aarch64_unknown_linux_gnu"] = ar

    if "-windows-" not in target:
        existing_cflags = env.get("CFLAGS", "").strip()
        prefix_flag = shlex.quote(
            f"-ffile-prefix-map={str(target_dir.resolve()).rstrip('/')}=/build"
        )
        env["CFLAGS"] = (
            f"{existing_cflags} {prefix_flag}".strip() if existing_cflags else prefix_flag
        )

    env["CARGO_ENCODED_RUSTFLAGS"] = ENCODED_RUSTFLAG_SEPARATOR.join(rustflags)
    env.pop("RUSTFLAGS", None)
    return env, ndk_bin_dir


def _verify_built_artifact(
    lib_path: Path, target: str, *, ndk_bin_dir: Path | None = None
) -> None:
    if not lib_path.is_file() or lib_path.stat().st_size == 0:
        raise RuntimeError(f"built library missing or empty: {lib_path}")

    if "-apple-" in target and sys.platform == "darwin" and shutil.which("lipo"):
        archs = (
            subprocess.check_output(["lipo", "-archs", str(lib_path)], text=True)
            .strip()
            .split()
        )
        expected_arch = "arm64" if target.startswith("aarch64-") else "x86_64"
        if archs != [expected_arch]:
            raise RuntimeError(
                f"Apple library must be thin {expected_arch}, got {archs}: {lib_path}"
            )

    if target in ("aarch64-linux-android", "x86_64-linux-android"):
        exe_ext = ".exe" if os.name == "nt" else ""
        ndk_readelf = (
            str(ndk_bin_dir / f"llvm-readelf{exe_ext}")
            if ndk_bin_dir and (ndk_bin_dir / f"llvm-readelf{exe_ext}").is_file()
            else None
        )
        readelf = ndk_readelf or shutil.which("readelf") or shutil.which("llvm-readelf")
        if not readelf:
            raise RuntimeError(
                "readelf / llvm-readelf not found; cannot verify Android 16 KB alignment"
            )
        out = subprocess.check_output([readelf, "-lW", str(lib_path)], text=True)
        load_count = 0
        for line in out.splitlines():
            stripped = line.strip()
            if stripped.startswith("LOAD"):
                load_count += 1
                align_token = stripped.split()[-1]
                align = int(align_token, 16)
                if align < 0x4000:
                    raise RuntimeError(
                        f"Android 64-bit LOAD segment alignment {hex(align)} < 0x4000: {lib_path}"
                    )
        if load_count == 0:
            raise RuntimeError(f"no ELF LOAD segments found in {lib_path}")


# ---------------------------------------------------------------------------
# Rolling pre-release pruning (pure logic for unit testing)
# ---------------------------------------------------------------------------


def select_assets_to_prune(
    assets: list[dict[str, object]],
    *,
    crate_name: str,
    current_hash16: str,
    keep_batches: int,
) -> list[str]:
    """Returns asset filenames belonging to older batches of `crate_name` to delete.

    Deletes `BLAKE3SUMS` before `.gz` archives within each pruned batch so
    clients never see a manifest referencing partially deleted archives.
    """
    if keep_batches < 1:
        raise ValueError("keep_batches must be >= 1")

    batch_assets: dict[str, list[str]] = {}
    batch_latest_ts: dict[str, str] = {}

    for asset in assets:
        name = str(asset.get("name", ""))
        m = BATCH_ASSET_RE.match(name)
        if not m:
            continue
        asset_crate, hash16, _rest = m.groups()
        if asset_crate != crate_name:
            continue
        batch_assets.setdefault(hash16, []).append(name)
        ts = str(asset.get("updatedAt") or asset.get("createdAt") or "")
        if ts > batch_latest_ts.get(hash16, ""):
            batch_latest_ts[hash16] = ts

    other_hashes = [h for h in batch_assets if h != current_hash16]
    other_hashes.sort(key=lambda h: (batch_latest_ts.get(h, ""), h), reverse=True)

    keep_set = {current_hash16} | set(other_hashes[: keep_batches - 1])
    to_delete: list[str] = []
    for hash16, names in sorted(batch_assets.items()):
        if hash16 not in keep_set:
            names_sorted = sorted(
                names, key=lambda n: (0 if n.endswith("-BLAKE3SUMS") else 1, n)
            )
            to_delete.extend(names_sorted)
    return to_delete


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------


def _parse_csv(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def _validate_release_args(
    *, repo: str, tag: str, crate_name: str, hash16: str
) -> None:
    if not SAFE_REPO_RE.match(repo):
        raise ValueError(f"invalid --repo value: {repo!r}")
    if not SAFE_TAG_RE.match(tag):
        raise ValueError(f"invalid --tag value: {tag!r}")
    if not SAFE_TOKEN_RE.match(crate_name):
        raise ValueError(f"invalid --crate-name value: {crate_name!r}")
    if not HEX16_RE.match(hash16):
        raise ValueError(f"invalid --hash16 value: {hash16!r}")


def cmd_compute_hash(args: argparse.Namespace) -> int:
    digest, files = compute_inputs_blake3(
        package_root=Path(args.package_root),
        crate_name=args.crate_name,
        lib_name=args.lib_name or args.crate_name,
        input_paths=_parse_csv(args.input_paths),
        features=_parse_csv(args.features),
        default_features=not args.no_default_features,
        ios_min=args.ios_min,
        macos_min=args.macos_min,
        android_api=args.android_api,
        ndk_version=args.ndk_version,
    )
    hash16 = digest[:16]
    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as f:
            f.write(f"inputs_blake3={digest}\n")
            f.write(f"hash16={hash16}\n")
            f.write(f"file_count={len(files)}\n")
    if args.hash16_only:
        print(hash16)
    else:
        print(
            json.dumps(
                {
                    "inputs_blake3": digest,
                    "hash16": hash16,
                    "file_count": len(files),
                },
                indent=2,
            )
        )
    return 0


def cmd_build(args: argparse.Namespace) -> int:
    package_root = Path(args.package_root).resolve()
    crate_dir = (package_root / args.crate_path).resolve()
    if crate_dir != package_root and package_root not in crate_dir.parents:
        raise ValueError(f"--crate-path escapes --package-root: {args.crate_path!r}")
    manifest_path = crate_dir / "Cargo.toml"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Cargo.toml not found: {manifest_path}")

    lib_name = args.lib_name or args.crate_name
    features = _parse_csv(args.features)
    digest, _files = compute_inputs_blake3(
        package_root=package_root,
        crate_name=args.crate_name,
        lib_name=lib_name,
        input_paths=_parse_csv(args.input_paths),
        features=features,
        default_features=not args.no_default_features,
        ios_min=args.ios_min,
        macos_min=args.macos_min,
        android_api=args.android_api,
        ndk_version=args.ndk_version,
    )
    if args.expected_hash and digest != args.expected_hash:
        raise RuntimeError(
            f"inputsBlake3 mismatch (check git autocrlf/submodules): "
            f"computed {digest}, expected {args.expected_hash}"
        )

    hash16 = digest[:16]
    targets = _parse_csv(args.targets)
    if not targets:
        raise ValueError("at least one target triple must be provided")
    for target in targets:
        if target not in ALL_TARGETS:
            raise ValueError(f"unsupported target triple: {target}")

    toolchain = _read_toolchain_channel(crate_dir, package_root)
    if shutil.which("rustup"):
        if toolchain:
            subprocess.run(
                [
                    "rustup",
                    "toolchain",
                    "install",
                    toolchain,
                    "--profile",
                    "minimal",
                    "--no-self-update",
                ],
                check=True,
            )
            subprocess.run(
                ["rustup", "target", "add", "--toolchain", toolchain, *targets],
                check=True,
            )
        else:
            subprocess.run(["rustup", "target", "add", *targets], check=True)

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    target_dir = (
        Path(args.target_dir).resolve()
        if args.target_dir
        else (out_dir / "_cargo_target")
    )
    target_dir.mkdir(parents=True, exist_ok=True)

    for target in targets:
        env, ndk_bin_dir = _build_env_for_target(
            target=target,
            package_root=package_root,
            target_dir=target_dir,
            ios_min=args.ios_min,
            macos_min=args.macos_min,
            android_api=args.android_api,
            ndk_version=args.ndk_version,
            ndk_home=args.ndk_home,
            bindgen=args.bindgen,
        )
        cmd = (
            ["rustup", "run", toolchain, "cargo"]
            if toolchain and shutil.which("rustup")
            else ["cargo"]
        )
        cmd.extend(
            [
                "build",
                "--release",
                "--locked",
                "--lib",
                "--manifest-path",
                str(manifest_path),
                "--package",
                args.crate_name,
                "--target",
                target,
                "--target-dir",
                str(target_dir),
            ]
        )
        if args.no_default_features:
            cmd.append("--no-default-features")
        if features:
            cmd.extend(["--features", ",".join(features)])

        print(
            f"[prebuilt] building {args.crate_name} for {target} ({hash16})",
            flush=True,
        )
        subprocess.run(cmd, cwd=crate_dir, env=env, check=True)

        lib_path = target_dir / target / "release" / _library_filename(lib_name, target)
        _verify_built_artifact(lib_path, target, ndk_bin_dir=ndk_bin_dir)

        raw_bytes = lib_path.read_bytes()
        raw_digest = blake3_bytes(raw_bytes)
        gz_bytes = gzip.compress(raw_bytes, compresslevel=9, mtime=0)
        gz_digest = blake3_bytes(gz_bytes)

        gz_filename = f"{args.crate_name}-{hash16}-{target}.gz"
        (out_dir / gz_filename).write_bytes(gz_bytes)

        meta = {
            "format": PREBUILT_FORMAT_VERSION,
            "inputs_blake3": digest,
            "hash16": hash16,
            "crate": args.crate_name,
            "lib": lib_name,
            "target": target,
            "filename": gz_filename,
            "gz_blake3": gz_digest,
            "raw_blake3": raw_digest,
            "raw_size": len(raw_bytes),
            "gz_size": len(gz_bytes),
        }
        (out_dir / f"{args.crate_name}-{hash16}-{target}.meta.json").write_text(
            json.dumps(meta, indent=2) + "\n", encoding="utf-8"
        )
        print(
            f"[prebuilt] packed {gz_filename}: raw={len(raw_bytes)}B gz={len(gz_bytes)}B",
            flush=True,
        )

    return 0


def cmd_merge_sums(args: argparse.Namespace) -> int:
    in_dir = Path(args.in_dir).resolve()
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    meta_files = sorted(in_dir.rglob("*.meta.json"))
    if not meta_files:
        raise RuntimeError(f"no *.meta.json files found under {in_dir}")

    entries: dict[str, dict[str, object]] = {}
    inputs_blake3: str | None = None
    crate_name: str | None = None
    lib_name: str | None = None
    hash16: str | None = None

    for mf in meta_files:
        meta = json.loads(mf.read_text(encoding="utf-8"))
        if not isinstance(meta, dict):
            raise ValueError(f"invalid JSON object in {mf}")
        if meta.get("format") != PREBUILT_FORMAT_VERSION:
            raise ValueError(f"unexpected format in {mf}")

        m_inputs = str(meta.get("inputs_blake3", ""))
        m_hash16 = str(meta.get("hash16", ""))
        m_crate = str(meta.get("crate", ""))
        m_lib = str(meta.get("lib", ""))
        m_target = str(meta.get("target", ""))
        m_filename = str(meta.get("filename", ""))
        m_gz_blake3 = str(meta.get("gz_blake3", ""))
        m_raw_blake3 = str(meta.get("raw_blake3", ""))
        m_raw_size = meta.get("raw_size")

        if not HEX64_RE.match(m_inputs):
            raise ValueError(f"invalid inputs_blake3 in {mf}")
        if m_hash16 != m_inputs[:16]:
            raise ValueError(f"hash16 does not match inputs_blake3 in {mf}")
        if not SAFE_TOKEN_RE.match(m_crate) or not SAFE_TOKEN_RE.match(m_lib):
            raise ValueError(f"invalid crate/lib identifier in {mf}")
        if m_target not in ALL_TARGETS:
            raise ValueError(f"unsupported target {m_target!r} in {mf}")
        if not HEX64_RE.match(m_gz_blake3) or not HEX64_RE.match(m_raw_blake3):
            raise ValueError(f"invalid gz/raw BLAKE3 digest in {mf}")
        if isinstance(m_raw_size, bool) or not isinstance(m_raw_size, int) or m_raw_size <= 0:
            raise ValueError(f"invalid raw_size in {mf}")

        expected_gz_name = f"{m_crate}-{m_hash16}-{m_target}.gz"
        if m_filename != expected_gz_name:
            raise ValueError(
                f"unexpected filename {m_filename!r} (expected {expected_gz_name!r}) in {mf}"
            )

        if inputs_blake3 is None:
            inputs_blake3 = m_inputs
            crate_name = m_crate
            lib_name = m_lib
            hash16 = m_hash16
        else:
            if (
                m_inputs != inputs_blake3
                or m_hash16 != hash16
                or m_crate != crate_name
                or m_lib != lib_name
            ):
                raise ValueError(f"inconsistent batch metadata in {mf}")

        if m_target in entries:
            raise ValueError(f"duplicate target {m_target!r} in {mf}")

        gz_path = (mf.parent / m_filename).resolve()
        if in_dir not in gz_path.parents:
            raise ValueError(f"archive path escapes in-dir: {gz_path}")
        if not gz_path.is_file():
            raise FileNotFoundError(f"archive missing next to {mf}: {gz_path}")
        actual_gz = blake3_file(gz_path)
        if actual_gz != m_gz_blake3:
            raise RuntimeError(f"gz BLAKE3 mismatch for {gz_path}")

        dest_gz = (out_dir / m_filename).resolve()
        if out_dir not in dest_gz.parents:
            raise ValueError(f"destination path escapes out-dir: {dest_gz}")
        if gz_path != dest_gz:
            shutil.copy2(gz_path, dest_gz)
        entries[m_target] = meta

    assert inputs_blake3 and crate_name and lib_name and hash16

    if args.require_all_targets:
        missing = [t for t in ALL_TARGETS if t not in entries]
        if missing:
            raise RuntimeError(f"missing built targets: {missing}")

    lines = [
        f"# {PREBUILT_FORMAT_VERSION}",
        f"# inputs_blake3: {inputs_blake3}",
        f"# crate: {crate_name}",
        f"# lib: {lib_name}",
    ]
    for target in sorted(entries.keys()):
        m = entries[target]
        lines.append(
            f"{m['gz_blake3']}  {m['filename']}  raw:{m['raw_blake3']}  size:{m['raw_size']}"
        )

    sums_path = out_dir / f"{crate_name}-{hash16}-BLAKE3SUMS"
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[prebuilt] wrote {sums_path} ({len(entries)} targets)", flush=True)
    return 0


def cmd_check_published(args: argparse.Namespace) -> int:
    _validate_release_args(
        repo=args.repo,
        tag=args.tag,
        crate_name=args.crate_name,
        hash16=args.hash16,
    )
    sums_name = f"{args.crate_name}-{args.hash16}-BLAKE3SUMS"
    proc = subprocess.run(
        ["gh", "release", "view", args.tag, "--repo", args.repo, "--json", "assets"],
        capture_output=True,
        text=True,
    )
    published = False
    if proc.returncode == 0:
        data = json.loads(proc.stdout)
        names = {str(a.get("name", "")) for a in data.get("assets", [])}
        expected = {sums_name} | {
            f"{args.crate_name}-{args.hash16}-{t}.gz" for t in ALL_TARGETS
        }
        published = expected.issubset(names)

    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as f:
            f.write(f"published={'true' if published else 'false'}\n")
    print(f"published={'true' if published else 'false'}")
    return 0


def cmd_publish(args: argparse.Namespace) -> int:
    _validate_release_args(
        repo=args.repo,
        tag=args.tag,
        crate_name=args.crate_name,
        hash16=args.hash16,
    )
    dist_dir = Path(args.dist_dir).resolve()
    sums_name = f"{args.crate_name}-{args.hash16}-BLAKE3SUMS"
    sums_path = dist_dir / sums_name
    if not sums_path.is_file():
        raise FileNotFoundError(f"BLAKE3SUMS missing: {sums_path}")

    upload_files = sorted(dist_dir.glob(f"{args.crate_name}-{args.hash16}-*.gz"))
    upload_files.append(sums_path)
    if len(upload_files) < 2:
        raise RuntimeError(
            f"no prebuilt archives found for {args.crate_name}-{args.hash16}"
        )

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    commit_sha = args.commit_sha or os.environ.get("GITHUB_SHA", "")
    short_sha = commit_sha[:12] if commit_sha else "unknown"

    view = subprocess.run(
        ["gh", "release", "view", args.tag, "--repo", args.repo, "--json", "tagName"],
        capture_output=True,
        text=True,
    )
    if view.returncode != 0:
        create_cmd = [
            "gh",
            "release",
            "create",
            args.tag,
            "--repo",
            args.repo,
            "--prerelease",
            "--title",
            "Prebuilt native libraries",
            "--notes",
            f"Rolling prebuilt native libraries (latest batch `{args.crate_name}-{args.hash16}` from `{short_sha}`, updated {now_utc}).",
        ]
        if commit_sha:
            create_cmd.extend(["--target", commit_sha])
        subprocess.run(create_cmd, check=True)

    subprocess.run(
        [
            "gh",
            "release",
            "upload",
            args.tag,
            "--repo",
            args.repo,
            "--clobber",
            *(str(p) for p in upload_files),
        ],
        check=True,
    )

    assets_json = subprocess.check_output(
        ["gh", "release", "view", args.tag, "--repo", args.repo, "--json", "assets"],
        text=True,
    )
    assets = json.loads(assets_json).get("assets", [])

    to_delete = select_assets_to_prune(
        assets,
        crate_name=args.crate_name,
        current_hash16=args.hash16,
        keep_batches=args.keep_batches,
    )
    for asset_name in to_delete:
        print(f"[prebuilt] pruning old asset {asset_name}", flush=True)
        subprocess.run(
            [
                "gh",
                "release",
                "delete-asset",
                args.tag,
                asset_name,
                "--repo",
                args.repo,
                "--yes",
            ],
            check=True,
        )

    remaining_json = subprocess.check_output(
        ["gh", "release", "view", args.tag, "--repo", args.repo, "--json", "assets"],
        text=True,
    )
    remaining = json.loads(remaining_json).get("assets", [])
    batches: dict[tuple[str, str], tuple[int, str]] = {}
    for asset in remaining:
        m = BATCH_ASSET_RE.match(str(asset.get("name", "")))
        if not m:
            continue
        c, h, rest = m.groups()
        count, latest = batches.get((c, h), (0, ""))
        if rest.endswith(".gz"):
            count += 1
        ts = str(asset.get("updatedAt") or asset.get("createdAt") or "")
        if ts > latest:
            latest = ts
        batches[(c, h)] = (count, latest)

    note_lines = [
        "Rolling prebuilt native libraries consumed automatically by `hook/build.dart`.",
        "",
        f"Last updated: {now_utc} (`{short_sha}`)",
        "",
        "| Crate | `inputsBlake3` prefix | Targets | Updated |",
        "| --- | --- | ---: | --- |",
    ]
    for (c, h), (count, ts) in sorted(
        batches.items(), key=lambda kv: (kv[1][1], kv[0]), reverse=True
    ):
        note_lines.append(f"| `{c}` | `{h}` | {count} | {ts or '-'} |")

    subprocess.run(
        [
            "gh",
            "release",
            "edit",
            args.tag,
            "--repo",
            args.repo,
            "--prerelease",
            "--notes",
            "\n".join(note_lines) + "\n",
        ],
        check=True,
    )
    return 0


def _add_hash_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--package-root", default=".")
    parser.add_argument("--crate-name", required=True)
    parser.add_argument("--lib-name", default="")
    parser.add_argument("--input-paths", default="rust")
    parser.add_argument("--features", default="")
    parser.add_argument("--no-default-features", action="store_true")
    parser.add_argument("--ios-min", default=DEFAULT_IOS_MIN)
    parser.add_argument("--macos-min", default=DEFAULT_MACOS_MIN)
    parser.add_argument("--android-api", type=int, default=DEFAULT_ANDROID_API)
    parser.add_argument("--ndk-version", default=DEFAULT_NDK_VERSION)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prebuilt Rust native library tool")
    sub = parser.add_subparsers(dest="command", required=True)

    p_hash = sub.add_parser("compute-hash", help="Compute deterministic inputsBlake3")
    _add_hash_args(p_hash)
    p_hash.add_argument("--hash16-only", action="store_true")
    p_hash.add_argument("--github-output", default="")
    p_hash.set_defaults(func=cmd_compute_hash)

    p_build = sub.add_parser("build", help="Build and pack one or more Rust targets")
    _add_hash_args(p_build)
    p_build.add_argument("--crate-path", default="rust")
    p_build.add_argument(
        "--targets", required=True, help="Comma-separated Rust target triples"
    )
    p_build.add_argument("--out-dir", required=True)
    p_build.add_argument("--target-dir", default="")
    p_build.add_argument("--ndk-home", default="")
    p_build.add_argument("--bindgen", action="store_true")
    p_build.add_argument("--expected-hash", default="")
    p_build.set_defaults(func=cmd_build)

    p_merge = sub.add_parser(
        "merge-sums", help="Merge per-target metadata into BLAKE3SUMS"
    )
    p_merge.add_argument("--in-dir", required=True)
    p_merge.add_argument("--out-dir", required=True)
    p_merge.add_argument("--require-all-targets", action="store_true")
    p_merge.set_defaults(func=cmd_merge_sums)

    p_check = sub.add_parser(
        "check-published", help="Check if batch already exists on release"
    )
    p_check.add_argument("--repo", required=True)
    p_check.add_argument("--tag", default="prebuilt")
    p_check.add_argument("--crate-name", required=True)
    p_check.add_argument("--hash16", required=True)
    p_check.add_argument("--github-output", default="")
    p_check.set_defaults(func=cmd_check_published)

    p_pub = sub.add_parser(
        "publish",
        help="Upload batch to rolling pre-release and prune old batches",
    )
    p_pub.add_argument("--repo", required=True)
    p_pub.add_argument("--tag", default="prebuilt")
    p_pub.add_argument("--crate-name", required=True)
    p_pub.add_argument("--hash16", required=True)
    p_pub.add_argument("--dist-dir", required=True)
    p_pub.add_argument("--keep-batches", type=int, default=DEFAULT_KEEP_BATCHES)
    p_pub.add_argument("--commit-sha", default="")
    p_pub.set_defaults(func=cmd_publish)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
