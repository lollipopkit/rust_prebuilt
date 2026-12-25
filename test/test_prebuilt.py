#!/usr/bin/env python3
"""Unit tests for scripts/prebuilt.py."""

from __future__ import annotations

import gzip
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("prebuilt", ROOT / "scripts" / "prebuilt.py")
assert SPEC and SPEC.loader
prebuilt = importlib.util.module_from_spec(SPEC)
sys.modules["prebuilt"] = prebuilt
SPEC.loader.exec_module(prebuilt)


class Blake3VectorsTest(unittest.TestCase):
    def test_official_vectors(self) -> None:
        vectors = [
            (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
            (1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"),
            (64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"),
            (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
            (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
            (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"),
            (4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"),
            (102400, "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085"),
        ]
        for length, expected in vectors:
            data = bytes(i % 251 for i in range(length))
            self.assertEqual(prebuilt.blake3_bytes(data), expected, f"length={length}")


class InputsDigestTest(unittest.TestCase):
    def test_excludes_build_test_and_git_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "rust" / "src").mkdir(parents=True)
            (root / "rust" / "Cargo.toml").write_text("[package]\nname='demo'\n", encoding="utf-8")
            (root / "rust" / "src" / "lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")
            d1, files1 = prebuilt.compute_inputs_blake3(
                package_root=root, crate_name="demo"
            )
            self.assertEqual(files1, ["rust/Cargo.toml", "rust/src/lib.rs"])

            # Excluded artifacts including submodule/worktree `.git` file
            (root / "rust" / "target" / "release").mkdir(parents=True)
            (root / "rust" / "target" / "release" / "libdemo.so").write_bytes(b"junk")
            (root / "rust" / "tests").mkdir()
            (root / "rust" / "tests" / "it.rs").write_text("// test\n", encoding="utf-8")
            (root / "rust" / "examples").mkdir()
            (root / "rust" / "examples" / "ex.rs").write_text("// ex\n", encoding="utf-8")
            (root / "rust" / ".DS_Store").write_bytes(b"\x00")
            (root / "rust" / ".git").write_text("gitdir: /host/path/.git/modules/sub\n", encoding="utf-8")
            d2, files2 = prebuilt.compute_inputs_blake3(
                package_root=root, crate_name="demo"
            )
            self.assertEqual(d1, d2)
            self.assertEqual(files1, files2)

            (root / "rust" / "src" / "lib.rs").write_text("pub fn x() -> u32 { 1 }\n", encoding="utf-8")
            d3, _ = prebuilt.compute_inputs_blake3(package_root=root, crate_name="demo")
            self.assertNotEqual(d1, d3)

    def test_abi_metadata_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "rust").mkdir()
            (root / "rust" / "Cargo.toml").write_text("x", encoding="utf-8")
            d1, _ = prebuilt.compute_inputs_blake3(package_root=root, crate_name="demo", ios_min="15.0")
            d2, _ = prebuilt.compute_inputs_blake3(package_root=root, crate_name="demo", ios_min="16.0")
            d3, _ = prebuilt.compute_inputs_blake3(package_root=root, crate_name="demo", android_api=26)
            self.assertNotEqual(d1, d2)
            self.assertNotEqual(d1, d3)

            for bad_name in ("..", ".", "-bad", "a/b"):
                with self.assertRaises(ValueError):
                    prebuilt.compute_inputs_blake3(package_root=root, crate_name=bad_name)

            # Empty directory must be rejected
            (root / "empty").mkdir()
            with self.assertRaises(ValueError):
                prebuilt.compute_inputs_blake3(
                    package_root=root, crate_name="demo", input_paths=["empty"]
                )

    def test_rejects_symlinks_intermediate_symlinks_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside"
            outside.mkdir()
            (outside / "secret.rs").write_text("secret", encoding="utf-8")

            (root / "rust").mkdir()
            (root / "rust" / "a.rs").write_text("a", encoding="utf-8")
            (root / "rust" / "link.rs").symlink_to(root / "rust" / "a.rs")
            with self.assertRaises(ValueError):
                prebuilt.compute_inputs_blake3(package_root=root, crate_name="demo")

            # Intermediate directory symlink escape
            (root / "rust" / "link.rs").unlink()
            (root / "symdir").symlink_to(outside)
            with self.assertRaises(ValueError):
                prebuilt.compute_inputs_blake3(
                    package_root=root, crate_name="demo", input_paths=["symdir/secret.rs"]
                )

            with self.assertRaises(ValueError):
                prebuilt.compute_inputs_blake3(
                    package_root=root, crate_name="demo", input_paths=["../outside"]
                )


class MergeAndPruneTest(unittest.TestCase):
    def test_select_assets_to_prune_hyphenated_crate_and_sums_first(self) -> None:
        assets = [
            {"name": "my-crate-aaaaaaaaaaaaaaaa-aarch64-apple-darwin.gz", "updatedAt": "2026-01-01T00:00:00Z"},
            {"name": "my-crate-aaaaaaaaaaaaaaaa-BLAKE3SUMS", "updatedAt": "2026-01-01T00:00:00Z"},
            {"name": "my-crate-bbbbbbbbbbbbbbbb-aarch64-apple-darwin.gz", "updatedAt": "2026-01-05T00:00:00Z"},
            {"name": "my-crate-bbbbbbbbbbbbbbbb-BLAKE3SUMS", "updatedAt": "2026-01-05T00:00:00Z"},
            {"name": "my-crate-cccccccccccccccc-aarch64-apple-darwin.gz", "updatedAt": "2026-01-04T00:00:00Z"},
            # Old batch: archive name sorts alphabetically BEFORE BLAKE3SUMS if uppercase ignored,
            # verify BLAKE3SUMS is always deleted first.
            {"name": "my-crate-dddddddddddddddd-aarch64-apple-darwin.gz", "updatedAt": "2026-01-03T00:00:00Z"},
            {"name": "my-crate-dddddddddddddddd-BLAKE3SUMS", "updatedAt": "2026-01-03T00:00:00Z"},
            {"name": "other-crate-eeeeeeeeeeeeeeee-BLAKE3SUMS", "updatedAt": "2025-01-01T00:00:00Z"},
            {"name": "README.txt", "updatedAt": "2025-01-01T00:00:00Z"},
        ]
        pruned = prebuilt.select_assets_to_prune(
            assets,
            crate_name="my-crate",
            current_hash16="aaaaaaaaaaaaaaaa",
            keep_batches=3,
        )
        self.assertEqual(
            pruned,
            [
                "my-crate-dddddddddddddddd-BLAKE3SUMS",
                "my-crate-dddddddddddddddd-aarch64-apple-darwin.gz",
            ],
        )

    def test_merge_sums_writes_expected_format_and_rejects_bad_meta(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            in_dir = Path(td) / "in"
            out_dir = Path(td) / "out"
            in_dir.mkdir()
            raw = b"fake-dylib-content"
            gz = gzip.compress(raw, compresslevel=9, mtime=0)
            inputs_digest = "a" * 64
            hash16 = inputs_digest[:16]
            gz_name = f"demo-{hash16}-aarch64-apple-darwin.gz"
            (in_dir / gz_name).write_bytes(gz)
            meta = {
                "format": prebuilt.PREBUILT_FORMAT_VERSION,
                "inputs_blake3": inputs_digest,
                "hash16": hash16,
                "crate": "demo",
                "lib": "demo",
                "target": "aarch64-apple-darwin",
                "filename": gz_name,
                "gz_blake3": prebuilt.blake3_bytes(gz),
                "raw_blake3": prebuilt.blake3_bytes(raw),
                "raw_size": len(raw),
                "gz_size": len(gz),
            }
            (in_dir / f"demo-{hash16}-aarch64-apple-darwin.meta.json").write_text(
                json.dumps(meta), encoding="utf-8"
            )
            rc = prebuilt.main(
                ["merge-sums", "--in-dir", str(in_dir), "--out-dir", str(out_dir)]
            )
            self.assertEqual(rc, 0)
            sums = (out_dir / f"demo-{hash16}-BLAKE3SUMS").read_text(encoding="utf-8")
            self.assertIn(f"# {prebuilt.PREBUILT_FORMAT_VERSION}", sums)
            self.assertIn(f"# inputs_blake3: {inputs_digest}", sums)
            self.assertIn(f"{meta['gz_blake3']}  {gz_name}  raw:{meta['raw_blake3']}  size:{len(raw)}", sums)

            # Duplicate target must be rejected
            (in_dir / "dup").mkdir()
            (in_dir / "dup" / gz_name).write_bytes(gz)
            (in_dir / "dup" / "dup.meta.json").write_text(json.dumps(meta), encoding="utf-8")
            with self.assertRaises(ValueError):
                prebuilt.main(["merge-sums", "--in-dir", str(in_dir), "--out-dir", str(out_dir)])

            # Path traversal filename must be rejected
            (in_dir / "dup" / "dup.meta.json").unlink()
            bad_meta = dict(meta)
            bad_meta["filename"] = "../../escape.gz"
            (in_dir / f"demo-{hash16}-aarch64-apple-darwin.meta.json").write_text(
                json.dumps(bad_meta), encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                prebuilt.main(["merge-sums", "--in-dir", str(in_dir), "--out-dir", str(out_dir)])


if __name__ == "__main__":
    unittest.main()
