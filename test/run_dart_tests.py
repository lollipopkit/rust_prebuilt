#!/usr/bin/env python3
"""Runs Dart static analysis and unit tests for prebuilt.dart in a temp workspace.

This keeps the repository free of a root pubspec.yaml so it can be mounted as a
git submodule inside packages published to pub.dev.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PUBSPEC = """\
name: rust_prebuilt_test_harness
publish_to: none

environment:
  sdk: ^3.10.0

dependencies:
  code_assets: ^2.2.0
  hooks: ^2.2.0

dev_dependencies:
  lints: ^6.0.0
  test: ^1.26.0
"""

ANALYSIS_OPTIONS = """\
include: package:lints/recommended.yaml
"""


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="rust_prebuilt_dart_test_") as td:
        work = Path(td)
        (work / "pubspec.yaml").write_text(PUBSPEC, encoding="utf-8")
        (work / "analysis_options.yaml").write_text(ANALYSIS_OPTIONS, encoding="utf-8")
        (work / "test").mkdir()
        shutil.copy2(ROOT / "prebuilt.dart", work / "prebuilt.dart")
        shutil.copy2(
            ROOT / "test" / "prebuilt_test.dart.tmpl",
            work / "test" / "prebuilt_test.dart",
        )

        env = dict(os.environ)
        env["PREBUILT_PY_PATH"] = str(ROOT / "scripts" / "prebuilt.py")
        env["PYTHON_EXECUTABLE"] = sys.executable

        subprocess.run(["dart", "pub", "get"], cwd=work, env=env, check=True)
        subprocess.run(["dart", "analyze", "--fatal-infos"], cwd=work, env=env, check=True)
        subprocess.run(["dart", "test", "-r", "expanded"], cwd=work, env=env, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
