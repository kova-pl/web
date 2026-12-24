#!/usr/bin/env python3
"""Cross-platform builder for `native/libkova_web_transport.a`.

Configures and builds the pure-C HTTP/2, QUIC, and HTTP/3 transport backend
using CMake (and Ninja when available), bundles the static archive, writes
`native/build/link_args.txt` for Kova `--link-lib=...` flags, and optionally
runs the native C ABI loopback test suite.
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
NATIVE_DIR = REPO_ROOT / "native"
DEFAULT_BUILD_DIR = NATIVE_DIR / "build"


def resolve_gnutls_link_lib() -> str:
    libdir = subprocess.check_output(
        ["pkg-config", "--variable=libdir", "gnutls"], text=True
    ).strip()
    sysname = platform.system()
    if sysname == "Darwin":
        candidates = [
            Path(libdir) / "libgnutls.dylib",
            Path("/opt/homebrew/opt/gnutls/lib/libgnutls.dylib"),
            Path("/usr/local/opt/gnutls/lib/libgnutls.dylib"),
        ]
    else:
        candidates = [
            Path(libdir) / "libgnutls.so",
            Path(libdir) / "libgnutls.so.30",
            Path("/usr/lib/x86_64-linux-gnu/libgnutls.so"),
            Path("/usr/lib/aarch64-linux-gnu/libgnutls.so"),
            Path("/usr/lib64/libgnutls.so"),
        ]
    for cand in candidates:
        if cand.exists():
            return str(cand.resolve())
    raise RuntimeError(
        f"Unable to locate libgnutls shared library (checked pkg-config libdir={libdir!r})"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build kova-web native transport library")
    parser.add_argument("--build-dir", type=Path, default=DEFAULT_BUILD_DIR)
    parser.add_argument("--deps-cache", type=Path, default=None)
    parser.add_argument("--skip-tests", action="store_true")
    parser.add_argument("--print-link-args", action="store_true")
    args = parser.parse_args()

    build_dir: Path = args.build_dir.resolve()
    deps_cache = args.deps_cache
    if deps_cache is None and os.environ.get("KOVA_WEB_DEPS_CACHE"):
        deps_cache = Path(os.environ["KOVA_WEB_DEPS_CACHE"])

    cmake_args = [
        "cmake",
        "-S", str(NATIVE_DIR),
        "-B", str(build_dir),
        "-DCMAKE_BUILD_TYPE=Release",
        f"-DKOVA_WEB_BUILD_C_TESTS={'OFF' if args.skip_tests else 'ON'}",
    ]
    if shutil.which("ninja"):
        cmake_args.extend(["-G", "Ninja"])
    if deps_cache is not None:
        cmake_args.append(f"-DKOVA_WEB_DEPS_CACHE={deps_cache.resolve()}")

    sub_stdout = sys.stderr if args.print_link_args else None
    subprocess.run(cmake_args, check=True, stdout=sub_stdout)
    subprocess.run(
        ["cmake", "--build", str(build_dir), "--parallel", str(os.cpu_count() or 4)],
        check=True,
        stdout=sub_stdout,
    )

    archive = build_dir / "libkova_web_transport.a"
    if not archive.is_file():
        raise RuntimeError(f"Expected bundled archive not found: {archive}")

    gnutls_lib = resolve_gnutls_link_lib()
    link_flags = [
        f"--link-lib={archive}",
        f"--link-lib={gnutls_lib}",
    ]
    if platform.system() == "Linux":
        link_flags.extend(["--libc=gnu", "--system-libs"])

    link_args_file = build_dir / "link_args.txt"
    link_args_file.write_text("\n".join(link_flags) + "\n", encoding="utf-8")

    if not args.skip_tests:
        subprocess.run(
            ["ctest", "--test-dir", str(build_dir), "--output-on-failure"],
            check=True,
            stdout=sub_stdout,
        )

    if args.print_link_args:
        print(" ".join(link_flags))
    else:
        print(f"Built {archive}")
        print(f"Link args written to {link_args_file}: {' '.join(link_flags)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
