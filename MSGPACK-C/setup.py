"""
Build the C library and load_verify, then install with the Python package.
Run from repo root: pip install .  or  python -m build
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


def build_c_artifacts():
    """Run make to build libmsgpack.a and load_verify; copy into msgpack_c/_build."""
    repo = Path(__file__).resolve().parent
    build_dir = repo / "build"
    out = repo / "msgpack_c" / "_build"
    out.mkdir(parents=True, exist_ok=True)
    (out / "include" / "msgpack").mkdir(parents=True, exist_ok=True)

    # Build with make (Unix/macOS; Windows would need CMake or similar)
    if sys.platform == "win32":
        print("C build skipped on Windows; use WSL or a Unix environment to build the C library.")
        return
    try:
        subprocess.run(
            ["make", "lib", "load_verify"],
            cwd=repo,
            check=True,
            capture_output=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        print("Warning: make failed (install build-essential / clang and run make manually if needed):", e)
        return

    # Copy artifacts into package for installation
    if (build_dir / "libmsgpack.a").exists():
        shutil.copy2(build_dir / "libmsgpack.a", out / "libmsgpack.a")
    if (build_dir / "load_verify").exists():
        shutil.copy2(build_dir / "load_verify", out / "load_verify")
        os.chmod(out / "load_verify", 0o755)
    if (repo / "include" / "msgpack" / "msgpack.h").exists():
        shutil.copy2(repo / "include" / "msgpack" / "msgpack.h", out / "include" / "msgpack" / "msgpack.h")


class BuildPyWithC(build_py):
    def run(self):
        build_c_artifacts()
        super().run()


setup(
    cmdclass={"build_py": BuildPyWithC},
)
