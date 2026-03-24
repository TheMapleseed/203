"""
msgpack-c: C23 MessagePack library distribution.

Use get_include(), get_lib(), and get_load_verify_path() for paths to
the installed C header, static library, and load_verify binary.
"""

import os
import sys

_basedir = os.path.dirname(os.path.abspath(__file__))
_builddir = os.path.join(_basedir, "_build")


def get_include() -> str:
    """Return the directory containing the msgpack C header (e.g. for -I)."""
    return os.path.join(_builddir, "include")


def get_lib() -> str:
    """Return the path to the static library libmsgpack.a."""
    return os.path.join(_builddir, "libmsgpack.a")


def get_load_verify_path() -> str:
    """Return the path to the load_verify binary (used by the 10-minute load test)."""
    exe = os.path.join(_builddir, "load_verify")
    if sys.platform == "win32" and not exe.endswith(".exe"):
        exe += ".exe"
    return exe


