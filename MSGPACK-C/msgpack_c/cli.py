"""CLI entry point for the 10-minute load test using the installed load_verify."""

import os
import sys


def run_loadtest():
    from msgpack_c import get_load_verify_path

    build_dir = os.path.dirname(get_load_verify_path())
    # Inject --build-dir so the load test uses the installed binary
    argv = sys.argv[1:]
    if "--build-dir" not in argv:
        argv = ["--build-dir", build_dir] + argv
    else:
        # Replace existing --build-dir with installed path
        try:
            i = argv.index("--build-dir")
            if i + 1 < len(argv):
                argv[i + 1] = build_dir
        except ValueError:
            argv = ["--build-dir", build_dir] + argv
    sys.argv = [sys.argv[0]] + argv
    from tests.load_test import main
    sys.exit(main())
