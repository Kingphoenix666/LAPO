"""CLI entrypoint for `python -m tools.observer_smoke`."""

from __future__ import annotations

import sys

from tools.observer_smoke.runner import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
