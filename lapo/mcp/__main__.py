"""Module entrypoint for `python -m lapo.mcp --workspace <path>`."""

from lapo.mcp.server import main

if __name__ == "__main__":
    raise SystemExit(main())
