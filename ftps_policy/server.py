"""``python -m ftps_policy.server --config ...`` entry point."""

from .station import main

if __name__ == "__main__":
    raise SystemExit(main())
