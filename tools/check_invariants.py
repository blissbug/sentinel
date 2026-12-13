"""Release invariant coverage checker, to be implemented before release."""
import sys

if __name__ == "__main__":
    print("Invariant checker is not implemented; release is blocked.", file=sys.stderr)
    raise SystemExit(1)
