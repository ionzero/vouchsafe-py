from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
HELPERS = Path(__file__).resolve().parent

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
if str(HELPERS) not in sys.path:
    sys.path.insert(0, str(HELPERS))

from interop_validator import validate_interop_assets


def main() -> int:
    args = sys.argv[1:]
    skip_unknown_types = "--skip-unknown-types" in args
    tap = "--tap" in args
    path_args = [arg for arg in args if not arg.startswith("--")]
    if len(path_args) != 1:
        print("Usage: python tests/helpers/validate_interop_assets.py <asset-dir> [--skip-unknown-types] [--tap]", file=sys.stderr)
        return 2
    result = validate_interop_assets(
        path_args[0],
        skip_unknown_types=skip_unknown_types,
        continue_on_failure=tap,
    )
    if tap:
        print("TAP version 13")
        print(f"1..{len(result['results'])}")
        for index, entry in enumerate(result["results"], start=1):
            if entry["status"] == "passed":
                print(f"ok {index} - {entry['name']}")
            elif entry["status"] == "skipped":
                print(f"ok {index} - {entry['name']} # SKIP unknown test type {entry['type']}")
            else:
                print(f"not ok {index} - {entry['name']}")
                print("  ---")
                print(f"  message: {json.dumps(entry['error'])}")
                print("  ...")
    else:
        print(json.dumps({"passed": result["passed"], "failed": result["failed"], "skipped": result["skipped"]}, indent=2))
    return 1 if result["failed"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
