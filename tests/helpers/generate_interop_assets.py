from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
HELPERS = Path(__file__).resolve().parent

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
if str(HELPERS) not in sys.path:
    sys.path.insert(0, str(HELPERS))

from interop_corpus import write_interop_corpus


def main() -> int:
    output_dir = sys.argv[1] if len(sys.argv) > 1 else None
    result = write_interop_corpus(output_dir, producer="py")
    print(result["output_dir"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
