from __future__ import annotations

import tempfile
from pathlib import Path

from helpers.interop_corpus import write_interop_corpus
from helpers.interop_validator import validate_interop_assets


def test_python_produced_asset_corpus_validates_locally() -> None:
    root_dir = Path(tempfile.mkdtemp(prefix="vouchsafe-py-interop-"))
    write_interop_corpus(root_dir, producer="py")
    validate_interop_assets(root_dir)
