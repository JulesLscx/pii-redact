"""pii-redact behind the text contract of drawerrr's ``eval-data-leakage``.

Calls the library as any host does. The only setting that is not a default is
the ``IP`` type, which the README documents as opt-in. The vault is a new
temporary file for each case, so that no case helps another one.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from piiredact import Redactor, load_settings  # noqa: E402
from piiredact.config import with_overrides  # noqa: E402


def redact(text: str) -> str:
    with tempfile.TemporaryDirectory(prefix="piiredact_") as folder:
        # No config file and no environment: the same result on every machine.
        settings = load_settings(config={"add_types": ["IP"]}, use_env=False)
        redactor = Redactor(with_overrides(settings, db_path=Path(folder) / "vault.db"))
        try:
            return redactor.redact(text).text
        finally:
            redactor.vault.close()
