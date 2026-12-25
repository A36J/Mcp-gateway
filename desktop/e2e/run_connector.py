"""The connector with its key in a file, for tests on a computer without a credential store."""

import json
import os
import sys
from pathlib import Path

from connector.__main__ import main


class FileStore:
    path = Path(os.environ["E2E_HOME"]) / "gateway-key.json"

    def _records(self) -> dict:
        return json.loads(self.path.read_text()) if self.path.exists() else {}

    def load(self, name: str) -> dict | None:
        return self._records().get(name)

    def save(self, name: str, record: dict) -> None:
        self.path.write_text(json.dumps(self._records() | {name: record}))

    def delete(self, name: str) -> None:
        self.path.write_text(json.dumps({k: v for k, v in self._records().items() if k != name}))


sys.exit(main(FileStore()))
