"""Verify the bundled documentation assets against the release manifest."""
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "lenapi" / "static" / "docs"
manifest = json.loads((root / "manifest.json").read_text())
for name, entry in manifest.items():
    if Path(name).name != name:
        raise SystemExit(f"Invalid asset name: {name}")
    if hashlib.sha256((root / name).read_bytes()).hexdigest() != entry["sha256"]:
        raise SystemExit(f"Checksum mismatch: {name}")
print(f"Verified {len(manifest)} documentation assets")
