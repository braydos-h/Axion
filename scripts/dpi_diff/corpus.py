"""Content-addressed capture downloads and manifest validation."""

from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import tempfile
from urllib.parse import quote
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "tests/corpus/manifest.json"
MAX_CAPTURE_BYTES = 16 * 1024 * 1024
REPO = re.compile(r"https://github.com/([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)")


def fixtures(manifest=MANIFEST):
    document = json.loads(manifest.read_text())
    if document["schema_version"] != 1:
        raise ValueError("Unsupported corpus manifest version")
    by_id = {}
    for entry in document["fixtures"]:
        path = PurePosixPath(entry["path"])
        if path.is_absolute() or ".." in path.parts:
            raise ValueError(f"Invalid capture path: {path}")
        if not re.fullmatch(r"[a-z0-9_-]+", entry["id"]) or entry["id"] in by_id:
            raise ValueError("Invalid or duplicate fixture identifier")
        if not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]):
            raise ValueError(f"Invalid SHA-256: {entry['id']}")
        if entry["source_repository"] != "local":
            if not REPO.fullmatch(entry["source_repository"]) or not re.fullmatch(r"[0-9a-f]{40}", entry["commit"]):
                raise ValueError(f"Unpinned external fixture: {entry['id']}")
        by_id[entry["id"]] = entry
    return by_id


def digest(path):
    with path.open("rb") as stream:
        return sha256(stream.read(MAX_CAPTURE_BYTES + 1)).hexdigest()


def locate(entry, cache, download):
    if entry["source_repository"] == "local":
        path = ROOT / entry["path"]
    else:
        suffix = ".pcapng" if entry["path"].endswith(".pcapng") else ".pcap"
        path = cache / (entry["sha256"] + suffix)
        if not path.exists():
            if not download:
                raise ValueError(f"{entry['id']} absent from cache. Use --download.")
            cache.mkdir(parents=True, exist_ok=True)
            repo = REPO.fullmatch(entry["source_repository"]).group(1)
            url = f"https://raw.githubusercontent.com/{repo}/{entry['commit']}/{quote(entry['path'])}"
            with urlopen(url, timeout=30) as response, tempfile.NamedTemporaryFile(dir=cache, delete=False) as temp:
                incoming = Path(temp.name)
                try:
                    content = response.read(MAX_CAPTURE_BYTES + 1)
                    if len(content) > MAX_CAPTURE_BYTES or sha256(content).hexdigest() != entry["sha256"]:
                        raise ValueError(f"Download integrity failure for {entry['id']}")
                    temp.write(content)
                    temp.close()
                    incoming.replace(path)
                finally:
                    incoming.unlink(missing_ok=True)
    if path.stat().st_size > MAX_CAPTURE_BYTES or digest(path) != entry["sha256"]:
        raise ValueError(f"Cached fixture has wrong size or checksum: {entry['id']}")
    return path.resolve()


def provenance(entry):
    return {key: entry[key] for key in (
        "id", "source_repository", "commit", "path", "sha256", "license", "limitations",
        "redistribution", "protocols", "reference_versions",
    )}
