"""Synchronize CME taxonomy JSON into a local, read-only snapshot.

The source is data, not code. Synchronization never executes its commands.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from .core import GuardError

DEFAULT_SOURCE = "https://cmetaxonomy.org/api"
ID_RE = re.compile(r"CME-[0-9]{3,4}\Z")
MAX_BYTES = 2 * 1024 * 1024
MAX_ENTRIES = 5000


def default_snapshot() -> Path:
    data_home = os.environ.get("XDG_DATA_HOME")
    base = Path(data_home).expanduser() if data_home else Path.home() / ".local/share"
    if not base.is_absolute():
        raise GuardError("XDG_DATA_HOME must be an absolute path")
    return base / "cme-guard" / "taxonomy.json"


def parse_json(data: bytes, label: str) -> Any:
    if len(data) > MAX_BYTES:
        raise GuardError(f"Taxonomy response exceeds {MAX_BYTES} bytes: {label}")
    try:
        return json.loads(data)
    except (ValueError, UnicodeError) as exc:
        raise GuardError(f"Invalid taxonomy JSON: {label}") from exc


def validate_entry(entry: Any, expected_id: str) -> dict[str, Any]:
    if not isinstance(entry, dict) or entry.get("cme_id") != expected_id:
        raise GuardError(f"Taxonomy entry does not match {expected_id}")
    if not isinstance(entry.get("control_name"), str) or not entry["control_name"].strip():
        raise GuardError(f"Taxonomy entry {expected_id} has no control name")
    if not isinstance(entry.get("verification", {}), dict):
        raise GuardError(f"Taxonomy entry {expected_id} has invalid verification metadata")
    if not isinstance(entry.get("verification", {}).get("commands", []), list):
        raise GuardError(f"Taxonomy entry {expected_id} has invalid verification commands")
    if "known_mitigations" in entry and "remediation" in entry:
        raise GuardError(f"Taxonomy entry {expected_id} has conflicting mitigation aliases")
    mitigations = entry.get("known_mitigations", entry.get("remediation", []))
    if not isinstance(mitigations, list):
        raise GuardError(f"Taxonomy entry {expected_id} has invalid known mitigation metadata")
    seen: set[str] = set()
    for item in mitigations:
        if not isinstance(item, dict):
            raise GuardError(f"Taxonomy entry {expected_id} contains an invalid known mitigation")
        mid = item.get("id")
        if (not isinstance(mid, str) or not re.fullmatch(r"[a-z][a-z0-9-]*", mid) or mid in seen
                or not isinstance(item.get("name"), str) or not item["name"].strip()
                or not isinstance(item.get("platform"), str) or not isinstance(item.get("steps"), list)):
            raise GuardError(f"Taxonomy entry {expected_id} contains invalid or duplicate known mitigation IDs")
        if "verification" in item and not isinstance(item["verification"], dict):
            raise GuardError(f"Known mitigation {expected_id}/{mid} has invalid verification metadata")
        seen.add(mid)
    return entry


def _request_json(url: str) -> Any:
    req = Request(url, headers={"Accept": "application/json", "User-Agent": "CME-Guard-PoC/0.2"})
    try:
        with urlopen(req, timeout=20) as response:
            # Do not accept a redirect to an unencrypted source.
            if urlsplit(response.geturl()).scheme.lower() != "https":
                raise GuardError("Taxonomy source redirected away from HTTPS")
            raw = response.read(MAX_BYTES + 1)
    except HTTPError as exc:
        code = exc.code
        exc.close()
        raise GuardError(f"Taxonomy sync failed: {url}: HTTP {code}") from exc
    except (URLError, OSError, TimeoutError) as exc:
        raise GuardError(f"Taxonomy sync failed: {url}: {exc}") from exc
    return parse_json(raw, url)


def fetch_remote(source: str) -> list[dict[str, Any]]:
    try:
        parts = urlsplit(source)
        invalid = (parts.scheme.lower() != "https" or not parts.hostname or parts.username or parts.password
                   or parts.query or parts.fragment)
    except ValueError as exc:
        raise GuardError("Invalid remote taxonomy source URL") from exc
    if invalid:
        raise GuardError("Remote taxonomy source must be an HTTPS API base URL without credentials, query, or fragment")
    base = source.rstrip("/")
    index = _request_json(base + "/entries.json")
    if not isinstance(index, list) or not index or len(index) > MAX_ENTRIES:
        raise GuardError("Taxonomy index is empty, oversized, or not an array")
    ids: list[str] = []
    for item in index:
        cid = item.get("cme_id") if isinstance(item, dict) else None
        if not isinstance(cid, str) or not ID_RE.fullmatch(cid) or cid in ids:
            raise GuardError("Taxonomy index has an invalid or duplicate CME ID")
        ids.append(cid)

    def fetch(cid: str) -> dict[str, Any]:
        return validate_entry(_request_json(f"{base}/{cid}.json"), cid)

    # Atomic at the local snapshot boundary: a failed entry leaves the old snapshot intact.
    with ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(fetch, ids))


def load_local(source: str) -> tuple[list[dict[str, Any]], str]:
    root = Path(source).expanduser().resolve()
    if (root / "data/entries").is_dir():
        root = root / "data/entries"
    if not root.is_dir():
        raise GuardError(f"Local taxonomy source is not a directory: {root}")
    paths = sorted(p for p in root.glob("CME-*.json") if ID_RE.fullmatch(p.stem))
    if not paths or len(paths) > MAX_ENTRIES:
        raise GuardError("Local taxonomy directory is empty or oversized")
    entries = []
    for path in paths:
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise GuardError(f"Cannot read taxonomy entry {path}: {exc}") from exc
        entries.append(validate_entry(parse_json(raw, str(path)), path.stem))
    return entries, str(root)


def synchronize(source: str, snapshot: Path) -> dict[str, Any]:
    if source.startswith("https://"):
        entries = fetch_remote(source)
        source_info = {"kind": "https", "location": source.rstrip("/")}
    elif "://" in source:
        raise GuardError("Only HTTPS taxonomy sources are supported")
    else:
        entries, location = load_local(source)
        source_info = {"kind": "directory", "location": location}
    ids = [entry["cme_id"] for entry in entries]
    if len(ids) != len(set(ids)):
        raise GuardError("Taxonomy contains duplicate CME IDs")
    entries.sort(key=lambda item: int(item["cme_id"].split("-")[1]))
    canonical = json.dumps(entries, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    doc = {"schema_version": 1, "synced_at": datetime.now(timezone.utc).isoformat(),
           "source": source_info, "entry_count": len(entries),
           "content_sha256": hashlib.sha256(canonical).hexdigest(), "entries": entries}
    snapshot = snapshot.expanduser()
    tmp_name: str | None = None
    try:
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=snapshot.parent,
                                         prefix=".cme-guard-", delete=False) as stream:
            tmp_name = stream.name
            json.dump(doc, stream, ensure_ascii=True, indent=2)
            stream.write("\n")
        os.replace(tmp_name, snapshot)
        tmp_name = None
    except OSError as exc:
        raise GuardError(f"Cannot write taxonomy snapshot {snapshot}: {exc}") from exc
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    return doc


def read_snapshot(snapshot: Path) -> dict[str, Any]:
    snapshot = snapshot.expanduser()
    try:
        with snapshot.open(encoding="utf-8") as stream:
            doc = json.load(stream)
    except FileNotFoundError as exc:
        raise GuardError(f"No taxonomy snapshot at {snapshot}; run 'python3 -m cme_guard sync' first") from exc
    except (OSError, ValueError, UnicodeError) as exc:
        raise GuardError(f"Cannot read taxonomy snapshot {snapshot}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema_version") != 1 or not isinstance(doc.get("entries"), list):
        raise GuardError("Invalid taxonomy snapshot")
    source = doc.get("source")
    if (not isinstance(source, dict) or source.get("kind") not in ("https", "directory")
            or not isinstance(source.get("location"), str) or not source["location"]
            or not isinstance(doc.get("synced_at"), str) or not doc["synced_at"]):
        raise GuardError("Taxonomy snapshot has invalid source metadata")
    entries = doc["entries"]
    if not entries or len(entries) > MAX_ENTRIES or doc.get("entry_count") != len(entries):
        raise GuardError("Taxonomy snapshot is empty, incomplete, or oversized")
    seen: set[str] = set()
    for entry in entries:
        cid = entry.get("cme_id") if isinstance(entry, dict) else None
        if not isinstance(cid, str) or not ID_RE.fullmatch(cid) or cid in seen:
            raise GuardError("Taxonomy snapshot contains invalid or duplicate IDs")
        validate_entry(entry, cid)
        seen.add(cid)
    canonical = json.dumps(entries, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    if doc.get("content_sha256") != hashlib.sha256(canonical).hexdigest():
        raise GuardError("Taxonomy snapshot content changed; run sync again")
    return doc
