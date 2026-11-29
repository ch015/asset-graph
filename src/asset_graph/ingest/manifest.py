"""Data manifest and checksum-verified download (DESIGN.md §4.1, §12.1).

The manifest lists every snapshot with the time its data existed
(`taken_at`), the source URL and its sha256. Third-party files are not
committed; `asset-graph fetch` downloads them and verifies the checksum.
Loading always re-verifies the checksum.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

import yaml

KINDS = ("kev", "epss", "cve5")
USER_AGENT = "asset-graph/0.1 (+https://github.com/ch015/asset-graph)"


class ChecksumError(RuntimeError):
    pass


@dataclass(frozen=True)
class SnapshotEntry:
    id: str
    kind: str
    taken_at: datetime
    path: str
    sha256: str
    url: str = ""
    file_date: date | None = None  # EPSS file date
    source: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Manifest:
    path: Path
    snapshots: tuple[SnapshotEntry, ...]

    def of_kind(self, kind: str) -> list[SnapshotEntry]:
        return sorted((s for s in self.snapshots if s.kind == kind), key=lambda s: s.taken_at)


def parse_time(value: object) -> datetime:
    if isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError(f"timestamp without timezone: {value!r}")
    return dt.astimezone(UTC)


def load_manifest(path: Path) -> Manifest:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if data.get("schema") != 1:
        raise ValueError(f"{path}: unsupported manifest schema {data.get('schema')!r}")
    entries = []
    seen = set()
    for raw in data["snapshots"]:
        if raw["kind"] not in KINDS:
            raise ValueError(f"{path}: unknown kind {raw['kind']!r}")
        if raw["id"] in seen:
            raise ValueError(f"{path}: duplicate snapshot id {raw['id']!r}")
        seen.add(raw["id"])
        fd = raw.get("file_date")
        entries.append(
            SnapshotEntry(
                id=raw["id"],
                kind=raw["kind"],
                taken_at=parse_time(raw["taken_at"]),
                path=raw["path"],
                sha256=raw["sha256"].lower(),
                url=raw.get("url", ""),
                file_date=date.fromisoformat(str(fd)) if fd else None,
                source=raw.get("source", {}) or {},
            )
        )
    return Manifest(Path(path), tuple(entries))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(entry: SnapshotEntry, data_dir: Path) -> Path:
    p = Path(data_dir) / entry.path
    if not p.is_file():
        raise FileNotFoundError(
            f"{p} is missing. Run `asset-graph fetch --manifest <manifest>` first."
        )
    got = sha256_file(p)
    if got != entry.sha256:
        raise ChecksumError(f"{p}: sha256 {got} != manifest {entry.sha256}")
    return p


def fetch(manifest: Manifest, data_dir: Path, kinds: list[str] | None = None,
          timeout: float = 120.0, log=print) -> list[Path]:
    """Download missing snapshots, verify sha256, and return their paths.

    Network access happens only here. Tests never call this function.
    """
    out = []
    for entry in manifest.snapshots:
        if kinds and entry.kind not in kinds:
            continue
        dest = Path(data_dir) / entry.path
        if dest.is_file() and sha256_file(dest) == entry.sha256:
            log(f"ok      {entry.id} ({dest})")
            out.append(dest)
            continue
        if not entry.url:
            raise ChecksumError(f"{entry.id}: file missing or wrong checksum, and no url")
        log(f"fetch   {entry.id} <- {entry.url}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(entry.url, headers={"User-Agent": USER_AGENT})
        fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".part-")
        try:
            with os.fdopen(fd, "wb") as fh, urllib.request.urlopen(req, timeout=timeout) as r:
                shutil.copyfileobj(r, fh, 1 << 20)
            got = sha256_file(Path(tmp))
            if got != entry.sha256:
                raise ChecksumError(f"{entry.id}: downloaded sha256 {got} != {entry.sha256}")
            os.replace(tmp, dest)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        log(f"ok      {entry.id} ({dest})")
        out.append(dest)
    return out
