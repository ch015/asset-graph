"""Current KEV, EPSS and CVE JSON 5 data for triage, with checksums and dates recorded.

`asset-graph feeds update` downloads into a feeds directory (default
`$XDG_CACHE_HOME/asset-graph/feeds`, else `~/.cache/asset-graph/feeds`) and writes
`feeds.lock.json`: for every file its URL, retrieval time, the time its data describes,
sha256 and size. Triage re-checks every sha256 before use and prints the table in the
report, so a result can be traced to the exact data.

Sources (all public; licenses in NOTICE):
- KEV: cisagov/kev-data on GitHub at its default branch's head commit (falls back to the
  cisa.gov feed URL when the GitHub API is unavailable).
- EPSS: `epss_scores-current.csv.gz` from the EPSS data host; the file's own
  `score_date` is recorded.
- CVE JSON 5: cvelistV5. By default only the records the scans mention are fetched, from
  the default branch head commit at update time, and each record's sha256 is recorded
  (`cve5-records/<commit>/lock.json`). `--cve-bulk` downloads the daily release archive
  (about 0.7 GB) instead.

Network access happens only in `update` and in `fetch_records`; `offline=True` never
connects and falls back to the CVSS / EPSS / KEV values the scanner wrote.
"""

from __future__ import annotations

import concurrent.futures
import gzip
import json
import os
import shutil
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import asset_graph
from asset_graph.ingest.cve5 import CveRecord, load_records, summarize
from asset_graph.ingest.epss import load_epss
from asset_graph.ingest.manifest import sha256_file
from asset_graph.triage import FeedError
from asset_graph.triage.scans import CVE_RE

USER_AGENT = f"asset-graph/{asset_graph.__version__} (+https://github.com/ch015/asset-graph)"
KEV_REPO = "cisagov/kev-data"
KEV_FALLBACK = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
CVE_REPO = "CVEProject/cvelistV5"
LOCK = "feeds.lock.json"
MAX_FEED_BYTES = 2 * 1024**3


def default_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "asset-graph" / "feeds"


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _get(url: str, timeout: float = 120.0):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/json, */*"})
    return urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 (https URLs only)


def _download(url: str, dest: Path, log) -> dict:
    if not url.startswith("https://"):
        raise FeedError(f"refusing non-https URL {url}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".part-")
    log(f"fetch   {url}")
    final = url
    try:
        with os.fdopen(fd, "wb") as fh, _get(url) as r:
            final = r.geturl() or url  # e.g. EPSS "current" redirects to the dated file
            if not final.startswith("https://"):
                raise FeedError(f"{url} redirected to non-https {final}")
            n = 0
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                n += len(chunk)
                if n > MAX_FEED_BYTES:
                    raise FeedError(f"{url}: larger than {MAX_FEED_BYTES} bytes")
                fh.write(chunk)
        os.replace(tmp, dest)
    except (urllib.error.URLError, OSError) as e:
        raise FeedError(f"download failed: {url}: {e}") from None
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    out = {"url": url, "path": dest.name, "retrieved_at": _now(), "sha256": sha256_file(dest),
           "bytes": dest.stat().st_size}
    if final != url:
        out["final_url"] = final
    return out


def _github_head(repo: str) -> tuple[str, str] | None:
    """(sha, date) of the default branch head; kev-data's default branch is `develop`."""
    try:
        with _get(f"https://api.github.com/repos/{repo}/commits/HEAD", timeout=30) as r:
            d = json.loads(r.read())
        return d["sha"], d["commit"]["committer"]["date"]
    except (urllib.error.URLError, OSError, KeyError, ValueError):
        return None


CVE_PIN_REUSE = timedelta(hours=24)


def choose_cve_commit(prev_lock: dict | None, head: tuple[str, str], now: datetime
                      ) -> tuple[str, str]:
    """Keep the previous cvelistV5 pin if it is less than a day old (review v0.3 m-11).

    Every new pin starts an empty record cache, so re-pinning on each `--update-feeds`
    re-downloaded every CVE record; records change slowly, KEV and EPSS are still refreshed.
    """
    c5 = (prev_lock or {}).get("cve5") or {}
    try:
        pinned_at = datetime.fromisoformat(str(c5.get("pinned_at")))
    except ValueError:
        pinned_at = None
    if (c5.get("pinned") and c5.get("commit") and pinned_at is not None
            and timedelta(0) <= now - pinned_at < CVE_PIN_REUSE):
        return c5["commit"], c5.get("commit_date")
    return head


def prune_record_caches(feeds_dir: Path, keep: str) -> list[str]:
    """Delete per-commit CVE record caches other than `keep` (only directories this tool
    writes under <feeds>/cve5-records/)."""
    root = Path(feeds_dir) / "cve5-records"
    removed = []
    if root.is_dir():
        for p in sorted(root.iterdir()):
            if p.is_dir() and not p.is_symlink() and p.name != keep:
                shutil.rmtree(p)
                removed.append(p.name)
    return removed


def update(feeds_dir: Path, cve_bulk: bool = False, log=print) -> dict:
    """Download current KEV and EPSS (and the CVE bulk archive if asked); write the lock."""
    d = Path(feeds_dir)
    d.mkdir(parents=True, exist_ok=True)
    try:
        prev = json.loads((d / LOCK).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        prev = None
    lock: dict = {"schema": 1, "updated_at": _now(), "asset_graph_version":
                  asset_graph.__version__}
    head = _github_head(KEV_REPO)
    if head:
        url = (f"https://raw.githubusercontent.com/{KEV_REPO}/{head[0]}/"
               "known_exploited_vulnerabilities.json")
        kev = _download(url, d / "kev.json", log)
        kev["source"] = {"repo": KEV_REPO, "commit": head[0], "commit_date": head[1]}
    else:
        kev = _download(KEV_FALLBACK, d / "kev.json", log)
        kev["source"] = {"note": "GitHub API unavailable; cisa.gov feed, not pinned"}
    try:
        data = json.loads((d / "kev.json").read_text(encoding="utf-8"))
        kev["taken_at"] = str(data["dateReleased"])
        kev["source"].update(catalogVersion=str(data.get("catalogVersion")),
                             count=len(data["vulnerabilities"]))
    except (KeyError, ValueError) as e:
        raise FeedError(f"KEV file is not the expected JSON: {e}") from None
    lock["kev"] = kev
    epss = _download(EPSS_URL, d / "epss_scores-current.csv.gz", log)
    with gzip.open(d / "epss_scores-current.csv.gz", "rt", encoding="utf-8") as fh:
        first = fh.readline().strip()
    meta = dict(p.split(":", 1) for p in first.lstrip("#").split(",") if ":" in p)
    if "score_date" not in meta:
        raise FeedError(f"EPSS file has no score_date header: {first[:80]!r}")
    epss["taken_at"] = meta["score_date"]
    epss["source"] = {"model_version": meta.get("model_version", "")}
    lock["epss"] = epss
    head = _github_head(CVE_REPO)
    now = datetime.now(UTC).replace(microsecond=0)
    pinned_at = now.isoformat()
    if head:
        chosen = choose_cve_commit(prev, head, now)
        if chosen[0] != head[0]:
            pinned_at = prev["cve5"]["pinned_at"]
            log(f"cve5: keeping {chosen[0][:12]} pinned at {pinned_at} (less than a day old)")
        head = chosen
    lock["cve5"] = {"mode": "bulk" if cve_bulk else "records",
                    "repo": CVE_REPO,
                    "commit": head[0] if head else "main",
                    "commit_date": head[1] if head else None,
                    "pinned": bool(head), "pinned_at": pinned_at if head else None}
    if not head:
        log("warning: GitHub API unavailable; CVE records will be read from `main` (not pinned)")
    if cve_bulk:
        try:
            with _get(f"https://api.github.com/repos/{CVE_REPO}/releases/latest", 30) as r:
                rel = json.loads(r.read())
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise FeedError(f"cannot list cvelistV5 releases: {e}") from None
        asset = next((a for a in rel.get("assets", [])
                      if a["name"].endswith("_all_CVEs_at_midnight.zip.zip")), None)
        if asset is None:
            raise FeedError(f"release {rel.get('tag_name')} has no daily archive")
        bulk = _download(asset["browser_download_url"], d / "cve5-bulk.zip.zip", log)
        bulk["source"] = {"release": rel.get("tag_name"), "published_at": rel.get("published_at")}
        bulk["taken_at"] = rel.get("published_at")
        lock["cve5"]["bulk"] = bulk
    (d / LOCK).write_text(json.dumps(lock, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    log(f"wrote {d / LOCK}")
    if head:
        gone = prune_record_caches(d, lock["cve5"]["commit"])
        if gone:
            log(f"removed {len(gone)} CVE record cache(s) of older commits")
    return lock


def read_lock(feeds_dir: Path) -> dict:
    p = Path(feeds_dir) / LOCK
    if not p.is_file():
        raise FeedError(f"{p} not found. Run `asset-graph feeds update` first "
                        "(or pass --offline to use only what the scanner wrote).")
    try:
        lock = json.loads(p.read_text(encoding="utf-8"))
        for key in ("kev", "epss"):
            f = Path(feeds_dir) / lock[key]["path"]
            if not f.is_file() or sha256_file(f) != lock[key]["sha256"]:
                raise FeedError(f"{f}: missing or sha256 differs from {LOCK}; run feeds update")
    except (ValueError, KeyError, TypeError) as e:
        raise FeedError(f"{p}: unreadable ({type(e).__name__}: {e}); run "
                        "`asset-graph feeds update`") from None
    bulk = lock.get("cve5", {}).get("bulk")
    if bulk:
        f = Path(feeds_dir) / bulk["path"]
        if not f.is_file() or sha256_file(f) != bulk["sha256"]:
            raise FeedError(f"{f}: missing or sha256 differs from {LOCK}; run feeds update")
    return lock


# ----------------------------------------------------------------------------- CVE records

def record_path(cve_id: str) -> str:
    _, year, serial = cve_id.split("-")
    return f"cves/{year}/{int(serial) // 1000}xxx/{cve_id}.json"


def fetch_records(feeds_dir: Path, lock: dict, cve_ids: list[str], offline: bool,
                  log=print, workers: int = 16) -> tuple[dict[str, CveRecord], dict]:
    """CVE records for `cve_ids`, fetched once per commit and cached with their sha256."""
    c5 = lock.get("cve5") or {}
    if c5.get("bulk"):
        archive = Path(feeds_dir) / c5["bulk"]["path"]
        cache = Path(feeds_dir) / "cache"
        wanted = set(cve_ids)
        recs = {r.cve_id: r for r in load_records(archive, cache, c5["bulk"]["sha256"])
                if r.cve_id in wanted}
        return recs, {"mode": "bulk", "found": len(recs), "missing": len(wanted - set(recs))}
    commit = c5.get("commit", "main")
    invalid = [c for c in cve_ids if not CVE_RE.fullmatch(c)]  # review v0.3 m-03
    if invalid:
        bad = set(invalid)
        cve_ids = [c for c in cve_ids if c not in bad]
    if not commit or "/" in commit or "\\" in commit or commit in (".", ".."):
        raise FeedError(f"{LOCK}: commit {commit!r} is not a commit id")
    rdir = Path(feeds_dir) / "cve5-records" / commit
    rdir.mkdir(parents=True, exist_ok=True)
    lpath = rdir / "lock.json"
    rlock = json.loads(lpath.read_text(encoding="utf-8")) if lpath.is_file() else {}
    todo = [c for c in cve_ids if c not in rlock]
    if todo and not offline:
        log(f"fetch   {len(todo)} CVE records from {CVE_REPO}@{commit[:12]}")

        def one(cve: str):
            url = f"https://raw.githubusercontent.com/{CVE_REPO}/{commit}/{record_path(cve)}"
            try:
                with _get(url, timeout=60) as r:
                    body = r.read()
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return cve, None, {"status": "not_found", "url": url}
                return cve, None, {"status": f"http_{e.code}", "url": url, "retry": True}
            except (urllib.error.URLError, OSError, ValueError) as e:
                return cve, None, {"status": f"error: {e}", "url": url, "retry": True}
            return cve, body, {"status": "ok", "url": url}

        with concurrent.futures.ThreadPoolExecutor(workers) as ex:
            for cve, body, info in ex.map(one, todo):
                if body is not None:
                    (rdir / f"{cve}.json").write_bytes(body)
                    info["sha256"] = sha256_file(rdir / f"{cve}.json")
                    info["retrieved_at"] = _now()
                if not info.get("retry"):
                    rlock[cve] = info
        tmp = lpath.with_suffix(".tmp")
        tmp.write_text(json.dumps(rlock, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(lpath)
    recs: dict[str, CveRecord] = {}
    for cve in cve_ids:
        info = rlock.get(cve)
        if not info or info.get("status") != "ok":
            continue
        p = rdir / f"{cve}.json"
        if not p.is_file() or sha256_file(p) != info["sha256"]:
            raise FeedError(f"{p}: missing or sha256 differs from {lpath}")
        recs[cve] = summarize(json.loads(p.read_bytes()))
    status: dict[str, int] = {"invalid_id": len(invalid)} if invalid else {}
    for cve in cve_ids:
        s = (rlock.get(cve) or {}).get("status", "not_fetched")
        status[s] = status.get(s, 0) + 1
    return recs, {"mode": "records", "commit": commit, "status": status,
                  "records_lock": str(lpath)}


# ----------------------------------------------------------------------------- loading

@dataclass
class FeedData:
    kev: dict[str, dict] = field(default_factory=dict)  # cve -> KEV entry (dateAdded, ...)
    epss: dict[str, tuple[float, float]] = field(default_factory=dict)
    provenance: list[dict] = field(default_factory=list)
    offline: bool = False


def load_feeds(feeds_dir: Path, offline: bool) -> tuple[FeedData, dict | None]:
    """KEV and EPSS from a verified lock; offline without a lock returns empty data."""
    lock_path = Path(feeds_dir) / LOCK
    if offline and not lock_path.is_file():
        return FeedData(offline=True), None
    lock = read_lock(feeds_dir)
    kev_doc = json.loads((Path(feeds_dir) / lock["kev"]["path"]).read_text(encoding="utf-8"))
    kev = {v["cveID"]: {"dateAdded": v.get("dateAdded"), "dueDate": v.get("dueDate"),
                        "knownRansomwareCampaignUse": v.get("knownRansomwareCampaignUse")}
           for v in kev_doc["vulnerabilities"]}
    taken = datetime.fromisoformat(lock["epss"]["taken_at"].replace("Z", "+00:00"))
    snap = load_epss(Path(feeds_dir) / lock["epss"]["path"], date(taken.year, taken.month,
                                                                   taken.day))
    prov = [
        {"feed": "KEV", "taken_at": lock["kev"]["taken_at"], "sha256": lock["kev"]["sha256"],
         "url": lock["kev"]["url"], "retrieved_at": lock["kev"]["retrieved_at"],
         "detail": f"catalogVersion {lock['kev']['source'].get('catalogVersion')}, "
                   f"{lock['kev']['source'].get('count')} entries"},
        {"feed": "EPSS", "taken_at": lock["epss"]["taken_at"], "sha256": lock["epss"]["sha256"],
         "url": lock["epss"]["url"], "retrieved_at": lock["epss"]["retrieved_at"],
         "detail": f"model {snap.model_version}, {len(snap.scores)} CVEs"},
    ]
    c5 = lock.get("cve5") or {}
    if c5.get("bulk"):
        b = c5["bulk"]
        prov.append({"feed": "CVE JSON 5 (bulk)", "taken_at": b["taken_at"], "sha256": b["sha256"],
                     "url": b["url"], "retrieved_at": b["retrieved_at"],
                     "detail": f"release {b['source'].get('release')}"})
    else:
        prov.append({"feed": "CVE JSON 5 (per record)", "taken_at": c5.get("commit_date"),
                     "sha256": "per record, see records lock", "url":
                     f"https://github.com/{CVE_REPO}/tree/{c5.get('commit')}",
                     "retrieved_at": lock["updated_at"],
                     "detail": f"commit {str(c5.get('commit'))[:12]}"
                               + ("" if c5.get("pinned") else " (not pinned)")})
    return FeedData(kev, snap.scores, prov, offline), lock


def copy_lock(feeds_dir: Path, out_dir: Path) -> None:
    src = Path(feeds_dir) / LOCK
    if src.is_file():
        shutil.copyfile(src, Path(out_dir) / LOCK)
