"""EPSS daily score file reader.

Files from 2022-02-04 onward start with a comment line such as
`#model_version:v2025.03.14,score_date:2025-03-31T12:55:00Z`. Older (v1)
files have no comment; their version is inferred from the date
(DESIGN.md §4.1, §12.1). If both are available and disagree, that is an error.
"""

from __future__ import annotations

import csv
import gzip
import io
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

# first.org/epss/data, checked 2026-11-29 (DESIGN.md §4.1)
MODEL_VERSIONS: list[tuple[date, str]] = [
    (date(2021, 4, 14), "v1"),
    (date(2022, 2, 4), "v2"),
    (date(2023, 3, 7), "v3"),
    (date(2025, 3, 17), "v4"),
    (date(2026, 6, 15), "v5"),
]


def model_generation(on: date) -> str:
    gen = None
    for start, name in MODEL_VERSIONS:
        if on >= start:
            gen = name
    if gen is None:
        raise ValueError(f"no EPSS model before {on}")
    return gen


# model_version strings in file comments -> generation. Only tags confirmed on
# first.org/epss/data are listed; other tags fall back to the date table.
_GEN_BY_TAG = {"v2025.03.14": "v4", "v2026.06.15": "v5"}


@dataclass(frozen=True)
class EpssSnapshot:
    model_version: str  # as written in the file, or inferred generation
    generation: str  # v1..v5
    score_date: datetime  # UTC
    scores: dict[str, tuple[float, float]]  # cve -> (epss, percentile)


def _parse_comment(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in line.lstrip("#").strip().split(","):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def load_epss(path: Path, file_date: date) -> EpssSnapshot:
    raw = Path(path).read_bytes()
    text = gzip.decompress(raw).decode("utf-8") if raw[:2] == b"\x1f\x8b" else raw.decode("utf-8")
    lines = text.splitlines()
    expected_gen = model_generation(file_date)
    if lines and lines[0].startswith("#"):
        meta = _parse_comment(lines[0])
        body = lines[1:]
        model_version = meta.get("model_version", "")
        sd = meta.get("score_date", "")
        if not sd:
            raise ValueError(f"{path}: header comment has no score_date: {lines[0][:80]!r}")
        score_date = datetime.fromisoformat(sd.replace("Z", "+00:00")).astimezone(UTC)
        gen = _GEN_BY_TAG.get(model_version)
        if gen is not None and gen != expected_gen:
            raise ValueError(
                f"{path}: model_version {model_version} ({gen}) disagrees with date "
                f"{file_date} ({expected_gen})"
            )
        gen = gen or expected_gen
    else:
        body = lines
        model_version = expected_gen
        gen = expected_gen
        # v1 files carry no timestamp; treat the score as available at the end of that day
        score_date = datetime(file_date.year, file_date.month, file_date.day, 23, 59, tzinfo=UTC)
    reader = csv.DictReader(io.StringIO("\n".join(body)))
    scores: dict[str, tuple[float, float]] = {}
    for row in reader:
        scores[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
    return EpssSnapshot(model_version, gen, score_date, scores)
