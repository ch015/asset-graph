"""Scanner and SBOM readers: Grype JSON, Trivy JSON, CycloneDX JSON, SPDX 2.x JSON.

Each file describes one scanned artifact (normally a container image) and yields an
`Artifact`: how to recognise the image, its packages, and its vulnerability findings.
SBOMs without a `vulnerabilities` section list packages only; matching packages to
vulnerabilities is the scanner's job (run `grype sbom:<file>`), and the report says which
images have an SBOM but no scan.

Vulnerability IDs: CVE IDs are used as they are. A GHSA or distribution advisory with
exactly one related CVE is mapped to it; findings with no CVE are kept as "not ranked"
(EPSS, KEV and CVE records are keyed by CVE).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from asset_graph.triage import InputError
from asset_graph.triage.images import ImageKeys

CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.ASCII)  # use with fullmatch
MAX_INPUT_BYTES = 2 * 1024**3


@dataclass(frozen=True)
class ScannerCvss:
    version: str  # "2.0", "3.0", "3.1", "4.0"
    score: float
    vector: str
    source: str  # e.g. "nvd" or the CNA name the scanner reported


@dataclass
class Finding:
    vuln_id: str  # CVE id, or the scanner's id when there is no CVE
    scanner_id: str  # id as written by the scanner (may be GHSA-...)
    package: str
    version: str
    pkg_type: str
    purl: str
    fixed_versions: tuple[str, ...]
    severity: str
    cvss: tuple[ScannerCvss, ...] = ()
    cwes: tuple[str, ...] = ()
    scanner_epss: float | None = None
    scanner_kev: bool | None = None

    @property
    def is_cve(self) -> bool:
        return bool(CVE_RE.fullmatch(self.vuln_id))

    @property
    def component(self) -> str:
        return f"{self.package}@{self.version}"


@dataclass
class Artifact:
    source_file: str
    fmt: str  # grype | trivy | cyclonedx | spdx
    tool: str  # e.g. "grype 0.122.1"
    keys: ImageKeys
    name: str
    packages: int = 0
    findings: list[Finding] = field(default_factory=list)
    has_vulnerability_data: bool = True


def _cve_of(vid: str, related: list[str]) -> str:
    if CVE_RE.fullmatch(vid):
        return vid
    cves = sorted({r for r in related if CVE_RE.fullmatch(r)})
    return cves[0] if len(cves) == 1 else vid


def _version_from_vector(vector: str, fallback: str) -> str:
    m = re.match(r"CVSS:(\d\.\d)/", vector or "")
    if m:
        return m.group(1)
    return fallback


def _load_json(path: Path) -> object:
    p = Path(path)
    if not p.is_file():
        raise InputError(f"{p}: file not found")
    size = p.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise InputError(f"{p}: {size} bytes is over the 2 GiB input limit")
    try:
        return json.loads(p.read_bytes())
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise InputError(f"{p}: not valid JSON ({e})") from None


def detect(doc: object) -> str:
    if not isinstance(doc, dict):
        raise InputError("expected a JSON object at the top level")
    if "matches" in doc and "source" in doc:
        return "grype"
    if "SchemaVersion" in doc and ("Results" in doc or "ArtifactName" in doc):
        return "trivy"
    if doc.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    if str(doc.get("spdxVersion", "")).startswith("SPDX-2"):
        return "spdx"
    if "@context" in doc and "spdx" in json.dumps(doc.get("@context")).lower():
        raise InputError("SPDX 3 JSON-LD is not supported; export SPDX 2.3 JSON "
                         "(syft -o spdx-json)")
    raise InputError("unrecognised format: expected Grype JSON, Trivy JSON, CycloneDX JSON "
                     "or SPDX 2.x JSON")


def load(path: Path) -> Artifact:
    doc = _load_json(path)
    try:
        fmt = detect(doc)
    except InputError as e:
        raise InputError(f"{path}: {e}") from None
    try:
        return {"grype": _grype, "trivy": _trivy, "cyclonedx": _cyclonedx,
                "spdx": _spdx}[fmt](doc, str(path))
    except (KeyError, TypeError, AttributeError, ValueError) as e:
        if isinstance(e, InputError):
            raise
        raise InputError(f"{path}: malformed {fmt} document ({type(e).__name__}: {e})") from None


# ----------------------------------------------------------------------------- Grype

def _grype_cvss(entries: list) -> list[ScannerCvss]:
    out = []
    for c in entries or []:
        vec = c.get("vector") or ""
        score = (c.get("metrics") or {}).get("baseScore")
        if score is None or not vec:
            continue
        out.append(ScannerCvss(_version_from_vector(vec, str(c.get("version", ""))),
                               float(score), vec, str(c.get("source", ""))))
    return out


def _grype(doc: dict, src: str) -> Artifact:
    target = (doc.get("source") or {}).get("target") or {}
    keys = ImageKeys()
    name = src
    if isinstance(target, dict):
        keys.add(target.get("userInput"))
        for t in target.get("tags") or []:
            keys.add(t)
        for d in target.get("repoDigests") or []:
            keys.add(d)
        keys.add(target.get("manifestDigest"))
        keys.add(target.get("imageID"))
        name = target.get("userInput") or name
    elif isinstance(target, str):
        keys.add(target)
        name = target
    desc = doc.get("descriptor") or {}
    art = Artifact(src, "grype", f"{desc.get('name', 'grype')} {desc.get('version', '?')}",
                   keys, name)
    pkgs = set()
    for m in doc.get("matches") or []:
        v = m["vulnerability"]
        a = m["artifact"]
        related = [r.get("id", "") for r in m.get("relatedVulnerabilities") or []]
        cvss = _grype_cvss(v.get("cvss"))
        for r in m.get("relatedVulnerabilities") or []:
            if CVE_RE.fullmatch(r.get("id", "")):
                cvss += _grype_cvss(r.get("cvss"))
        epss = None
        for e in v.get("epss") or []:
            epss = max(epss or 0.0, float(e.get("epss", 0.0)))
        kev = bool(v.get("knownExploited")) if "knownExploited" in v else None
        fix = v.get("fix") or {}
        art.findings.append(Finding(
            vuln_id=_cve_of(v["id"], related), scanner_id=v["id"], package=a["name"],
            version=a.get("version", ""), pkg_type=a.get("type", ""), purl=a.get("purl", ""),
            fixed_versions=tuple(fix.get("versions") or ()),
            severity=str(v.get("severity", "")), cvss=tuple(cvss),
            cwes=tuple(sorted({c.get("cwe", "") for c in v.get("cwes") or [] if c.get("cwe")})),
            scanner_epss=epss, scanner_kev=kev))
        pkgs.add((a["name"], a.get("version", "")))
    art.packages = len(pkgs)
    return art


# ----------------------------------------------------------------------------- Trivy

def _trivy(doc: dict, src: str) -> Artifact:
    keys = ImageKeys()
    keys.add(doc.get("ArtifactName"))
    meta = doc.get("Metadata") or {}
    for t in meta.get("RepoTags") or []:
        keys.add(t)
    for d in meta.get("RepoDigests") or []:
        keys.add(d)
    keys.add(meta.get("ImageID"))
    art = Artifact(src, "trivy", f"trivy (schema {doc.get('SchemaVersion')})", keys,
                   str(doc.get("ArtifactName") or src))
    pkgs = set()
    for res in doc.get("Results") or []:
        for p in res.get("Packages") or []:
            pkgs.add((p.get("Name"), p.get("Version")))
        for v in res.get("Vulnerabilities") or []:
            cvss = []
            for source, body in sorted((v.get("CVSS") or {}).items()):
                for vk, sk, ver in (("V40Vector", "V40Score", "4.0"),
                                    ("V3Vector", "V3Score", "3.1"),
                                    ("V2Vector", "V2Score", "2.0")):
                    if body.get(vk) and body.get(sk) is not None:
                        cvss.append(ScannerCvss(_version_from_vector(body[vk], ver),
                                                float(body[sk]), body[vk], source))
            fixed = v.get("FixedVersion") or ""
            ident = v.get("PkgIdentifier") or {}
            art.findings.append(Finding(
                vuln_id=_cve_of(v["VulnerabilityID"], []), scanner_id=v["VulnerabilityID"],
                package=v["PkgName"], version=v.get("InstalledVersion", ""),
                pkg_type=str(res.get("Type", "")), purl=ident.get("PURL", ""),
                fixed_versions=tuple(x.strip() for x in fixed.split(",") if x.strip()),
                severity=str(v.get("Severity", "")), cvss=tuple(cvss),
                cwes=tuple(sorted(set(v.get("CweIDs") or [])))))
            pkgs.add((v["PkgName"], v.get("InstalledVersion", "")))
    art.packages = len(pkgs)
    return art


# ----------------------------------------------------------------------------- CycloneDX

_CDX_METHOD = {"CVSSv4": "4.0", "CVSSv31": "3.1", "CVSSv3": "3.0", "CVSSv2": "2.0"}


def _cyclonedx(doc: dict, src: str) -> Artifact:
    keys = ImageKeys()
    meta = (doc.get("metadata") or {}).get("component") or {}
    name = meta.get("name") or src
    if meta:
        ver = str(meta.get("version") or "")
        keys.add(f"{meta['name']}@{ver}" if ver.startswith("sha256:") else
                 (f"{meta['name']}:{ver}" if ver else meta["name"]))
        for prop in meta.get("properties") or []:
            if prop.get("name", "").endswith(("image:repoDigest", "image:tag")):
                keys.add(prop.get("value"))
    tools = (doc.get("metadata") or {}).get("tools") or {}
    comps = tools.get("components") if isinstance(tools, dict) else tools
    tool = ", ".join(f"{t.get('name')} {t.get('version', '')}".strip() for t in comps or [])
    by_ref: dict[str, dict] = {}

    def walk(cs):
        for c in cs or []:
            by_ref[c.get("bom-ref") or f"{c.get('name')}@{c.get('version')}"] = c
            walk(c.get("components"))

    walk(doc.get("components"))
    vulns = doc.get("vulnerabilities")
    art = Artifact(src, "cyclonedx", tool or "CycloneDX", keys, name,
                   packages=sum(c.get("type") in ("library", "application", "framework",
                                                  "operating-system", None)
                                for c in by_ref.values()),
                   has_vulnerability_data=vulns is not None)
    for v in vulns or []:
        related = [r.get("id", "") for r in v.get("references") or []]
        cvss = []
        for r in v.get("ratings") or []:
            ver = _CDX_METHOD.get(str(r.get("method", "")))
            if ver and r.get("score") is not None and r.get("vector"):
                vec = r["vector"]
                if ver != "2.0" and not vec.startswith("CVSS:"):
                    vec = f"CVSS:{ver}/{vec}"
                cvss.append(ScannerCvss(ver, float(r["score"]), vec,
                                        str((r.get("source") or {}).get("name", ""))))
        sev = next((str(r.get("severity")) for r in v.get("ratings") or [] if r.get("severity")),
                   "")
        cwes = tuple(sorted({f"CWE-{c}" for c in v.get("cwes") or []}))
        for aff in v.get("affects") or [{"ref": ""}]:
            c = by_ref.get(aff.get("ref", ""), {})
            art.findings.append(Finding(
                vuln_id=_cve_of(v["id"], related), scanner_id=v["id"],
                package=c.get("name", aff.get("ref", "?")), version=str(c.get("version", "")),
                pkg_type=c.get("type", ""), purl=c.get("purl", ""), fixed_versions=(),
                severity=sev, cvss=tuple(cvss), cwes=cwes))
    return art


# ----------------------------------------------------------------------------- SPDX 2.x

def _spdx(doc: dict, src: str) -> Artifact:
    keys = ImageKeys()
    name = str(doc.get("name") or src)
    n = 0
    for p in doc.get("packages") or []:
        purl = next((r.get("referenceLocator") for r in p.get("externalRefs") or []
                     if r.get("referenceType") == "purl"), "")
        if p.get("primaryPackagePurpose") == "CONTAINER" or purl.startswith("pkg:oci/"):
            if purl.startswith("pkg:oci/"):
                m = re.match(r"pkg:oci/[^@]+@(sha256(?:%3A|:)[0-9a-f]{64})(?:\?(.*))?", purl)
                if m:
                    keys.add(m.group(1).replace("%3A", ":"))
                    q = dict(x.split("=", 1) for x in (m.group(2) or "").split("&") if "=" in x)
                    if "repository_url" in q:
                        repo = q["repository_url"].replace("%2F", "/")
                        keys.add(f"{repo}:{q['tag']}" if "tag" in q else repo)
            keys.add(p.get("name") if ":" in str(p.get("name")) or "/" in str(p.get("name"))
                     else None)
        else:
            n += 1
    if not keys.refs and not keys.digests:
        keys.add(name)
    creators = (doc.get("creationInfo") or {}).get("creators") or []
    tool = ", ".join(c.split(":", 1)[1].strip() for c in creators if c.startswith("Tool:"))
    return Artifact(src, "spdx", tool or "SPDX", keys, name, packages=n,
                    has_vulnerability_data=False)
