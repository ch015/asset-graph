"""Container image references: normalize and match scans to running workloads.

A scan names its target one way (`httpd@sha256:...`, `docker.io/library/httpd:2.4.49`) and
Kubernetes another (`httpd:2.4.49` in the spec, `docker.io/library/httpd@sha256:...` as the
running image ID). Matching uses, in order: any shared digest, then repository + tag.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


@dataclass(frozen=True)
class ImageRef:
    repo: str  # normalized, e.g. "docker.io/library/httpd"
    tag: str | None
    digest: str | None

    @property
    def short(self) -> str:
        r = self.repo
        for p in ("docker.io/library/", "docker.io/"):
            if r.startswith(p):
                r = r[len(p):]
                break
        if self.digest:
            return f"{r}@{self.digest[:19]}"
        return f"{r}:{self.tag or 'latest'}"


def parse_image(ref: str) -> ImageRef:
    """Parse `[registry/]repo[:tag][@sha256:...]` with Docker Hub defaults."""
    s = ref.strip()
    for prefix in ("docker-pullable://", "docker://", "registry:", "docker:"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    digest = None
    if "@" in s:
        s, d = s.split("@", 1)
        digest = d.lower() if _DIGEST.fullmatch(d.lower()) else None
    tag = None
    last = s.rsplit("/", 1)[-1]
    if ":" in last:
        s, tag = s.rsplit(":", 1)
    parts = s.split("/")
    if len(parts) == 1 or not ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        parts = ["docker.io", *parts]
    if parts[0] in ("index.docker.io", "registry-1.docker.io"):
        parts[0] = "docker.io"
    if parts[0] == "docker.io" and len(parts) == 2:
        parts.insert(1, "library")
    return ImageRef("/".join(parts).lower(), tag, digest)


@dataclass
class ImageKeys:
    """Everything known to identify one image (several digests may refer to it)."""

    refs: list[ImageRef] = field(default_factory=list)
    digests: set[str] = field(default_factory=set)

    def add(self, ref: str | None) -> None:
        if not ref:
            return
        if _DIGEST.fullmatch(ref.strip().lower()):
            self.digests.add(ref.strip().lower())
            return
        r = parse_image(ref)
        self.refs.append(r)
        if r.digest:
            self.digests.add(r.digest)

    def repo_tags(self) -> set[tuple[str, str]]:
        return {(r.repo, r.tag) for r in self.refs if r.tag}

    def repos(self) -> set[str]:
        return {r.repo for r in self.refs}

    @property
    def label(self) -> str:
        for r in self.refs:
            if r.tag:
                return r.short
        return self.refs[0].short if self.refs else (sorted(self.digests) or ["?"])[0][:19]


def match_score(a: ImageKeys, b: ImageKeys) -> int:
    """2 = shared digest, 1 = same repository and tag, 0 = no match."""
    if a.digests & b.digests:
        return 2
    if a.repo_tags() & b.repo_tags():
        return 1
    return 0
