"""Corpus-level redundancy analysis (EXCL-HYG-003): which exclusions are
duplicates of, or fully covered by, another exclusion.

An exclusion is only redundant when another one would exclude everything it
does, for the same hosts, in the same engine:

* same ``type`` (an ML path exclusion does not cover an IOA exclusion) and the
  same tenant (``tenant_cid``);
* the coverer's scope includes the covered one's hosts (global covers
  everything; ``host_group:A,B`` covers ``host_group:A``);
* the coverer's path is a strict superset (paths.covers_segments), not merely
  overlapping;
* the coverer is not near-root: a catastrophic ``C:\\*`` must not make every
  other exclusion look merely "redundant" (EXCL-PATH-001 handles it).

Two equivalent exclusions (exact duplicates, or e.g. ``C:\\x\\*`` vs
``C:\\x\\**``) are reported once: the later one, as a duplicate of the first.

Coverers are indexed by their leading literal segments, so a tenant with
thousands of exclusions is analysed in roughly linear time instead of
comparing every pair.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Optional

from .models import NormalizedExclusion
from .paths import RECURSIVE, base_segments, covers_segments, normalize_segments

WILD = ("*", "?")


@dataclass
class Redundancy:
    coverer: NormalizedExclusion
    duplicate: bool          # True: equivalent to the coverer; False: strictly narrower


def _wild(seg: str) -> bool:
    return any(c in seg for c in WILD)


def _groups(scope: str) -> Optional[FrozenSet[str]]:
    """None = global (all hosts); otherwise the set of host group names."""
    if scope == "global":
        return None
    if scope.startswith("host_group:"):
        names = scope[len("host_group:"):].split(",")
        return frozenset(n.strip().lower() for n in names if n.strip())
    return frozenset([scope.lower()])


def _scope_covers(go: Optional[FrozenSet[str]], gi: Optional[FrozenSet[str]]) -> bool:
    if go is None:
        return True
    if gi is None:
        return False
    return gi <= go


def scope_covers(outer: str, inner: str) -> bool:
    """Does scope `outer` include every host of scope `inner`?"""
    return _scope_covers(_groups(outer), _groups(inner))


def _index_key(b: List[str]):
    """Where a coverer lives in the index.

    * A drive/root-anchored base is keyed by its whole literal prefix (up to the
      first wildcard): it can only cover a value that starts with exactly that
      prefix, so a lookup per value prefix finds just the real ancestors.
    * A ``**\\x\\...`` base is keyed by its first literal segment, which must
      appear somewhere in any value it covers.
    * Anything else (leading wildcard) is checked against every value.
    """
    if b[0] == RECURSIVE:
        return ("**", b[1]) if not _wild(b[1]) else None
    prefix = []
    for seg in b:
        if _wild(seg):
            break
        prefix.append(seg)
    return tuple(prefix) or None


def find_redundant(exclusions: List[NormalizedExclusion]) -> Dict[int, Redundancy]:
    """Map index-into-`exclusions` -> Redundancy for every redundant entry."""
    groups: Dict[tuple, List[int]] = defaultdict(list)
    for idx, e in enumerate(exclusions):
        groups[(e.type, e.tenant_cid)].append(idx)

    segs = [normalize_segments(e.value) for e in exclusions]
    bases = [base_segments(e.value) for e in exclusions]
    scopes = [_groups(e.scope) for e in exclusions]
    out: Dict[int, Redundancy] = {}

    for members in groups.values():
        index: Dict[tuple, List[int]] = defaultdict(list)
        wild: List[int] = []
        for k in members:
            b = bases[k]
            if len(b) < 2:                  # near-root / bare name: never a coverer
                continue
            key = _index_key(b)
            (wild if key is None else index[key]).append(k)

        for idx in members:
            v = segs[idx]
            if not v:
                continue
            cands = set(wild)
            for n in range(1, len(v) + 1):          # every literal prefix of v
                if _wild(v[n - 1]):
                    break
                cands.update(index.get(tuple(v[:n]), ()))
            for s in v:
                if not _wild(s):
                    cands.update(index.get(("**", s), ()))

            for k in sorted(cands):
                if k == idx or not _scope_covers(scopes[k], scopes[idx]):
                    continue
                if not covers_segments(bases[k], v):
                    continue
                equivalent = (_scope_covers(scopes[idx], scopes[k])
                              and covers_segments(bases[idx], segs[k]))
                if equivalent and k > idx:
                    continue                # report the later one of the pair only
                out[idx] = Redundancy(coverer=exclusions[k], duplicate=equivalent)
                break
    return out
