"""Path normalization helpers shared by the path-aware matchers.

Exclusion values come in many shapes (env vars, per-user wildcards, mixed
separators, trailing subtree markers). Everything funnels through here so the
matchers can reason about paths consistently and cross-platform.
"""

from __future__ import annotations

import fnmatch
from typing import List

# Common Windows environment variables expanded to a canonical, comparable form.
# The username segment becomes "*" so per-user paths compare structurally.
ENV_MAP = {
    "%temp%": r"c:\users\*\appdata\local\temp",
    "%tmp%": r"c:\users\*\appdata\local\temp",
    "%appdata%": r"c:\users\*\appdata\roaming",
    "%localappdata%": r"c:\users\*\appdata\local",
    "%public%": r"c:\users\public",
    "%userprofile%": r"c:\users\*",
    "%programdata%": r"c:\programdata",
    "%programfiles%": r"c:\program files",
    "%programfiles(x86)%": r"c:\program files (x86)",
    "%systemroot%": r"c:\windows",
    "%windir%": r"c:\windows",
    "%systemdrive%": r"c:",
}

WILDCARD_CHARS = ("*", "?")


def normalize_segments(path: str, expand_env: bool = True) -> List[str]:
    """Lowercase, expand env vars, unify separators, split into segments."""
    p = (path or "").strip().lower()
    if expand_env:
        for k, v in ENV_MAP.items():
            p = p.replace(k, v)
    p = p.replace("/", "\\")
    return [seg for seg in p.split("\\") if seg != ""]


RECURSIVE = "**"


def _seg_match(base_seg: str, value_seg: str) -> bool:
    """Asymmetric: a wildcard in the *base* (pattern) matches any value segment,
    but a wildcard in the value must equal the base literally. This prevents a
    value like C:\\users\\*\\... from being judged 'under' C:\\users\\public."""
    return base_seg == "*" or base_seg == value_seg


def _is_subtree_marker(seg: str) -> bool:
    """A trailing segment made only of wildcards (``*``, ``**``, ``*.*``) means
    "everything below" rather than naming a concrete child."""
    return seg != "" and all(c in "*?." for c in seg) and any(c in WILDCARD_CHARS for c in seg)


def _prefix_match(v: List[str], b: List[str], i: int = 0, j: int = 0) -> bool:
    """True when base pattern ``b[j:]`` matches a leading run of value ``v[i:]``.

    ``**`` is CrowdStrike's recursive glob ("zero or more path segments"). In
    the value it can absorb any number of base segments, so ``C:\\Users\\**``
    covers ``C:\\Users\\*\\Downloads``; in the base it can absorb any number of
    value segments. Single-segment wildcards keep the asymmetric _seg_match rule.
    """
    while True:
        if j == len(b):
            return True                      # base fully consumed: value is at/under it
        if i == len(v):
            return False                     # value ends above the base
        if v[i] == RECURSIVE:
            # zero segments, or swallow one base segment and stay on the **
            return _prefix_match(v, b, i + 1, j) or _prefix_match(v, b, i, j + 1)
        if b[j] == RECURSIVE:
            return _prefix_match(v, b, i, j + 1) or _prefix_match(v, b, i + 1, j)
        if not _seg_match(b[j], v[i]):
            return False
        i += 1
        j += 1


def _strip_any_volume_prefix(segs: List[str]) -> tuple:
    """Strip a CrowdStrike-style 'any volume / any path' prefix from a value's
    segments. Falcon exclusions are commonly written as ``**\\...`` ("match on
    any volume / any leading path") or as an NT object path
    ``\\Device\\HarddiskVolume3\\...``. Both mean "the drive/leading path is
    unspecified", so for containment checks the remainder should be matched
    against a base regardless of drive. Returns (segments, had_prefix)."""
    if segs and segs[0] == "**":
        return segs[1:], True
    if len(segs) >= 2 and segs[0] == "device" and segs[1].startswith("harddiskvolume"):
        return segs[2:], True
    return segs, False


def path_is_under(value: str, base: str) -> bool:
    """True when `value` is at or below `base` (base treated as a path pattern).

    Handles CrowdStrike's any-volume value prefixes (``**\\...`` and
    ``\\Device\\HarddiskVolume*\\...``): when present, the base may match
    starting anywhere in the remaining value segments and a leading drive
    segment on the base (e.g. ``c:``) is dropped, since the value's volume is
    unspecified. Without such a prefix the original drive-anchored behavior is
    preserved exactly."""
    # A Unix-anchored base (/tmp, /usr/bin) only applies to Unix paths. Without
    # this, the any-volume branch below would match it anywhere inside a
    # Windows value: **\Java\jre\bin\java.exe "under" /bin.
    if (base or "").strip().startswith("/") and not (value or "").strip().startswith("/"):
        return False
    v = normalize_segments(value)
    b = normalize_segments(base)
    # Trailing wildcard-only segments on the base ("*", "**", "*.*") are subtree
    # markers ("everything below"); drop them.
    while b and _is_subtree_marker(b[-1]):
        b.pop()
    if not b:
        return False

    v, any_volume = _strip_any_volume_prefix(v)
    if any_volume:
        # The value's volume/leading path is unspecified. Drop a leading drive
        # segment on the base so the concrete tail can align...
        if b and b[0].endswith(":"):
            b = b[1:]
        if not b or not v:
            return False
        # ...and allow the base to match starting anywhere in the remainder.
        return any(_prefix_match(v, b, start, 0) for start in range(len(v)))

    return _prefix_match(v, b)


def base_segments(base: str) -> List[str]:
    """Normalized segments of a path used as a *base* (subtree): trailing
    wildcard-only segments ("*", "**", "*.*") are dropped as subtree markers."""
    b = normalize_segments(base)
    while b and _is_subtree_marker(b[-1]):
        b.pop()
    return b


def _has_wild(seg: str) -> bool:
    return any(c in seg for c in WILDCARD_CHARS)


def covers_segments(b: List[str], v: List[str], i: int = 0, j: int = 0) -> bool:
    """Strict SUBSET test: is every path the value ``v`` can match inside the
    subtree of base ``b``? (Contrast path_is_under, which asks whether the two
    merely overlap - right for risk rules, wrong for "is this redundant".)

    A value ``**`` is only covered by a base ``**``; a value wildcard segment
    only by a base ``*``/``**``; a base ``*`` covers any single value segment.
    So ``C:\\Vendor\\**`` is NOT covered by ``C:\\Vendor\\App``.
    """
    while True:
        if j == len(b):
            return True
        if i == len(v):
            return False
        if b[j] == RECURSIVE:
            return covers_segments(b, v, i, j + 1) or covers_segments(b, v, i + 1, j)
        if v[i] == RECURSIVE:
            return False
        bj, vi = b[j], v[i]
        if not (bj == "*" or bj == vi
                or (_has_wild(bj) and not _has_wild(vi) and fnmatch.fnmatchcase(vi, bj))):
            return False
        i += 1
        j += 1


def is_path_like(value: str) -> bool:
    """Does the value look like a filesystem path (vs. a bare extension/name)?"""
    return ("\\" in value) or ("/" in value)


def file_extension(value: str) -> str:
    """Extension (lowercased, no dot) only when the value is a bare extension
    pattern such as '*.ps1', '.ps1', or 'ps1' — not a full path ending in .ps1."""
    if is_path_like(value):
        return ""
    name = value.strip().lower().lstrip("*")
    if "." in name:
        return name.rsplit(".", 1)[-1]
    # bare token like "ps1"
    return name if name.isalnum() else ""


def base_name(value: str) -> str:
    """Final path segment (the file/process name), lowercased."""
    segs = normalize_segments(value, expand_env=False)
    return segs[-1] if segs else value.strip().lower()


def wildcard_depth(value: str) -> int:
    """Segment depth (drive = 0) of the first wildcard, or -1 if none.

    Uses the raw value so env-var expansion can't introduce phantom wildcards.

    A leading any-volume prefix is skipped before measuring depth: CrowdStrike
    writes exclusions as ``**\\...`` ("any volume / any leading path") or as an
    NT object path ``\\Device\\HarddiskVolume*\\...``. That prefix is an
    addressing convention, NOT a root-level wildcard, so a specific target like
    ``**\\Vendor\\app.exe`` must not be scored as a near-root (depth<=1)
    exclusion. Genuinely broad shapes keep an early wildcard after the prefix
    (e.g. ``\\Device\\HarddiskVolume*\\Users\\*\\...\\**\\*`` -> depth 1).
    """
    segs, _ = _strip_any_volume_prefix(normalize_segments(value, expand_env=False))
    # Depth is measured with the drive as segment 0 (C:\Users -> Users is 1).
    # An absolute Unix path has no drive segment, so shift it by one:
    # /home/*/x has its wildcard at depth 2 (like C:\Users\*\x), not 1.
    offset = 1 if (value or "").lstrip().startswith("/") else 0
    for idx, seg in enumerate(segs):
        if any(c in seg for c in WILDCARD_CHARS):
            return idx + offset
    return -1
