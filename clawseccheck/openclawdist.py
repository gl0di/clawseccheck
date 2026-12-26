"""F-174 - the installed OpenClaw package, as an identity and an integrity marker.

Read-only, stdlib only, no subprocess and no network. A LEAF: it imports `deptree` for the
one thing that module already does well (locate an installed npm package root from PATH,
name-verified against its own manifest) and nothing else from the package. It renders no
verdict - `monitor.py` is the consumer, the same leaf->consumer split `sockets.py`->B340,
`deptree.py`->B349 and `configjournal.py`->B77 already use.

**Why this exists.** B33 ("known-vulnerable OpenClaw version gate", HIGH) and C4 read
`meta.lastTouchedVersion` out of `openclaw.json` - a string the agent writes about itself.
B33 also reads the installed package's version number when it audits this machine's own home
(with `--no-dist` the stamp alone decides), and C4 compares the two numbers. A swapped
`npm install` of openclaw is the top of the supply chain, and no version number shows it:
nothing compared the program files actually on disk. On the maintainer's machine the two
numbers agreed when this was written, which is the expected state and exactly why
the disagreement is worth watching for.

**What each digest can and cannot catch**, because a field called "integrity" that covers
less than its name suggests is the failure this project keeps removing:

* `manifest_sha256` - `package.json`. Moves on a version change, a `bin`/`main`/`exports`
  rewrite, or a dependency-range edit. Instant (116 KB on the real install).
* `lock_sha256` - `npm-shrinkwrap.json`, else `package-lock.json`. Moves when the resolved
  dependency SET moves, which a version bump alone need not do. Instant (133 KB).
* `code_sha256` - the executable surface: everything under `dist/` plus the top-level entry
  scripts. This is the one that catches a swapped build with an untouched `package.json` -
  the actual attack - and it is the only one with a real cost. Measured on the real install,
  newest first: **2026.9.5** - 10,039 files, 199.2 MiB (208,872,930 B), **0.64 s** over three
  consecutive runs, with one identical digest (`4b78566e15b10135`) for the npm-installed tree
  and the extracted tarball, so the install step did not alter `dist/`, `bin/` or the entry
  scripts; **2026.9.4** - 9,249 files, 177.3 MiB, 0.57 s (measured on the tarball);
  **2026.9.2** - 8,858 files, 157.4 MB, 0.59-0.63 s over three consecutive
  runs; **2026.7.1-2** - 7,716 files, 77.8 MB, 0.27-0.32 s. Against a `--monitor` run of
  roughly 7.8 s that is still affordable; a `node_modules` sweep would not be, which is why
  the tree below stops at the package root's own code. Re-measure on every OpenClaw upgrade:
  the surface doubled in bytes between those two releases, and it does NOT move in one
  direction only - 9.1 was 162.7 MB, so 9.2 is a contraction.

**Budget is a security property.** A monitor slow enough to be annoying gets switched off,
so the walk is bounded by file count and by bytes, and a walk that hit a bound says so
(`code_capped`) instead of returning a digest that quietly covers part of the tree. A
partial digest presented as a whole one would be a clean verdict about an unexamined
surface.

Symlinks inside the tree are skipped rather than followed: a link planted in `dist/` could
otherwise pull an arbitrary file into the digest (harmless on its own) or, worse, make the
walk wander outside the package root. Skipping is recorded in `notes`.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from . import pathprobe
from .configloader import loads_shallow
from .deptree import find_package_root

# Bounds on the code walk, set to roughly 2.5x the real install. The margin erodes with every
# release, so it is restored when it has: at 2026.9.2 (8,858 files / 157.4 MB) the old 20,000
# file / 300 MiB caps sat at 44.3% and 52.5%; at 2026.9.5 (10,039 files / 199.2 MiB) they sat
# at 50.2% and 66.4%, and the last release step added ~22 MiB, i.e. four to five releases from
# a `code_capped` digest. The caps were therefore raised on 2026-09-19 to 25,000 files and
# 500 MiB, which puts 2026.9.5 at 40.2% and 39.8% of them. Still generous rather than tight -
# a cap that fires in normal use produces a permanent "could not inspect it all" note, which
# teaches the reader to ignore the line - and the walk stays bounded (~1.6 s at the byte cap).
# A capped digest fails safe (it says `code_capped`) and blind: it cannot catch the swapped
# build it exists for. Re-measure on every upgrade and raise the cap BEFORE it bites; the
# series does not move in one direction only (9.2 shrank), so no single release predicts it.
MAX_CODE_FILES = 25_000
MAX_CODE_BYTES = 500 * 1024 * 1024

# The executable surface, in the order it is walked. `dist/` is where the built code lives;
# the entry scripts are what `npm` wired into PATH. `node_modules/` is deliberately absent -
# it is `deptree.py`'s subject, it is far larger than the budget above, and its install-time
# execution surface is already covered by B349.
_CODE_DIRS = ("dist", "bin")
_CODE_FILE_SUFFIXES = (".mjs", ".js", ".cjs")

_LOCK_NAMES = ("npm-shrinkwrap.json", "package-lock.json")


@dataclass
class InstallInfo:
    """What one installed npm package looks like from outside. All fields are safe to
    persist and to render: no absolute path is carried.

    `root` is deliberately NOT stored - an install path is machine-specific detail that
    would land in a drift baseline and, through it, in the event journal and any report the
    user pastes into an issue. `root_name` (the final directory component) is enough to say
    *which* package this is.
    """

    root_name: str = ""
    version: str = ""
    manifest_sha256: str = ""
    lock_sha256: str = ""
    lock_name: str = ""
    code_sha256: str = ""
    code_files: int = 0
    code_bytes: int = 0
    code_capped: bool = False
    notes: tuple = ()

    def as_dimension(self) -> dict:
        """The snapshot shape. Sorted keys by construction (a dict literal in JSON is
        canonicalised by `snapshot_reference`), and every value is a str/int/bool so it
        survives a JSON round-trip unchanged."""
        return {
            "name": self.root_name,
            "version": self.version,
            "manifest_sha256": self.manifest_sha256,
            "lock_sha256": self.lock_sha256,
            "lock_name": self.lock_name,
            "code_sha256": self.code_sha256,
            "code_files": self.code_files,
            "code_capped": self.code_capped,
        }


def _digest_file(p: Path) -> str:
    """sha256 of one file's bytes, or ``""`` when it cannot be read.

    ``""`` rather than a raised error, and rather than a digest of nothing: an unreadable
    manifest must read as "no value recorded this run" so the consumer's presence guard
    skips the comparison, not as a value that differs from last time.
    """
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return ""


def _read_version(root: Path) -> str:
    """The `version` string out of the package manifest, or ``""``."""
    try:
        # C-664: `version` is a top-level field, so it is read exactly however the file is
        # padded; the old json.loads raised RecursionError out of the monitor on a deep file.
        manifest = loads_shallow((root / "package.json").read_text(encoding="utf-8",
                                                                   errors="replace")).value
    except (OSError, ValueError):
        return ""
    version = manifest.get("version") if isinstance(manifest, dict) else None
    return version if isinstance(version, str) else ""


def _code_files(root: Path) -> "list[str]":
    """Every file on the executable surface as a POSIX-style RELATIVE path, sorted, with
    symlinks excluded.

    Sorted so the digest is stable across filesystems that return directory entries in
    arbitrary order - an unsorted walk would produce a different value for a byte-identical
    install, which is the same false-drift shape the F-173 baseline reference had to remove.

    `os.walk` over strings rather than `Path.rglob`, and relative paths built by slicing
    rather than by `Path.relative_to`. Not premature: measured against the install of the
    day (OpenClaw 2026.7.1-2, 7,717 files / 77.8 MB) the pathlib version took 0.89 s of a
    ~7.8 s monitor run, of which only ~0.3 s was reading bytes - the rest was `Path` object
    churn and 7,717 `relative_to` calls. The rewrite is ~0.35 s. Those figures are kept as
    the historical comparison that decided the rewrite, NOT restated against a current
    install: the pathlib version is gone, so its half cannot be re-measured, and replacing
    only the numbers that can be would turn a real A/B into an invented one. For what the
    walk costs today, see the dated series in the module docstring. Budget is a security property here: a monitor slow
    enough to be annoying gets switched off.

    `followlinks` is left at its default False, and each entry is checked with `islink`
    anyway - the first stops the walk wandering outside the package root through a linked
    directory, the second keeps a linked FILE out of the digest.
    """
    base = str(root)
    prefix = len(base) + 1
    out: list[str] = []
    for name in _CODE_DIRS:
        d = os.path.join(base, name)
        if not os.path.isdir(d) or os.path.islink(d):
            continue
        for dirpath, dirnames, filenames in os.walk(d, followlinks=False):
            dirnames[:] = [x for x in dirnames
                           if not os.path.islink(os.path.join(dirpath, x))]
            for f in filenames:
                full = os.path.join(dirpath, f)
                if not os.path.islink(full):
                    out.append(full[prefix:].replace(os.sep, "/"))
    try:
        for entry in os.scandir(base):
            if (entry.is_file(follow_symlinks=False)
                    and os.path.splitext(entry.name)[1] in _CODE_FILE_SUFFIXES):
                out.append(entry.name)
    except OSError:
        pass
    return sorted(out)


def _digest_code(root: Path, *, max_files: int = MAX_CODE_FILES,
                 max_bytes: int = MAX_CODE_BYTES) -> "tuple[str, int, int, bool]":
    """``(digest, files, bytes, capped)`` over the executable surface.

    The RELATIVE PATH is folded into the digest alongside the bytes, so moving a file
    without changing its contents still moves the value - a rename inside `dist/` is a real
    change to what runs, and a content-only digest would call it identical.
    """
    rels = _code_files(root)
    capped = len(rels) > max_files
    if capped:
        rels = rels[:max_files]
    base = str(root)
    h = hashlib.sha256()
    total = 0
    for rel in rels:
        try:
            with open(os.path.join(base, rel), "rb") as fh:
                data = fh.read()
        except OSError:
            # One unreadable file must not void the whole digest, but it must not be
            # silently equivalent to an absent one either: the path still goes in.
            h.update(f"{rel}\0<unreadable>\0".encode())
            continue
        total += len(data)
        if total > max_bytes:
            capped = True
            break
        h.update(f"{rel}\0{len(data)}\0".encode())
        h.update(data)
    return h.hexdigest(), len(rels), total, capped


def describe_install(binary_name: str = "openclaw", *, which=None,
                     max_files: int = MAX_CODE_FILES,
                     max_bytes: int = MAX_CODE_BYTES) -> "InstallInfo | None":
    """The installed package behind *binary_name*, or None when it cannot be located.

    None, not an empty InstallInfo: "OpenClaw is not installed via a package manager we can
    see" and "it is installed and looks like this" are different facts, and a consumer that
    got an empty record for the first would report every field as having disappeared the
    day the install became visible.
    """
    root = find_package_root(binary_name, which=which)
    if root is None:
        return None
    notes: list[str] = []
    lock_name, lock_digest = "", ""
    for name in _LOCK_NAMES:
        candidate = root / name
        if pathprobe.is_file(candidate):
            lock_name, lock_digest = name, _digest_file(candidate)
            break
    if not lock_name:
        notes.append("no lock file in the package root")
    code_digest, files, size, capped = _digest_code(root, max_files=max_files,
                                                    max_bytes=max_bytes)
    if capped:
        notes.append("the code tree was larger than this run inspects")
    if not files:
        notes.append("no executable surface found in the package root")
    return InstallInfo(
        root_name=root.name,
        version=_read_version(root),
        manifest_sha256=_digest_file(root / "package.json"),
        lock_sha256=lock_digest,
        lock_name=lock_name,
        code_sha256=code_digest if files else "",
        code_files=files,
        code_bytes=size,
        code_capped=capped,
        notes=tuple(notes),
    )


# Version strings carrying one of these tokens are not ordered by this module. npm's own
# pre-release convention puts them after a `-`, where a naive digit scan reads `1.0.0-rc1`
# as (1,0,0,1) and therefore as NEWER than `1.0.0` - which would report an upgrade to a
# release build as a DOWNGRADE, the loudest thing this comparison can say, on the strength
# of a parsing artefact. The real install's `2026.7.1-2` carries no such token and orders
# fine; a build that does simply gets "changed" instead of a direction.
_PRERELEASE_TOKENS = ("rc", "alpha", "beta", "dev", "pre", "next", "canary", "nightly",
                      "snapshot")

_ORDER_UP = "up"
_ORDER_DOWN = "down"
_ORDER_UNKNOWN = "unknown"


def _numeric_parts(version: str) -> "tuple | None":
    """Every digit run in *version* as a tuple of ints, or None when it cannot be ordered.

    None - not an empty tuple - for a version with no digits or with a pre-release token:
    a caller that treated "unorderable" as "equal" would silently stop reporting real moves.
    """
    # Semver build metadata (everything after `+`) is explicitly NOT part of the ordering,
    # and a digit scan that keeps it reads `1.2.3+build7` as (1,2,3,7) - strictly greater
    # than `1.2.3`, so a rebuild of the identical version would report as an upgrade and,
    # in the other direction, as a rollback. Caught by its own test rather than by review.
    base = version.split("+", 1)[0]
    lowered = base.lower()
    if any(tok in lowered for tok in _PRERELEASE_TOKENS):
        return None
    import re  # noqa: PLC0415 - deferred so importing this leaf never costs it unused
    parts = re.findall(r"\d+", base)
    if not parts:
        return None
    return tuple(int(p) for p in parts)


def compare_versions(old: str, new: str) -> str:
    """``"up"`` / ``"down"`` / ``"unknown"`` - never a bool.

    A downgrade is the signal that matters most and is invisible today in both the check and
    the monitor, so it is worth ordering these at all. But a WRONG direction is worse than
    none: "your agent runtime was rolled back to a known-vulnerable build" is the loudest
    sentence this dimension can produce, and it must never come from a parsing artefact.
    Anything this function cannot order confidently returns ``"unknown"``, and the caller
    reports a bare "changed" for that - always true, and enough for the user to act on.
    """
    if not old or not new or old == new:
        return _ORDER_UNKNOWN
    a, b = _numeric_parts(old), _numeric_parts(new)
    if a is None or b is None:
        return _ORDER_UNKNOWN
    if b > a:
        return _ORDER_UP
    if b < a:
        return _ORDER_DOWN
    # Equal numerics, different strings - e.g. `1.2.3` vs `1.2.3+build`. Real difference,
    # no defensible direction.
    return _ORDER_UNKNOWN


def self_reported_version(config: "dict | None") -> str:
    """OpenClaw's own claim about which version last wrote the config
    (`meta.lastTouchedVersion`), or ``""``.

    Grounded against the real config, where it reads `2026.7.1-2` alongside a
    `lastTouchedAt` timestamp. It is a SELF-REPORT: it says which build last saved settings,
    not which build is installed now. The two disagreeing is the interesting state - a
    downgrade leaves the config stamped with the newer version - and neither one alone can
    show it, which is the whole reason both are recorded.
    """
    if not isinstance(config, dict):
        return ""
    meta = config.get("meta")
    if not isinstance(meta, dict):
        return ""
    value = meta.get("lastTouchedVersion")
    return value if isinstance(value, str) else ""


# ---------- C-571: audit-wide grounding ceiling ----------
#
# Every check that reads a config value assumes the installed OpenClaw resolves that
# value the way the build this project last executed against did. `checks/_shared.py`'s
# `_cross_context_default` (B363's B-833 fix) is the proof this assumption breaks in
# practice: `tools.message.crossContext.allowAcrossProviders`'s config PATH and its
# declared schema default/enum did not move between 2026.9.4 and 2026.9.5 - only the
# RESOLVER LINE did (`=== true` -> `!== false`) - so nothing short of executing the
# vendor caught it, and B363 silently PASSed the newly-dangerous default until that fix
# landed. That fix covers the one flip that was found. It says nothing about the next
# one, on the next release, in some other check that has no version-aware branch at all
# - which is the audit-level gap this exists to disclose.
#
# GROUNDED_MAX_VERSION is deliberately NOT "the newest release any one check's window
# validates" - `harnessruntime.ORACLE_MAX` is that, for the one check family narrow
# enough to have a closed, differentially-validated window, and it already degrades to
# `unknown` on its own outside that window, so it needs no help from this constant. This
# is the newest release ANY check in this build was actually measured against, full
# stop - the ceiling the whole report's grounding sits below. A SHIPPED constant (Golden
# Rule #1: no lookup, no phone-home, nothing computed from a live probe of the install),
# bumped by hand whenever a re-grounding pass (CLAUDE.md's C-125) touches a check against
# a newer dist - the same discipline the code-digest measurements above already keep
# release over release. Bump it only when a check was actually re-grounded that far, never
# just because a newer OpenClaw exists. Raised to 2026.9.6 for 4.3.0: the 9.6 pass
# re-recorded the dist citation baseline and widened the harness oracle to 9.6. Raised to
# 2026.9.7 for 4.4.0: the 9.7 pass made B372 and B350 fork on the installed build, taught
# B1 and B2 the config template forms, re-read the B396 and B397 dist claims on 9.7,
# regenerated the schema and state snapshots and re-recorded the dist citation baseline.
# Raised to 2026.9.8 on 2026-10-09: 9.8 removed two config paths no check reads and moved
# no default, table, column or tool table a check stands on (the delta was read against
# the vendor source and the installed dist); the pass added the 9.8 row of the B391 image
# table, re-read the B350, B396 and B397 dist claims there, widened the harness oracle to
# 9.8 and regenerated the schema, state and channel snapshots.
# Raised to 2026.9.9 on 2026-10-10: 9.9 moved nothing a check stands on - the config schema
# is identical (5,408 paths, +0/-0), the 167 dist-verified paths, the 12 state tables, the 132
# vendor tables and the DM-policy manifest differ by version stamp and bundle name only, the
# 773-row harness battery re-ran on the installed build with no moved answer, and no new
# advisory was published. The pass widened the harness oracle to 9.9 and regenerated the
# schema, state, channel and citation snapshots.
# Raised to 2026.10.1 on 2026-10-11: the 167 dist-verified paths are all still accepted by the
# installed build, the DM-policy manifest moved no channel shape (its version stamp, bundle
# name and total path count 5,408 -> 5,430 only), the 773-row harness battery re-ran with no
# moved answer and the oracle window was widened to 10.1, and three citations whose bundle
# names rotated were re-read in the new bundles and still hold. The vendor renamed the
# automatic-repair gate `admitAutomaticConfigRepairSnapshot` -> `canPlanAutomaticConfigRepair`;
# its two $include clauses are unchanged, and it gained two others (it declines a config with
# a retired-format upgrade requirement and now also admits a VALID snapshot that carries a
# legacy Talk voice-call inheritance rule issue); nothing in this repo models either.
# Raised to 2026.10.2 on 2026-10-12: 10.2 moved nothing a check stands on - the config schema
# is identical (5,430 paths, +0/-0), the 167 dist-verified paths, the 13 state tables, the 136
# vendor tables and the DM-policy manifest differ by version stamp, date and bundle name only,
# the 773-row harness battery re-ran on the installed build with no moved answer and the
# oracle window was widened to 10.2, and the B391 default worker image is unchanged. No new
# advisory was published after 2026-10-05.
# Raised to 2026.10.3 on 2026-10-14 on the same evidence: the installed tree equals the
# release tarball, the config schema is identical (5,430 paths, +0/-0), the dist-verified
# paths, state DDL, vendor table set and DM-policy manifest differ by stamp, date and bundle
# name only, the 773-row harness battery and the 999-row retired-format battery re-ran with no
# moved answer (both windows widened to 10.3), the resolved-default oracle located 63 of 205
# paths with 0 flipped (both controls run), the B391 default worker image is unchanged and no
# advisory was published after 2026-10-05.
# Raised to 2026.10.4 on 2026-10-16 on the same evidence: the installed tree equals the
# release tarball, the config schema is identical (5,430 paths, +0/-0), the dist-verified
# paths, state DDL, vendor table set and DM-policy manifest differ by stamp, date and bundle
# name only, the 773-row harness battery and the 999-row retired-format battery re-ran with no
# moved answer (both windows widened to 10.4), the B391 default worker image is unchanged, the
# fleet gate shows no new FAIL and no advisory was published after 2026-10-05.
# Raised to 2026.10.5 on 2026-10-19 -- NOT on stamp-only evidence this time (2026.10.5 is a feature
# release: line-set delta ~76k/93k lines, schema 5,430 -> 5,517 paths). The installed tree equals the
# release tarball; the changes that touch what this tool says were each read and handled: Skill
# Workshop proposals removed (B175/RISK-26 now state the build's own model), two new retired-config
# families (ported, battery 999 -> 1,045 rows, differential against both finders), the user-profiles
# DDL moved to an ensurer (state guard taught the spelling), the dm-policy manifest gained the X
# channel; the 773-row harness battery moved no answer, the resolved-default oracle located 63 of
# 205 paths with 0 real flips (both controls run), the B391 default worker image is unchanged, the
# state-DB drift gate is satisfied for all 16 readers, and the repository advisory endpoint lists the
# same 722 advisories (none published after 2026-09-11). New X-channel guest mode and
# agent-to-agent send are recorded, not covered (maintenance mode).
# Raised to 2026.10.6 on 2026-10-23: a focused reliability patch ("does not introduce new user-facing
# features"). The installed tree equals the release tarball; the config schema is identical (5,517
# paths, +0/-0); the 773-row harness battery moved no answer; the retired-config finder changed in one
# place (an EMPTY plugins.installs record is no longer refused) and the port follows it by build, checked
# over 1,063 rows against the 2026.10.4, 2026.10.5 and 2026.10.6 finders; the default worker image MOVED
# to node:24.22.1-slim (B391 row added) and the resolved-default oracle independently flagged that one
# path (66 of 205 located, both controls run); one vendor state table was added
# (node_worker_launch_boots), the state-DB drift gate is satisfied for all 16 readers; the repository
# advisory endpoint lists the same 722 advisories.
# Raised to 2026.10.9 on 2026-10-30 (C-760), a three-release hop (10.7, 10.8, 10.9) with no triage note
# for 10.7 or 10.8 -- the line delta 10.6 -> 10.9 (1,745 / 4,520 lines) was read in full. The installed
# tree is the release build; the config schema is identical (5,517 paths, +0/-0, every hop); the
# 773-row harness battery moved no answer by label on 10.9 and, run out of the tarballs, on 10.7 and
# 10.8; the retired-config finder bundle is byte-identical 10.6 = 10.9 and the 1,063-row battery did
# not move; the dist-verified paths, state DDL (15 tables), vendor table set (133) and DM-policy
# manifest differ by stamp and bundle name only; the resolved-default oracle located 66 of 205 paths
# with 0 flipped (both controls run); the B391 default worker image is unchanged (node:24.22.1-slim,
# rows added for 10.7-10.9); the state-DB drift gate is satisfied for all 16 readers; the
# repository advisory endpoint lists nothing newer than 2026-09-11.
# Raised to 2026.11.1 on 2026-11-06 (C-785), a hop over 2026.10.10: the schema and state snapshots,
# the dist citation baseline, the DM-policy manifest, the harness and retired-format oracles and the
# B391 default worker image row (node:24.22.1-slim) were all re-grounded on the installed 11.1 dist.
# Raised to 2026.11.2 on 2026-11-09 (C-789): the same set of snapshots, baselines, oracles and the
# B391 image row (unchanged, node:24.22.1-slim) were re-grounded on the installed 11.2 dist.
# Raised to 2026.11.3 on 2026-11-13 (C-799): the same set re-grounded on the installed 11.3 dist;
# the B391 image row is unchanged (node:24.22.1-slim) and `env.vars.*` is covered (C-688).
# Raised to 2026.11.4 on 2026-11-16 (C-801): re-grounded on the installed 11.4 dist; the schema
# gained only `tools.openclaw.autoApproveChanges` (both scopes), which no check reads.
# NOT raised to 2026.11.5 on 2026-11-18 (C-803), deliberately. The 11.5 snapshots are re-grounded,
# but three known false negatives remain on 11.5 (B-1110: heartbeats Doctor moved into cron_jobs;
# B-1111: device keys moved to client/credentials.sqlite; B-1112: tools.github.app.privateKey), so
# claiming 11.5 as grounded would drop the "newer than grounded" disclosure while the audit is known
# to miss them. Raise it when those land.
# Raised to 2026.11.6 on 2026-11-20, over 2026.11.5, once they had landed: B-1110 (scheduled
# actors read the state-DB cron_jobs Doctor moves heartbeats into), B-1111 (B188 stats
# client/credentials.sqlite), B-1112 (a plaintext tools.github.app.privateKey), plus the two
# windowed ports: C-804 (the harness port follows 11.5's pre-GPT-5 OpenAI routing rule) and C-805
# (the retired-format finder is unchanged through 11.6; Doctor's retired-state advice is
# build-aware). On the installed 11.6 (C-806): the schema snapshot is unchanged apart from its
# stamp (167 paths), state schema 36 with 135 vendor tables, the DM-policy manifest moved no
# channel, the default-diff oracle flipped nothing (both controls run), the fleet gate shows no
# new FAIL, and the one advisory published since (GHSA-pw3x-g8v8-fvj2) is in B33 (B-1114).
# Raised to 2026.11.7 on 2026-11-23 (C-810), over 2026.11.6: the schema snapshot (167 paths), the
# state snapshot (schema 36, 135 vendor tables) and the citation baseline are re-grounded on the
# installed 11.7 with only stamps and bundle names moving, the B391 worker image row is added, and
# both windowed ports (the retired-format finder, the Codex-harness runtime) regenerate their
# batteries unchanged, so their windows now end at 2026.11.7.
# The same day's triage (workspace docs/research/openclaw-11.7-triage-2026-11-23.md) found no new
# advisory, a +0/-0 config schema, default-diff 67 unchanged / 0 flipped / 141 unlocatable with both
# controls passing, and the real-fleet FP gate clean (no new FAIL).
# Raised to 2026.11.12 on 2026-11-30 (C-811), over 2026.11.7. 2026.11.11 shipped a minified dist,
# so the test-side dist readers were ported first (both spellings, pinned both ways). Then the
# config snapshot (167 paths), the state snapshot (schema 40, 137 vendor tables: +2 from
# 2026.11.11) and the citation baseline were re-grounded on the installed 11.12, the B391 rows
# for 11.11 and 11.12 added, both windowed ports re-validated with unchanged batteries, and the
# tool-grant tables gained skill_library (2026.11.11's split from skill_workshop).
# Raised to 2026.11.13 on 2026-12-01 (C-811 extended): config schema, state schema and Doctor
# migrations identical to 11.12; snapshots and citations re-stamped, the B391 row added, both
# windowed ports re-validated with unchanged batteries, and the redaction-split pin taught the
# usesBoundedScan helper 11.13 extracted.
# Raised to 2026.12.1 on 2026-12-02: 17 config paths added and none removed (none of them read by a
# check), one state column added to a table no reader selects (state schema v41), Doctor
# migrations identical; snapshots and citations re-stamped, the B391 row added, both windowed
# ports re-validated with unchanged batteries.
# Raised to 2026.12.3 on 2026-12-05 (C-813), over 2026.12.1 (2026.12.2 was never installed): config
# schema +0/-0, state schema v41 unchanged, Doctor migrations identical; snapshots and citations
# re-stamped, the B391 row added, both windowed ports re-validated with unchanged batteries. The
# served build now lives in a release directory behind ~/.openclaw/git-install (B-1124).
GROUNDED_MAX_VERSION: "tuple[int, int, int]" = (2026, 12, 3)


def grounding_gap(installed_version: "str | None"):
    """The installed build's numeric ``(year, month, patch)`` when it is NEWER than
    ``GROUNDED_MAX_VERSION`` - the newest release this build's checks were grounded
    against - else ``None``.

    ``None`` covers "not installed" (``installed_version`` falsy or not a string), "not
    parseable as a version" and "not shaped like a calendar release" (fewer than three
    numeric parts - ``"2026.9"``, ``"0.0.0"`` - sort of a version that no one measured
    this constant against either) and "carries a pre-release token" (``_numeric_parts``
    already answers ``None`` for those, per its own docstring). Every one of those is "we
    cannot place this build on the timeline", never evidence of a gap - the same asymmetry
    ``_cross_context_default``/``_openclaw_generation`` already apply to their own
    thresholds, so an ambiguous version string never manufactures a warning any more than
    it manufactures a verdict.

    Only the first three components are compared, mirroring ``harnessruntime.ORACLE_MAX``'s
    own rule: a correction release of the grounded build itself (``2026.9.5-1``) sorts
    alongside it, not past it, so it does not read as a gap that was never grounded.
    """
    parts = _numeric_parts(installed_version) if isinstance(installed_version, str) else None
    if parts is None or len(parts) < 3:
        return None
    build = parts[:3]
    return build if build > GROUNDED_MAX_VERSION else None
