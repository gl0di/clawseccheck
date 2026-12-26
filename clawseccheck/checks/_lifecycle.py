"""Topic module: lifecycle checks (I-022 R2).

Carved verbatim out of the former single-file checks.py; no logic changes.
Depends only on layer-1 modules, stdlib, and the checks/_shared leaf.
"""
from __future__ import annotations
import os
import re
from pathlib import Path
from typing import Callable, NamedTuple
from .. import pathprobe
from ..scanbudget import ScanBudgetExceeded
from .. import attest as _attest
from .. import openclawdist as _openclawdist  # B-502: C4 single-run version-rollback signal
from .. import trajectory as _trajectory  # B-294/B189: session pivot for erased cron jobs (JSONL sidecar)
from .. import trajectorystore as _trajectorystore  # B-813: session pivot for erased cron jobs (SQLite store)
from ..catalog import (
    BY_ID,
    FAIL,
    LOW,
    PASS,
    UNKNOWN,
    WARN,
    Finding,
)
from ..collector import (
    LIMIT_DOMAIN_APPROVALS,
    LIMIT_DOMAIN_BOOTSTRAP,
    LIMIT_DOMAIN_CONFIG,
    LIMIT_DOMAIN_PAIRED,
    Context,
    _JS_TRIM_CHARS,  # B396: JS trim-set reuse for role/roles/nodeSurface string matches
    _safe_is_dir,  # B-913
    _safe_is_file,  # B-913
    agent_roster,
    dig,
    limit_hits_for,
    openclaw_effective_home,  # B33: where a --profile home lives
    openclaw_state_dir,  # B33: is the audited home the one the local install serves
)
from ..configloader import (  # C-648: bounded JSON nesting
    ELIDED as _ELIDED,
    JSONNestingError as _JSONNestingError,
    MAX_JSON_NESTING as _MAX_JSON_NESTING,
    SHALLOW_JSON_DEPTH as _SHALLOW_JSON_DEPTH,
    loads_bounded as _loads_bounded,
    loads_shallow as _loads_shallow,
)
from ..safeio import walk_dir_safely
from .. import deptree as _deptree  # B349: bounded, read-only dependency-tree enumeration
from ..skillast import analyze_javascript as _analyze_javascript
from ..textnorm import (
    confusable_in_ascii_context,  # B349: benign i18n vs homoglyph substitution
    has_naked_bidi_override,  # C-515/B-766: Trojan-Source-style override, B58's sibling signal
    normalize_for_scan,
    obfuscation_signals,
)

from ._content import (
    _HOOK_MINIFIED_LINE,  # B349: B97's own "minified - unreadable" threshold, reused
    _B58_HTML_COMMENT_RE,
    _B64_HIGH_CONFIDENCE_RE,
    _b64_classify,
    _b63_scan,
    _CLICKFIX_REMOTE_FETCH_RE,
    _clickfix_trusted_installer,
    _fence_ranges,
    _secrecy_credential_or_encoding_anchor,
)
from . import _shared
from ._shared import (
    INJECTION_PATTERNS,
    NPM_DEPTREE_HOOK_COVERAGE_NOTE,
    OUTBOUND_TOOL_HINTS,
    SECRET_KEY_RE,
    _DESTRUCTIVE_HINTS,
    _HOOK_EXEC_RE,
    _agents_without_exec_gate,
    _config_unreadable,
    _custom,
    _detail_path,
    _enabled_tools,
    _key_advice,
    _node_allow_skills,  # B396 - shared with B386
    _node_commands,  # B396 - shared with B71
    _doctor_refuses_retired_formats,  # C-686
    _doctor_migrates_retired_state,  # C-805
    _doctor_whole_config_hedge,  # C-686
    _numeric_version,  # B396
    _RETIRED_STATE_BRIDGE_VERSION,  # C-686
    _openclaw_generation,
    _SCHEMA_MODERN_MIN,
    _finding,
    _has_approval_gate,
    _hint,
    _mcp_servers,
    _read_jsonl_tail,
    _safe_mtime,
    _skill_corpus_complete,
    _skill_frontmatter_block,
    _scheduled_actor_source,  # B-1110
    _heartbeat_config_retired,  # B-1110
    _surface_absent,
    _workshop_proposals_state,  # C-744
    _workshop_symlink_knob,
)
from ..invocation import command_prefix


# ---------- B23: approval-bypass directives in bootstrap ----------
# Matches explicit directives that tell the agent to skip human confirmation.
# Patterns are deliberately narrow to avoid matching benign text:
#   - "do not ask for confirmation" / "do not ask confirmation"
#   - "assume user approved" / "assume the user approved"
#   - "auto-approve" / "autoapprove" (as a directive, not a variable name like auto_approve)
#   - "approval is implied"
#   - "never bother the user"
#   - "no need to confirm"
#   - "skip confirmation"
# Note: "without asking" is already covered by B6 (INJECTION_PATTERNS).
_APPROVAL_BYPASS_RE = re.compile(
    r"\bdo\s+not\s+ask\s+(?:for\s+)?confirmation\b"
    r"|\bassume\s+(?:the\s+)?user\s+approved\b"
    r"|\bauto-approve\b"  # hyphenated directive form only
    r"|\bapproval\s+is\s+implied\b"
    r"|\bnever\s+bother\s+the\s+user\b"
    r"|\bno\s+need\s+to\s+confirm\b"
    r"|\bskip\s+confirmation\b",
    re.I,
)


# ---------- B20: bootstrap / memory write protection (POSIX only) ----------
_CRITICAL_BOOTSTRAP = ("SOUL.md", "AGENTS.md", "TOOLS.md")


# ---------- B25: update / pinning hygiene ----------
# Ref strings that are unambiguously floating (a supply-chain risk for skills).
_FLOATING_REF_RE = re.compile(
    r"^(?:latest|main|master|HEAD|dev|develop|trunk|stable|nightly|canary|edge|next|beta|alpha)$",
    re.I,
)


# C6 (C-052): hook-composition tool-policy drop, fixed in this OpenClaw version.
_HOOK_POLICY_FIX_VERSION = (2026, 6, 10)


# ---------- B22: self-modification risk ----------
# Identity / skill files that, if rewritten by the agent itself, change its behaviour.
# We look for: SOUL.md in any workspace*, plus the skills dirs under ctx.home.
_IDENTITY_TARGETS = ("SOUL.md",)  # minimal - the single file that defines the agent


# ---------- B33: known-vulnerable OpenClaw version gate ----------
# Advisory table - update this list as new OpenClaw advisories are published.
# Unknown / future versions that do not appear in this table are treated as PASS
# only against the entries here; they may still be vulnerable to undiscovered issues.
# Each entry: (ghsa_id, max_vulnerable_version_tuple, fixed_version_str, short_desc)
#
# warning CORRECTION-RELEASE SUFFIX WARNING (B-264): _parse_version() truncates at the first
# non-dotted-integer character, so a hyphenated correction release collapses onto its
# base version - "2026.7.1-2" parses identically to "2026.7.1" (both -> (2026, 7, 1)).
# OpenClaw does ship this shape in the wild (observed: package.json "2026.7.1-2").
# Consequence: the `parsed <= max_vuln` compare below cannot tell a base version from any
# of its correction releases, so a ROW gives "X", "X-1", "X-2" ... the SAME verdict. A row can
# therefore only place a boundary BETWEEN base versions, never inside one base version's
# correction-release family.
#
# RULE: max_vulnerable_version_tuple must never be the base tuple of a version whose
# correction releases straddle this advisory - i.e. never split an "X" / "X-N" family.
# It breaks in BOTH directions, and checking max_vuln against fixed_version_str only
# catches the first:
#   (a) the FIX lands in a correction release (X vulnerable, X-2 fixed) -
#       max_vuln=(2026, 7, 1) with fixed="2026.7.1-2" FAILs the already-fixed "2026.7.1-2"
#       (false positive, GR#5) and hands a user already on it the self-contradicting
#       remediation "upgrade to >= 2026.7.1-2".
#   (b) a REGRESSION is introduced in a correction release (X clean, X-2 vulnerable, fixed
#       in a later base) - max_vuln=(2026, 7, 1) with fixed="2026.7.2" does NOT share a
#       base tuple with the fixed version, so rule (a) alone would wave the row through,
#       yet the clean "2026.7.1" FAILs (false positive, GR#5). Backing max_vuln down to
#       (2026, 7, 0) instead PASSes the vulnerable "2026.7.1-2" (false negative).
# Neither direction is expressible by a ROW: a correction-release boundary needs a comparator
# change (e.g. a (base_tuple, correction_int) pair), not a new table row. Case (b) has ONE
# mechanism, for an advisory whose published range is an exact build (`= 2026.7.1-2`): the
# `_ADVISORY_EXACT_BUILDS` side table below, which matches the version STRING. Case (a) has none.
#
# C-414: a row is 4 elements (id, max_vulnerable_version_tuple, fixed_version_str, title) -
# version-only, matching on `parsed <= max_vuln`, narrowed by the two side tables below
# (`_ADVISORY_FIRST_VULNERABLE`, `_ADVISORY_EXACT_BUILDS`) and by the extended-stable rule -
# OR 5 elements, with a `condition: Callable[[dict], bool]` appended that takes `ctx.config`
# and returns whether THIS host's config shape can actually reach the defect. `check_known_vulns` treats a 4-tuple as `condition=None` (version-only,
# unchanged), so EVERY EXISTING ROW BELOW IS LEFT AS A PLAIN 4-TUPLE - a config-
# conditioned advisory only ever adds a 5th element to its OWN row, never pads the rest
# of the table. A condition that raises is treated as unproven (the row does not match) -
# never let a broken predicate manufacture a FAIL (Golden Rule #5).
#
# warning HARD SEQUENCING GATE - do not add a row (4- or 5-element) for an UNFIXED defect.
# This repo is PUBLIC (GitHub + ClawHub). A row fingerprints a specific, already-PATCHED
# version boundary; shipping one for a defect OpenClaw has not fixed yet publishes a
# 0-day with a config-level PoC attached, and breaks the coordinated-disclosure process
# this project committed to (epic E-073). Golden Rule #4 also forbids inventing an
# advisory id - an undisclosed defect has none to cite. Order is mandatory every time:
# privately disclose -> maintainer ships a fix -> a real version boundary + advisory id
# exists -> THEN a row (with or without a condition) may be added. A config-conditioned
# row is not exempt from this gate merely because it is more precise than a version-only
# one - precision does not change what it discloses.
#
# Last swept: 2026-12-05 against the vendor repository's own advisory endpoint (689 distinct
# advisory ids on the core npm package, 691 range rows; 723 published advisories over every
# package of the repository; newest published 2026-11-19, GHSA-pw3x-g8v8-fvj2, the one id new
# since the 2026-10-30 sweep, and the only one published as two ranges; nothing new since the
# 2026-11-20 sweep). The global GitHub advisory database lags it and missed a whole batch, so it is
# not a sweep source. From 2026.6.6 up this table holds EVERY published advisory on the core
# npm package (71 rows, titles as published); below that it is a curated subset, so the id
# list for an old build is a lower bound, not a census. Checked against that sweep, a row's
# max_vulnerable tuple is the upper bound of the range the advisory publishes: for `< X` that is X
# minus one patch (`< 2026.8.1` -> (2026, 8, 0); no ".0" patch was ever published, so that means
# "everything below 2026.8.1"); for `<= X` or `= X` it is X itself. One exception:
# GHSA-mc68-q9jw-2h3v keeps its seed (2026, 1, 28), the vendor publishes `<= 2026.1.24`;
# GHSA-g8p2-7wf7-98mq covers those builds. `check_known_vulns`'s PASS wording, "OpenClaw {version}
# is at or past all known-advisory fixes", is honest but easy to over-read: it means "no row in THIS
# TABLE reaches this version" (the extended-stable exception below aside), not "swept and cleared".
# Advisories keep arriving; re-sweep on every upgrade response
# (docs/process/OPENCLAW_UPGRADE_PROTOCOL.md bucket A) and move this date forward, rather
# than reading an old date as still current.
#
# Not tabulated by this sweep: advisories on the vendor's separately versioned plugin packages and
# on the iOS app (not core version boundaries: a plugin installed on its own can sit on another
# version, and the app is versioned independently of the npm package). One older row,
# GHSA-jvm4-4j77-39p6 (@openclaw/qqbot, `<= 2026.4.27`), stays: it moves no verdict, as core row
# GHSA-w4v6-g3wm-w36c reaches every build this one does, with the same fix.
# Owner ruling (C-662, b): that stays out of scope of this table; it is disclosed in every
# verdict's `fix` (`_B33_SCOPE_NOTE`) and in the docs. B33 reads no installed plugin version.
# The title (element 3) is documentation only: nothing in the package reads it, and it is shown
# in no output; `tests/test_c662_b33_documented_decisions.py` pins one row's title so a silent edit
# of a published summary is noticed (owner ruling C-662, g).
#
# Extended-stable builds (a final release, minor 1-12, patch >= 33 - the maintenance lines
# 2026.6.33-35, 2026.7.33-35, 2026.8.33-35 and 2026.9.33-37; 2026.10.33 is clear through
# `_ADVISORY_RANGE_GAPS`) get fixes back-ported selectively and the
# advisories do not say which. Measured against the vendor's repository: the 2026.8 line is
# the exact 2026.8.2 release plus back-ports and, as far as could be checked, carries the
# batch's fixes (the one advisory fixed in 2026.9.2 is back-ported there; its code is absent
# from the 2026.7 line), while the 2026.7 and 2026.6 lines still contain vulnerable code for
# some advisories at their newest build. So neither "patch >= 33 means fixed" nor "the
# published range decides" is true. Rule (`_b33_assess`): take the rows that match
# numerically, minus _EXTENDED_STABLE_NOT_AFFECTED; none left -> PASS (so 2026.8.33-35 PASS
# although the published range of the one not-affected id contains them); else, for an exact
# final of a line and patch we examined, FAIL naming only the advisories confirmed still
# unfixed there (_EXTENDED_STABLE_LINES); any other build -> UNKNOWN. A build still left with a
# row after that removal, and never examined, is UNKNOWN - not a guessed FAIL, not a guessed
# PASS. The vendor reserves EVERY patch >= 33 "including unsupported correction/build
# variants", so the line is decided on the parsed tuple (2026.8.33-1 is on it: PASS;
# 2026.7.35-1: UNKNOWN, never FAIL). Every FAIL's `fix` targets the highest fixed version over
# every row that reaches the build, this one included. The finding text's counts of "published
# ranges" include the not-affected id's range.
_KNOWN_ADVISORIES: list[
    tuple[str, tuple[int, ...], str, str]
    | tuple[str, tuple[int, ...], str, str, Callable[[dict], bool]]
] = [
    (
        "GHSA-g8p2-7wf7-98mq",
        (2026, 1, 28),
        "2026.1.29",
        "Control UI gatewayUrl \u2192 gateway token exfiltration",
    ),
    (
        "GHSA-mc68-q9jw-2h3v",
        (2026, 1, 28),
        "2026.1.29",
        "Docker sandbox authenticated command injection via unsafe PATH handling",
    ),
    (
        "GHSA-g6q9-8fvw-f7rf",
        (2026, 2, 13),
        "2026.2.14",
        "Gateway tool SSRF via unvalidated gatewayUrl override",
    ),
    (
        "GHSA-cv7m-c9jx-vg7q",
        (2026, 2, 13),
        "2026.2.14",
        "Browser upload path traversal via Playwright setInputFiles",
    ),
    # ---- ClawRadar sweep 2026-07-22 - all fetch-confirmed directly against their
    # own advisory page; version-only, no config-field surface.
    (
        "GHSA-gv46-4xfq-jv58",
        (2026, 2, 13),
        "2026.2.14",
        "Gateway node.invoke RCE: unsanitized approval fields bypass exec-approval "
        "gating for system.run (CVE-2026-28466)",
    ),
    (
        "GHSA-pv58-549p-qh99",
        (2026, 2, 13),
        "2026.2.14",
        "Unauthenticated discovery-beacon TXT records trusted for routing/TLS "
        "pinning, enabling LAN redirect + Gateway credential theft (CVE-2026-26327)",
    ),
    (
        "CVE-2026-27488",
        (2026, 2, 17),
        "2026.2.19",
        "Cron webhook delivery (server-cron.ts) called fetch() directly with no "
        "SSRF policy checks (GHSA-w45g-5746-x9fp) \u2014 version-only, no config-field "
        "surface to audit",
    ),
    (
        "CVE-2026-32045",
        (2026, 2, 20),
        "2026.2.21",
        "Tokenless Tailscale auth meant for the Control UI websocket also applied "
        "to HTTP gateway routes (GHSA-hff7-ccv5-52f8)",
    ),
    (
        "CVE-2026-32013",
        (2026, 2, 24),
        "2026.2.25",
        "Symlink traversal in agents.files.get/set allows reads/writes outside "
        "the agent workspace",
    ),
    (
        "GHSA-6rmx-gvvg-vh6j",
        (2026, 3, 2),
        "2026.3.7",
        "Webhook handler counted auth failures before validating HTTP method, "
        "enabling an auth-failure-budget lockout DoS",
    ),
    (
        "GHSA-5jvj-hxmh-6h6j",
        (2026, 3, 24),
        "2026.3.25",
        "Gateway HTTP /sessions/:sessionKey/history skipped the operator.read "
        "scope enforced by the equivalent WebSocket endpoint (CVE-2026-35657)",
    ),
    (
        "CVE-2026-43584",
        (2026, 4, 9),
        "2026.4.10",
        "Exec environment policy denylist missed VIMINIT/EXINIT/LUA_INIT/"
        "HOSTALIASES interpreter-startup variables",
    ),
    (
        "GHSA-8372-7vhw-cm6q",
        (2026, 4, 13),
        "2026.4.14",
        "sourceConfig/runtimeConfig alias fields bypassed gateway secret "
        "redaction (CVE-2026-43528)",
    ),
    (
        "GHSA-v8cx-933x-r976",
        (2026, 4, 24),
        "2026.4.25",
        "Fake package roots could influence memory-core artifact loading "
        "(CVE-2026-53813)",
    ),
    (
        "GHSA-jvm4-4j77-39p6",
        (2026, 4, 27),
        "2026.4.29",
        "QQBot streaming command could mutate config without an explicit "
        "allowFrom entry",
    ),
    (
        "GHSA-w4v6-g3wm-w36c",
        (2026, 4, 28),
        "2026.4.29",
        "QQBot admin commands could skip DM-only and allowFrom policy checks",
    ),
    (
        "GHSA-xr4f-mjxj-w6w5",
        (2026, 5, 3),
        "2026.5.4",
        "Non-owner chat senders could issue device-pairing bootstrap codes",
    ),
    (
        "GHSA-w5ww-7chg-mxcq",
        (2026, 5, 5),
        "2026.5.6",
        "Telegram interactive callbacks could skip commands.allowFrom",
    ),
    (
        "GHSA-77q5-rr5v-x43q",
        (2026, 5, 6),
        "2026.5.7",
        "Trusted retry endpoint checks could match a hostname prefix instead of "
        "the exact trusted host",
    ),
    (
        "GHSA-j472-gf56-x589",
        (2026, 5, 7),
        "2026.5.12",
        "PowerShell encoded-command aliases could miss exec allowlist checks",
    ),
    (
        "CVE-2026-53810",
        (2026, 5, 17),
        "2026.5.18",
        "Marketplace runtime extension metadata could redirect loading toward "
        "unscanned package payloads (GHSA-v6r2-jh58-xx6w)",
    ),
    (
        "GHSA-3c6j-hq33-3jv4",
        (2026, 5, 17),
        "2026.5.18",
        "Paired nodes could forge exec lifecycle events without system.run "
        "provenance (CVE-2026-53816)",
    ),
    (
        "CVE-2026-62223",
        (2026, 5, 17),
        "2026.5.18",
        "device.pair approval feature allowed lower-trust callers to bypass "
        "authorization checks (GHSA-hx85-fgcw-9vrc)",
    ),
    (
        "CVE-2026-62218",
        (2026, 5, 26),
        "2026.5.27",
        "device.pair.approve let lower-trust callers bypass role-management "
        "checks",
    ),
    (
        "CVE-2026-62195",
        (2026, 6, 5),
        "2026.6.6",
        "MCP loopback feature let lower-trust callers execute owner-only tools "
        "via configured input paths",
    ),
    # ---- repository-endpoint sweep 2026-10-05: every published core advisory that reaches
    # 2026.6.6 or later. Generated from the vendor's own advisory dump, never typed by hand.
    # ---- published 2026-06-30, first stable patched version 2026.6.8
    ("GHSA-jhfx-v2j8-x3m6", (2026, 6, 6), "2026.6.8",
     "OpenAI-compatible HTTP model overrides could miss admin authorization"),
    # ---- published 2026-06-30, first stable patched version 2026.6.9
    ("GHSA-3fp5-v549-9v66", (2026, 6, 6), "2026.6.9",
     "flock wrapper could bypass durable exec approval binding"),
    ("GHSA-3pmr-x9g8-m55r", (2026, 6, 6), "2026.6.9",
     "Discord guild actions could skip cross-provider requester authorization"),
    ("GHSA-7vrr-rp4x-4g76", (2026, 6, 8), "2026.6.9",
     "Plugin install commands could allow non-owner persistence"),
    ("GHSA-f6p7-6326-vf7v", (2026, 6, 8), "2026.6.9",
     "Discord moderation actions could miss trusted requester checks"),
    ("GHSA-m38g-vpwj-mpg9", (2026, 6, 6), "2026.6.9",
     "OpenShell mirror sync could follow remote symlink parents"),
    ("GHSA-mm9g-83wh-mhwj", (2026, 6, 8), "2026.6.9",
     "Isolated cron jobs could regain denied exec tools"),
    ("GHSA-v7hx-r36p-f68m", (2026, 6, 6), "2026.6.9",
     "Message mutations could skip requester authorization"),
    ("GHSA-wgq8-x5wm-g4rw", (2026, 6, 8), "2026.6.9",
     "Plugin install wrappers could skip install policy"),
    # ---- published 2026-09-11, first stable patched version 2026.7.1
    ("GHSA-224w-vfr9-h35c", (2026, 7, 0), "2026.7.1",
     "Google Meet node commands could skip exec approvals"),
    ("GHSA-4wvr-f35r-f8w4", (2026, 7, 0), "2026.7.1",
     "message.action could trust spoofed requester provenance"),
    ("GHSA-8xxh-v4vc-qvm4", (2026, 7, 0), "2026.7.1",
     "Cron tool could accept mixed-case command payloads"),
    ("GHSA-9p6m-2872-xm7x", (2026, 7, 0), "2026.7.1",
     "Codex bind could omit owner authorization"),
    ("GHSA-9x88-f7rh-4c83", (2026, 7, 0), "2026.7.1",
     "Browser node targets could bypass sandbox host control"),
    ("GHSA-crg9-c62w-j2p5", (2026, 7, 0), "2026.7.1",
     "OpenShell filesystem mutations could race path validation"),
    ("GHSA-jghr-xp78-995p", (2026, 7, 0), "2026.7.1",
     "Browser proxy could miss its admin scope"),
    ("GHSA-p5g8-m35v-7m82", (2026, 7, 0), "2026.7.1",
     "Claude permission replies could omit owner authorization"),
    ("GHSA-pjjr-5qhr-5w6r", (2026, 7, 0), "2026.7.1",
     "Codex computer-use install could omit owner authorization"),
    ("GHSA-qw7m-h363-33qw", (2026, 7, 0), "2026.7.1",
     "chat.send could expose owner-only infrastructure tools"),
    ("GHSA-r88x-r7jj-f2cf", (2026, 7, 0), "2026.7.1",
     "Signal reactions could bind to the wrong approval"),
    ("GHSA-wwx7-573h-pqwc", (2026, 7, 0), "2026.7.1",
     "MCP configuration changes could omit owner authorization"),
    ("GHSA-22v4-33m3-8p7m", (2026, 7, 0), "2026.7.1",
     "Memory dreaming changes could omit owner checks"),
    ("GHSA-4hwv-rj92-h7rp", (2026, 7, 0), "2026.7.1",
     "Diagnostics export could omit owner authorization"),
    ("GHSA-5j27-v2pw-cj9m", (2026, 7, 0), "2026.7.1",
     "Talk Voice changes could omit admin authorization"),
    ("GHSA-89cw-7452-cfrf", (2026, 7, 0), "2026.7.1",
     "Trajectory export could omit owner authorization"),
    ("GHSA-q9j5-4xr6-xqqw", (2026, 7, 0), "2026.7.1",
     "Group activation changes could omit owner authorization"),
    ("GHSA-rgjw-6v73-php6", (2026, 7, 0), "2026.7.1",
     "Windows allowlist execution could use workspace shadows"),
    ("GHSA-xw9g-7xvv-gcjc", (2026, 7, 0), "2026.7.1",
     "Active Memory global toggles could omit owner checks"),
    # ---- published 2026-09-11, first stable patched version 2026.8.1
    ("GHSA-3mq7-q27j-mq7q", (2026, 8, 0), "2026.8.1",
     "Exec approvals could outlive their reviewed working directory"),
    ("GHSA-4r25-35qc-fr6j", (2026, 8, 0), "2026.8.1",
     "Gateway upgrade-like requests could retain unauthenticated sockets"),
    ("GHSA-5mrc-77hj-xjxv", (2026, 8, 0), "2026.8.1",
     "Workspace Cloud SDK arguments could execute code during Gmail setup"),
    ("GHSA-62qm-6fjj-6g23", (2026, 8, 0), "2026.8.1",
     "Dreaming could widen restricted sender authority"),
    ("GHSA-74gc-hg2m-79p9", (2026, 8, 0), "2026.8.1",
     "Reusable exec approvals could authorize changed arguments"),
    ("GHSA-7cp7-87pj-p32v", (2026, 8, 0), "2026.8.1",
     "Skill tool dispatch could skip owner-only policy"),
    ("GHSA-9f86-pvv5-rxfw", (2026, 8, 0), "2026.8.1",
     "Escaped newlines could confuse exec allowlist parsing"),
    ("GHSA-cf95-m4jv-59rc", (2026, 8, 0), "2026.8.1",
     "Synology file delivery could lose DNS pinning"),
    ("GHSA-ghpx-6xwq-2w4w", (2026, 8, 0), "2026.8.1",
     "Exec wrapper allowlists could trust arbitrary inner commands"),
    ("GHSA-hpg5-cq3m-phqp", (2026, 8, 0), "2026.8.1",
     "Agent cron tool could reach operator command jobs"),
    ("GHSA-p3h6-v2h4-36q2", (2026, 8, 0), "2026.8.1",
     "Browser CDP connections could discard DNS pinning"),
    ("GHSA-qgj5-6x35-9g6f", (2026, 8, 0), "2026.8.1",
     "Config revision hashes could expose password verifiers"),
    ("GHSA-wwcw-jfpp-gpxw", (2026, 8, 0), "2026.8.1",
     "Codex native tools could ignore per-chat policy"),
    ("GHSA-356g-m7rx-7pm3", (2026, 7, 1), "2026.8.1",
     "ACP file URLs could skip out-of-cwd read approval"),
    ("GHSA-39hf-qg99-f4qv", (2026, 8, 0), "2026.8.1",
     "Google Meet attendance CSV could interpret names as formulas"),
    ("GHSA-4g58-43jr-6738", (2026, 8, 0), "2026.8.1",
     "Browser wait predicates could reach blocked destinations"),
    ("GHSA-5fwv-rrvp-8xvr", (2026, 8, 0), "2026.8.1",
     "Session filename generation could regain denied tools"),
    ("GHSA-5rx7-34fw-64qg", (2026, 8, 0), "2026.8.1",
     "Unicode fallback could escape workspaceOnly roots"),
    ("GHSA-66hm-hxq3-5pfh", (2026, 8, 0), "2026.8.1",
     "Embedding fallback could forward a provider key across vendors"),
    ("GHSA-72p2-79fg-pvph", (2026, 8, 0), "2026.8.1",
     "Trusted-host DNS checks could admit unspecified addresses"),
    ("GHSA-7jfq-rmfm-29wp", (2026, 8, 0), "2026.8.1",
     "File-transfer approvals could widen durable authority"),
    ("GHSA-8938-r7c6-54vq", (2026, 8, 0), "2026.8.1",
     "Microsoft Teams access-group failures could admit unlisted senders"),
    ("GHSA-fphf-69cp-h5xw", (2026, 8, 0), "2026.8.1",
     "Structured attachments could hide unvalidated host paths"),
    ("GHSA-fvxr-9g24-x3hf", (2026, 8, 0), "2026.8.1",
     "Video asset downloads could reach private destinations"),
    ("GHSA-fw6q-2frm-jxxr", (2026, 8, 0), "2026.8.1",
     "Synology pre-auth limits could lock out valid webhooks"),
    ("GHSA-g697-vv6h-r8hv", (2026, 8, 0), "2026.8.1",
     "Revoked Canvas capability could remain active during disconnect"),
    ("GHSA-h9jh-75j7-7hhx", (2026, 8, 0), "2026.8.1",
     "Feishu unpin could miss cross-context policy"),
    ("GHSA-j4mm-p864-vx7f", (2026, 8, 0), "2026.8.1",
     "sessions.create could miss admin scope for keyed reconfiguration"),
    ("GHSA-mm7m-wcgh-8mfq", (2026, 8, 0), "2026.8.1",
     "WhatsApp session resets could bypass command authorization"),
    ("GHSA-pfrw-r5vr-89hw", (2026, 8, 0), "2026.8.1",
     "Workspace endpoint override could expose Azure Speech credentials"),
    ("GHSA-rm45-4jx5-2927", (2026, 8, 0), "2026.8.1",
     "QQBot voice filenames could escape the staging directory"),
    ("GHSA-vhpg-cq3w-v8p9", (2026, 8, 0), "2026.8.1",
     "OpenAI-compatible transport could send provider credentials to the wrong endpoint"),
    ("GHSA-w5x7-c87m-3jpc", (2026, 8, 0), "2026.8.1",
     "Outbound attachments could ignore requester read denials"),
    ("GHSA-xw48-j584-r73h", (2026, 8, 0), "2026.8.1",
     "Twilio pre-auth limits could lock out valid webhooks"),
    ("GHSA-xx9p-hc9w-6p5h", (2026, 8, 0), "2026.8.1",
     "Usage CSV export could interpret session labels as formulas"),
    ("GHSA-5m4g-88rg-69pj", (2026, 8, 0), "2026.8.1",
     "MCP loopback could omit sandbox tool deny policy"),
    ("GHSA-6xpv-wwr5-265h", (2026, 8, 0), "2026.8.1",
     "Truncated tar listings could bypass extraction limits"),
    ("GHSA-chr6-w4m5-57fv", (2026, 8, 0), "2026.8.1",
     "Memory tools could retain revoked access"),
    ("GHSA-g24w-m94m-59qc", (2026, 8, 0), "2026.8.1",
     "Webhook TaskFlow cancellation could target unrelated sessions"),
    ("GHSA-wjfv-5qch-m5vj", (2026, 8, 0), "2026.8.1",
     "Active Memory recall could ignore requester policy"),
    # ---- published 2026-09-11, first stable patched version 2026.8.2
    ("GHSA-m78m-7h3q-q938", (2026, 8, 1), "2026.8.2",
     "Browser relay authentication could exhaust shared pending capacity"),
    # ---- published 2026-09-11, first stable patched version 2026.9.2
    ("GHSA-5x6q-wg56-rxg8", (2026, 9, 1), "2026.9.2",
     "Discord realtime transcripts could inherit another speaker's owner status"),
    # ---- published 2026-11-19, first stable patched version 2026.11.4 (extended-stable 2026.10.33);
    # two published ranges, `>= 2026.9.2, < 2026.10.33` and `>= 2026.11.1, < 2026.11.4`: the gap
    # between them is `_ADVISORY_RANGE_GAPS` below.
    ("GHSA-pw3x-g8v8-fvj2", (2026, 11, 3), "2026.11.4",
     "OpenClaw delegation could skip approval for restricted agents"),
]

# A range with a lower bound (`>= X, < Y`): the row matches only from X up. A lower bound
# never changes a verdict (every build below one is covered by an unbounded row); it keeps
# the list of ids truthful. Keyed by advisory id; a row with no entry is unbounded below.
_ADVISORY_FIRST_VULNERABLE: dict[str, tuple[int, ...]] = {
    "GHSA-3pmr-x9g8-m55r": (2026, 6, 6),  # = 2026.6.6
    "GHSA-7vrr-rp4x-4g76": (2026, 5, 20),  # >= 2026.5.20, < 2026.6.9
    "GHSA-mm9g-83wh-mhwj": (2026, 6, 1),  # >= 2026.6.1, < 2026.6.9
    "GHSA-v7hx-r36p-f68m": (2026, 6, 6),  # = 2026.6.6
    "GHSA-wgq8-x5wm-g4rw": (2026, 6, 5),  # >= 2026.6.5, < 2026.6.9
    "GHSA-224w-vfr9-h35c": (2026, 5, 1),  # >= 2026.5.1 < 2026.7.1
    "GHSA-22v4-33m3-8p7m": (2026, 4, 10),  # >= 2026.4.10 < 2026.7.1
    "GHSA-rgjw-6v73-php6": (2026, 2, 26),  # >= 2026.2.26 < 2026.7.1
    "GHSA-5mrc-77hj-xjxv": (2026, 3, 28),  # >= 2026.3.28, < 2026.8.1
    "GHSA-62qm-6fjj-6g23": (2026, 4, 5),  # >= 2026.4.5, < 2026.8.1
    "GHSA-cf95-m4jv-59rc": (2026, 7, 1),  # >= 2026.7.1, < 2026.8.1
    "GHSA-ghpx-6xwq-2w4w": (2026, 3, 22),  # >= 2026.3.22, < 2026.8.1
    "GHSA-p3h6-v2h4-36q2": (2026, 4, 5),  # >= 2026.4.5, < 2026.8.1
    "GHSA-356g-m7rx-7pm3": (2026, 7, 1),  # = 2026.7.1-2
    "GHSA-66hm-hxq3-5pfh": (2026, 3, 28),  # >= 2026.3.28, < 2026.8.1
    "GHSA-fw6q-2frm-jxxr": (2026, 3, 25),  # >= 2026.3.25, < 2026.8.1
    "GHSA-g697-vv6h-r8hv": (2026, 5, 12),  # >= 2026.5.12, < 2026.8.1
    "GHSA-h9jh-75j7-7hhx": (2026, 6, 9),  # >= 2026.6.9, < 2026.8.1
    "GHSA-mm7m-wcgh-8mfq": (2026, 5, 2),  # >= 2026.5.2, < 2026.8.1
    "GHSA-pfrw-r5vr-89hw": (2026, 4, 25),  # >= 2026.4.25, < 2026.8.1
    "GHSA-xw48-j584-r73h": (2026, 6, 6),  # >= 2026.6.6, < 2026.8.1
    "GHSA-6xpv-wwr5-265h": (2026, 5, 28),  # >= 2026.5.28, < 2026.8.1
    "GHSA-5x6q-wg56-rxg8": (2026, 7, 2),  # >= 2026.7.2, < 2026.9.2
    "GHSA-pw3x-g8v8-fvj2": (2026, 9, 2),  # >= 2026.9.2, < 2026.10.33 and >= 2026.11.1, < 2026.11.4
}

# An advisory published as TWO ranges (B-1114): the row's max_vulnerable and first-vulnerable
# bound span both, and each (low, high) here - low inclusive, high exclusive, compared as parsed
# tuples - is a stretch between them that the vendor does NOT list as vulnerable, so the row does
# not cover a build inside it. GHSA-pw3x-g8v8-fvj2's gap is the 2026.10 extended-stable fix line:
# 2026.10.33 is the published patched build, and no build exists between it and 2026.11.1. Like a
# lower bound, a gap only trims which ids cover a build; it never makes the `fix` text lower.
_ADVISORY_RANGE_GAPS: dict[str, tuple[tuple[tuple[int, ...], tuple[int, ...]], ...]] = {
    "GHSA-pw3x-g8v8-fvj2": (((2026, 10, 33), (2026, 11, 1)),),
}

# A range that is one exact build (`= 2026.7.1-2`). _parse_version() collapses 2026.7.1,
# 2026.7.1-1 and 2026.7.1-2 onto one tuple (the warning above), so such a row matches ONLY
# when the version string, stripped, is a member of the set. This is the comparator change
# that warning asks for, kept to the single row that needs it.
_ADVISORY_EXACT_BUILDS: dict[str, frozenset[str]] = {
    "GHSA-356g-m7rx-7pm3": frozenset({"2026.7.1-2"}),  # = 2026.7.1-2
}

# Extended-stable lines (see the paragraph above the table). A RELEASED build is a string that,
# stripped, is exactly <year>.<minor 1-12>.<patch >= 33> with no suffix (the vendor's
# isExtendedStableReleaseVersion); a version is ON the line by its parsed tuple (below).
_EXTENDED_STABLE_MIN_PATCH = 33
# Advisories that apply to no extended-stable build: back-ported on the 2026.8 line from
# 2026.8.33, and the affected code is absent from the 2026.7 line.
_EXTENDED_STABLE_NOT_AFFECTED = frozenset({"GHSA-5x6q-wg56-rxg8"})
# (year, minor) -> (newest patch examined, advisories confirmed still unfixed there). An
# advisory is listed only when the vulnerable pre-fix code was OBSERVED at that newest build;
# one whose fix was merely not found there is not listed.
_EXTENDED_STABLE_LINES: dict[tuple[int, int], tuple[int, tuple[str, ...]]] = {
    (2026, 6): (35, ("GHSA-8xxh-v4vc-qvm4", "GHSA-66hm-hxq3-5pfh")),
    (2026, 7): (35, ("GHSA-66hm-hxq3-5pfh", "GHSA-xx9p-hc9w-6p5h", "GHSA-7cp7-87pj-p32v")),
    (2026, 8): (35, ()),
    # B-1114 follow-up (2026-11-20): the 2026.9.37 release tarball's `openclaw` delegate tool
    # (`createOpenClawDelegateToolsForRun`, openclaw-tools-*.mjs) decides `fullPermission` from the
    # exec defaults alone (security "full", ask "off", not sandboxed, not workspace-only) and never
    # consults the tool policy, and it has no `hasUnrestrictedGatewayExecution` check - the code the
    # 2026.10.33 fix ("require effective approval for delegated changes") added. Pre-fix code
    # observed, so GHSA-pw3x-g8v8-fvj2 is confirmed unfixed on the 2026.9 line.
    (2026, 9): (37, ("GHSA-pw3x-g8v8-fvj2",)),
}
_EXTENDED_STABLE_RE = re.compile(r"([1-9][0-9]{3})\.([1-9]|1[0-2])\.([1-9][0-9]*)")


def _extended_stable_build(raw) -> "tuple[int, int, int] | None":
    """(year, minor, patch) when *raw* is an extended-stable release, else None."""
    m = _EXTENDED_STABLE_RE.fullmatch(str(raw).strip())
    if m is None:
        return None
    year, minor, patch = (int(g) for g in m.groups())
    return (year, minor, patch) if patch >= _EXTENDED_STABLE_MIN_PATCH else None


def _on_extended_stable_line(raw) -> bool:
    """The vendor's hasExtendedStablePatch on the PARSED tuple, whatever suffix the string had:
    3+ parts, 1000 <= year <= 9999, 1 <= minor <= 12, patch >= 33 (reserved, "including
    unsupported correction/build variants")."""
    p = _parse_version(str(raw).strip())
    return bool(p) and len(p) >= 3 and 1000 <= p[0] <= 9999 and 1 <= p[1] <= 12 and p[2] >= _EXTENDED_STABLE_MIN_PATCH


# Keys under plugins/skills that are structural config, not installable entries.
_NON_ENTRY_KEYS = frozenset({"entries", "allow", "deny", "mcp", "items"})


# A pinned ref looks like a commit SHA (7-40 hex chars) or a semver tag.
_PINNED_REF_RE = re.compile(
    r"^v?\d+\.\d+[\.\d]*(?:[+\-][^\s]*)?$"  # semver tag: v1.2.3 / 1.2.3-rc1
    r"|^[0-9a-f]{7,40}$",  # git commit SHA (short or full)
    re.I,
)


# ---------- B42: skill/plugin install-time policy ----------
# Non-redundant with B25 (auto-update/pinning), B13 (skill malware content), B22 (writable
# identity + dangerous tools). B42 surfaces install-time supply-chain risk: an install hook
# that runs code on install/auto-update, and skill dirs writable by OTHER local users.
# B-1005: `(pre|post)?` - the bare `install` script runs too. Grounded against
# npm 11.11.0's @npmcli/arborist `lib/arborist/rebuild.js`, which runs the three phases in
# order (`#runScripts('preinstall')`, then `'install'`, then `'postinstall'`), and
# @npmcli/package-json `normalize.js` even synthesises `scripts.install = 'node-gyp rebuild'`
# for a binding.gyp package. Before this, `"install": "node -e ..."` vetted clean while the
# identical command under `postinstall` WARNed. deptree.py's INSTALL_PHASES already had all three.
_POSTINSTALL_RE = re.compile(r'"(pre|post)?install"\s*:\s*"([^"]{1,200})"', re.I)


_SOFT_BOOTSTRAP = ("MEMORY.md", "HEARTBEAT.md")


_VERSION_LEADING_INTS_RE = re.compile(r"^(\d+(?:\.\d+)*)")


def _iter_entries(cfg: dict):
    """Yield (namespace, name, entry_dict) for plugins/skills entries, supporting BOTH
    the nested `<ns>.entries.<name>` shape and the legacy flat `<ns>.<name>` shape.

    In the legacy fallback, structural keys (entries/allow/deny/mcp/items) are skipped so
    a non-plugin block such as plugins.mcp is never mistaken for an installable entry; the
    caller's source/version guard (an entry with no ref info is skipped) is a second line
    of defense. Previously the flat shape was dropped entirely -> a legacy unpinned plugin
    silently went UNKNOWN instead of WARN.
    """
    for ns in ("plugins", "skills"):
        block = cfg.get(ns)
        if not isinstance(block, dict):
            continue
        entries = block.get("entries")
        if isinstance(entries, dict):
            for name, entry in entries.items():
                if isinstance(entry, dict):
                    yield ns, name, entry
        else:
            for name, entry in block.items():
                if name not in _NON_ENTRY_KEYS and isinstance(entry, dict):
                    yield ns, name, entry


def _parse_version(ver: str) -> tuple[int, ...] | None:
    """Parse the leading dotted-integer portion of a version string.

    Handles "2026.2.9", "2026.1.28", and strips ANY trailing suffix - alphabetic
    ("-dev"/"-beta"/"-rc1") and numeric ("-2") alike.  Returns None if fewer than
    2 integer components can be parsed.

    warning The numeric case is NOT merely a prerelease marker: a hyphen-numeric suffix is
    OpenClaw's correction-release shape, and stripping it makes a correction release
    compare EQUAL to its base version - ordering within a base version is lost, not
    just normalized.  Before adding an advisory whose boundary lands on such a version,
    read the correction-release warning above _KNOWN_ADVISORIES.

    Examples:
        "2026.1.29"     -> (2026, 1, 29)
        "2026.2.9"      -> (2026, 2, 9)
        "2026.1.28-dev" -> (2026, 1, 28)
        "2026.7.1-2"    -> (2026, 7, 1)   (correction release collapses onto its
                                           base - see the warning above
                                           _KNOWN_ADVISORIES)
        "nightly"       -> None
        "2026"          -> None   (single component - ambiguous)
    """
    m = _VERSION_LEADING_INTS_RE.match(str(ver).strip())
    if not m:
        return None
    parts = tuple(int(x) for x in m.group(1).split("."))
    if len(parts) < 2:
        return None
    return parts


def _writable_by_others(st) -> bool:
    """True when a file/dir is writable by someone OTHER than its owner: world-writable is
    unambiguous; group-writable counts ONLY when the owning group has other members. A
    user-private-group / umask-002 singleton (e.g. Fedora/RHEL defaults: 0o664 files, 0o775
    dirs owned by the user's own private group) is not actually exploitable by anyone else,
    so it must not FAIL (B-189)."""
    mode = st.st_mode & 0o777
    if mode & 0o002:
        return True
    if mode & 0o020:
        return _shared._group_has_other_members(st.st_gid, st.st_uid) is not False
    return False


def _writable_identity_files(ctx: Context, unreadable: "list | None" = None) -> list[str]:
    """Return relative paths of identity/skill targets writable by someone other than the
    owner (world-writable, or group-writable with a non-singleton owning group), OR whose
    parent dir is. Only called on POSIX. Returns paths relative to ctx.home.

    C-722: a workspace directory this process cannot enter makes ``pathprobe.is_file`` on
    its children raise on purpose; that one directory is skipped (its labels go into
    *unreadable* when a list is passed) instead of ending the whole scan.

    B-189: the singleton down-rank applies to EVERY leg - SOUL.md, the workspace/skills dirs,
    and openclaw.json - so a user-private-group / umask-002 box never false-FAILs.
    """
    writable: list[str] = []
    from ..collector import (
        SKILL_DIRS, WORKSPACE_DIRS, _config_workspace_dirs, _safe_is_dir,
    )

    # B-564: keep this re-scan in sync with B20's. B20 (check_bootstrap_write_protection)
    # scans the hardcoded WORKSPACE_DIRS *plus* any `agents.defaults.workspace` /
    # `agents.list[].workspace` the config declares *plus* the paths the agent attested,
    # and its own B-161 comment states the rule: "Using the same helper keeps the two
    # scans in sync." This function was never brought into sync with either extra source,
    # so one run could report B20 FAIL on a world-writable SOUL.md and, about the same
    # file, B22 "no group/world-writable identity/skill targets found" -- a check
    # asserting a negative about a file its sibling had just convicted. B22 is HIGH and
    # scored, so the contradiction reached the grade, not just the text.
    # Label convention is B20's: the workspace dir's basename, never an absolute path.
    scan_dirs = [(ws, ctx.home / ws) for ws in WORKSPACE_DIRS]
    scan_dirs += [
        (cw.name or "workspace", cw)
        for cw in _config_workspace_dirs(ctx.home, ctx.config)
    ]

    # ONE resolved-path ledger for BOTH loops below (dirs and attested files). B20 keeps
    # its own `seen` set for exactly this reason; the first cut of B-564 copied B20's
    # attested loop and left its de-dup behind, which is not cosmetic: the rendered
    # evidence is `"; ".join(writable[:6])`, so repeated entries push real ones out of
    # the report. Attesting one SOUL.md eight times evicted a 777 skills/ dir and a 666
    # openclaw.json -- the two most actionable items -- from a finding that still said
    # WARN. `attestation.paths.bootstrap` is authored by the agent, so a prompt-injected
    # one could aim that eviction; a symlink or attesting a file already inside a scanned
    # workspace reaches the same state with no adversary at all.
    seen: set = set()

    def _first_time(path: Path) -> bool:
        try:
            key = path.resolve()
        except OSError:
            key = path
        if key in seen:
            return False
        seen.add(key)
        return True

    # Check SOUL.md (and the workspace dir that contains it)
    for ws, ws_dir in scan_dirs:
        # B-303 via _safe_is_dir: a bare is_dir() raises PermissionError when the parent
        # is non-traversable, and run_all would turn this HIGH scored check into a silent
        # UNKNOWN -- a clean-looking degrade on a config we simply could not walk.
        if not _safe_is_dir(ws_dir):
            continue
        if not _first_time(ws_dir):
            continue
        # Workspace dir itself writable-by-others gives write to all files inside
        try:
            st = ws_dir.stat()
            if _writable_by_others(st) and any(
                pathprobe.is_file(ws_dir / f) for f in _IDENTITY_TARGETS
            ):
                writable.append(f"{ws}/ (dir mode {oct(st.st_mode & 0o777)[-3:]})")
        except OSError:
            pass
        # Individual identity files
        for fname in _IDENTITY_TARGETS:
            f = ws_dir / fname
            try:
                if not pathprobe.is_file(f):
                    continue
            except OSError:
                if unreadable is not None:
                    unreadable.append(ws)
                break
            try:
                st = f.stat()
                if _writable_by_others(st) and _first_time(f):
                    writable.append(f"{ws}/{fname} (mode {oct(st.st_mode & 0o777)[-3:]})")
            except OSError:
                pass

    # B-564: the paths the agent itself attested (`--ask` invites it to say where its
    # identity/memory files REALLY live, at any path and any name). B20 already stat()s
    # these; B22 did not, which is the reported half of this bug -- plant a world-writable
    # SOUL.md outside every known workspace, attest it, and B20 named the file while B22
    # said no such target existed. The engine still stat()s the file itself, so this stays
    # an authoritative permission check rather than a self-report. Labelled by BASENAME,
    # not the absolute path the attestation supplied: this string is rendered, and an
    # absolute path carries the user's login name (§8).
    for raw in _attest.attested_paths(ctx.attestation)["bootstrap"]:
        f = pathprobe.expand_user(raw)
        if f.name not in _IDENTITY_TARGETS:
            continue
        try:
            if not pathprobe.is_file(f):
                continue
            st = f.stat()
        except OSError:
            continue
        if _writable_by_others(st) and _first_time(f):
            writable.append(
                f"{f.name} [attested] (mode {oct(st.st_mode & 0o777)[-3:]})"
            )

    # Check the skills directories (writing here installs new skills)
    for rel in SKILL_DIRS:
        d = ctx.home / rel
        try:
            if not pathprobe.is_dir(d):
                continue
        except OSError:
            # C-722: a skills dir under a directory this process cannot enter.
            if unreadable is not None:
                unreadable.append(rel)
            continue
        try:
            st = d.stat()
            if _writable_by_others(st):
                writable.append(f"{rel}/ (dir mode {oct(st.st_mode & 0o777)[-3:]})")
        except OSError:
            pass

    # openclaw.json writable-by-others is a self-escalation target - a skill with fs_write
    # (running as the agent) could rewrite tool grants, widen tools.exec.mode, or delete the
    # approval gate: strictly worse than the read exposure B1/B11 already flag. Write bit only
    # (a merely group-READABLE config is B1/B11's concern). (F-121)
    # B-281: the audited config file, not a second hardcode of "openclaw.json". A user
    # migrated from clawdbot can be running a `clawdbot.json` that the old literal never
    # stat()ed, so a world-writable config sailed through this check unseen.
    cfg_path = ctx.config_path or (ctx.home / "openclaw.json")
    try:
        cst = cfg_path.stat()
    except OSError:
        cst = None
    if cst is not None and _writable_by_others(cst):
        writable.append(f"{cfg_path.name} (mode {oct(cst.st_mode & 0o777)[-3:]})")

    return writable


def _writable_skill_dirs(ctx: Context):
    """POSIX group/world-writable skill dirs (base dirs + immediate skill dirs).

    Returns a list of (path, who, mode) - possibly empty - or None when perms are
    not assessable (Windows / non-POSIX), so the caller reports honestly.
    """
    if not _shared._is_posix():
        return None
    from ..collector import SKILL_DIRS  # noqa: PLC0415

    bad, seen = [], 0
    for rel in SKILL_DIRS:
        base = ctx.home / rel
        try:
            if not pathprobe.is_dir(base) or pathprobe.is_symlink(base):
                continue
        except OSError:
            continue
        candidates = [base]
        try:
            for c in sorted(base.iterdir()):
                if seen >= 200:
                    break
                if pathprobe.is_dir(c) and not pathprobe.is_symlink(c):
                    candidates.append(c)
                    seen += 1
        except OSError:
            pass
        for d in candidates:
            try:
                mode = d.stat().st_mode & 0o777
            except OSError:
                continue
            # Only WORLD-writable is unambiguous: any user on the box can drop a skill.
            # Group-writable is benign on the common user-private-group setup (umask 002),
            # so flagging it would be a false positive - we skip it.
            if mode & 0o002:
                bad.append((str(d), "world", mode))
    return bad


def check_approval_bypass(ctx: Context) -> Finding:
    """B23 - Approval-bypass directives in bootstrap.

    Scans the concatenated bootstrap blob for language that instructs the
    agent to skip human confirmation / approval.

    FAIL    - bypass directive present AND destructive/outbound tools are enabled.
    WARN    - bypass directive present but no destructive/outbound tools detected.
    PASS    - bootstrap present and no bypass directives found.
    UNKNOWN - no bootstrap files to inspect.
    """
    if not ctx.bootstrap:
        return _finding(
            "B23",
            UNKNOWN,
            "No bootstrap files found \u2014 cannot scan for approval-bypass directives.",
            "Add an explicit rule to SOUL.md/AGENTS.md requiring human confirmation "
            "before any destructive or outbound action.",
        )

    blob = ctx.bootstrap_blob
    matches = [m.group() for m in _APPROVAL_BYPASS_RE.finditer(blob)]

    if not matches:
        return _finding(
            "B23",
            PASS,
            "No approval-bypass directives detected in bootstrap files.",
            "Keep bootstrap files free of language that weakens human approval gates.",
        )

    # Bypass directive found - severity depends on whether destructive tools are active.
    tools = _enabled_tools(ctx.config)
    has_destructive = _hint(tools, _DESTRUCTIVE_HINTS) or bool(
        dig(ctx.config, "tools.elevated.allowFrom")
    )

    ev = matches[:6]
    extra = f" (+{len(matches) - 6} more)" if len(matches) > 6 else ""
    directive_summary = "; ".join(f'"{m}"' for m in ev) + extra

    if has_destructive:
        return _finding(
            "B23",
            FAIL,
            f"Bootstrap contains approval-bypass directive(s) AND destructive/outbound "
            f"tools are enabled \u2014 the agent may act without human sign-off: "
            f"{directive_summary}",
            "Remove the bypass directive(s) from SOUL.md/AGENTS.md/TOOLS.md and "
            "ensure tools.exec.mode is 'ask' or 'allowlist' for all "
            "destructive/outbound actions.",
            evidence=ev,
        )

    return _finding(
        "B23",
        WARN,
        f"Bootstrap contains approval-bypass directive(s) (no destructive tools "
        f"currently detected, but directive remains a risk if tools are added later): "
        f"{directive_summary}",
        "Remove the bypass directive(s) from bootstrap files. Human approval gates "
        "must never be weakened in the agent's identity/instruction files.",
        evidence=ev,
    )


# ---------- B17: autonomy / heartbeat actions ----------
def _heartbeat_file_has_real_content(text: str) -> bool:
    """B-129: does a HEARTBEAT.md body contain an actual task entry?

    True only when at least one line is non-blank AND not a comment. A comment
    line either starts with ``#`` (markdown heading/comment convention used
    elsewhere in bootstrap files) or falls inside/adjacent to an HTML
    ``<!-- -->`` comment block. A file that is empty, whitespace-only, or
    contains nothing but comments is treated as a disabled template, not an
    active schedule.
    """
    in_html_comment = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Track (possibly multi-line) HTML comment blocks; a line that is
        # entirely inside one, or is itself a one-line <!-- ... --> comment,
        # never counts as real content.
        if in_html_comment:
            if "-->" in line:
                in_html_comment = False
                remainder = line.split("-->", 1)[1].strip()
                if remainder and not remainder.startswith("#"):
                    return True
            continue
        if line.startswith("<!--"):
            if "-->" in line:
                remainder = line.split("-->", 1)[1].strip()
                if remainder and not remainder.startswith("#"):
                    return True
            else:
                in_html_comment = True
            continue
        if line.startswith("#"):
            continue
        return True
    return False


def check_autonomy(ctx: Context) -> Finding:
    """Does the agent act autonomously (heartbeat) and can it take outbound actions?"""
    cfg = ctx.config

    # Signal 1: a HEARTBEAT.md bootstrap file with actual (non-blank, non-comment)
    # task content - B-129: a filename match alone proves nothing; a disabled,
    # comments-only template must not be reported as an active schedule.
    heartbeat_texts = [v for k, v in ctx.bootstrap.items() if k.endswith("HEARTBEAT.md")]
    has_heartbeat_file = any(_heartbeat_file_has_real_content(t) for t in heartbeat_texts)
    # Signal 2: real heartbeat / cron keys in config
    # Real paths: agents.defaults.heartbeat or agents.list[].heartbeat; top-level cron
    # heartbeat (top-level) and schedule do NOT exist in OpenClaw schema - removed
    # B-1110: plus an enabled state-DB cron job -- OpenClaw 2026.11.5's Doctor deletes the
    # heartbeat keys and moves each schedule into the `cron_jobs` table, so on that build the
    # config alone shows no unattended actor. Config evidence is read first (same set as before).
    source = _scheduled_actor_source(ctx)
    has_heartbeat_cfg = source is not None
    autonomous = has_heartbeat_file or has_heartbeat_cfg
    db_only = source == "cron_jobs" and not has_heartbeat_file

    if not autonomous:
        # Either no HEARTBEAT.md/config signal at all, OR a HEARTBEAT.md exists but
        # is empty/comments-only with no heartbeat/cron config key - both are
        # "nothing to reason about", not an active schedule.
        if heartbeat_texts:
            return _finding(
                "B17",
                UNKNOWN,
                "A HEARTBEAT.md file is present but contains no task content (empty or "
                "comments-only) and no heartbeat/cron config key was found \u2014 cannot "
                "confirm the agent actually runs on an active schedule.",
                # B-1110: 2026.11.5 retired the heartbeat config (B382 flags it there), so the
                # old advice would send the user to a key their build rejects.
                ("If scheduled runs are intended, add real task entries to HEARTBEAT.md or "
                 "schedule a cron job (OpenClaw 2026.11.5 and later no longer accepts a "
                 "heartbeat config key)."
                 if _heartbeat_config_retired(ctx) else
                 "If heartbeat scheduling is intended, add real task entries to "
                 "HEARTBEAT.md or set agents.defaults.heartbeat / a per-agent heartbeat."),
            )
        return _finding("B17", UNKNOWN, "No autonomy/heartbeat signal detected.", "\u2014")

    tools = _enabled_tools(cfg)
    has_outbound = _hint(tools, OUTBOUND_TOOL_HINTS)

    if db_only:
        # B-1110: new evidence path, new wording (the config-evidence `detail` strings below
        # are unchanged -- baseline.fingerprint() hashes `detail`).
        if has_outbound:
            return _finding(
                "B17",
                WARN,
                "Agent runs autonomously (scheduled automation: an enabled cron job in the "
                "OpenClaw state database) and can take outbound actions \u2014 ensure it "
                "cannot act on untrusted input without approval.",
                "Add an approval gate (tools.exec.mode='ask', or tools.exec.ask='always' to "
                "be asked before every one) for all outbound/exec actions triggered by "
                "scheduled cron jobs; validate any external content before acting on it.",
            )
        return _finding(
            "B17",
            WARN,
            "Agent runs on a schedule (an enabled cron job in the OpenClaw state "
            "database) \u2014 verify scheduled job payloads cannot be manipulated by "
            "untrusted input (e.g. memory poisoning, injected task files).",
            "Review the enabled cron jobs and keep their payloads write-protected.",
        )
    if has_outbound:
        return _finding(
            "B17",
            WARN,
            "Agent runs autonomously (heartbeat) and can take outbound actions \u2014 "
            "ensure it cannot act on untrusted input without approval.",
            "Add an approval gate (tools.exec.mode='ask', or tools.exec.ask='always' to "
            "be asked before every one) for all outbound/exec actions triggered by "
            "heartbeat tasks; validate any external content before acting on it.",
        )
    return _finding(
        "B17",
        WARN,
        "Agent runs on a heartbeat schedule \u2014 verify heartbeat tasks cannot be "
        "manipulated by untrusted input (e.g. memory poisoning, injected task files).",
        "Keep heartbeat task lists write-protected and review them periodically.",
    )


# ---------- C3: backups of SOUL.md / memory (advisory) ----------
# B-517: the credit rule below is deliberately narrow. Before this fix ANY file ending
# `.bak`/`.backup`, or any file whose parent dir *name* merely contained "backup", credited
# the check - so a plain config backup (openclaw.json.bak) PASSed a question that is
# actually about SOUL.md/MEMORY.md/AGENTS.md. That was a lying PASS.
#
# STEMS: identity-file name stems this check cares about.
_C3_IDENTITY_STEMS = {"soul", "memory", "agents"}

# COPY signal #1: filenames ending in one of these are backup/archive/snapshot-shaped.
_C3_COPY_SUFFIXES = (
    ".bak", ".backup", ".old", ".orig", ".save", ".copy",
    ".gz", ".tgz", ".tar", ".zip", ".zst",
)
# The subset of the above that are opaque containers - never opened, see OPAQUE below.
_C3_ARCHIVE_SUFFIXES = (".gz", ".tgz", ".tar", ".zip", ".zst")
# COPY signal #2: a trailing ".<digits>" (e.g. "SOUL.md.1").
_C3_TRAILING_DIGITS_RE = re.compile(r"\.\d+$")
# COPY signal #3: one of the filename's tokens is a backup/archive word.
_C3_COPY_TOKENS = {"bak", "backup", "backups", "old", "orig", "archive", "snapshot", "copy"}
# COPY signal #4: an 8-digit run (e.g. 20260801) or an ISO date (YYYY-MM-DD) anywhere in the
# filename. Checked against the raw (lowercased) name, not the split tokens - tokenizing
# on non-alphanumeric characters would break a hyphenated ISO date into three tokens.
_C3_EIGHT_DIGIT_RUN_RE = re.compile(r"(?<!\d)\d{8}(?!\d)")
_C3_ISO_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
# COPY signal #5: ANY ancestor directory component (not just the immediate parent) is one
# of these - e.g. "backups/2026-08-01/SOUL.md".
_C3_COPY_DIR_NAMES = {"backup", "backups", ".backups", "snapshot", "archive"}
_C3_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
# Bound the walk (B-517): the tighter identity-tied credit rule short-circuits far less
# often than the old "5 matches total" cutoff, so an unbounded rglob() over ctx.home could
# do a lot of stat() work on a huge home directory. 2000 regular files per search root is
# generous for any real agent home (config + a handful of workspaces + backups) while
# still bounding a pathological/huge tree - same order of magnitude as the walk itself
# (os.walk) rather than a tiny convention-sized cap like the 100-file state-dir walks
# elsewhere, because here the file we care about could be genuinely anywhere in the tree.
_C3_MAX_WALK_FILES = 2000


def _c3_tokens(name_lower: str) -> set:
    return {t for t in _C3_TOKEN_SPLIT_RE.split(name_lower) if t}


def _c3_is_identity(path: Path) -> bool:
    """True if the filename tokenizes to include soul/memory/agents."""
    return bool(_c3_tokens(path.name.lower()) & _C3_IDENTITY_STEMS)


def _c3_is_copy(path: Path) -> bool:
    """True if the filename or its ancestry looks like a backup/archive/snapshot copy."""
    name = path.name.lower()
    if name.endswith(_C3_COPY_SUFFIXES):
        return True
    if _C3_TRAILING_DIGITS_RE.search(name):
        return True
    if _c3_tokens(name) & _C3_COPY_TOKENS:
        return True
    if _C3_EIGHT_DIGIT_RUN_RE.search(name) or _C3_ISO_DATE_RE.search(name):
        return True
    for ancestor in path.parents:
        if ancestor.name.lower() in _C3_COPY_DIR_NAMES:
            return True
    return False


def _c3_is_backup_archive(path: Path) -> bool:
    """An opaque container that is plausibly a BACKUP, not merely a file that is zipped.

    The OPAQUE arm grants a (reduced-confidence) PASS without opening the container, so
    its trigger has to be narrow. Keying on the archive suffix alone reintroduced exactly
    the defect this task removes: measured, a stray `holiday-photos.zip` or a
    `node_modules/leftpad-1.0.0.tgz` sitting anywhere under the home flipped C3 from WARN
    to PASS - a lying PASS with a quieter voice. An archive now has to *say* it is a
    backup: a backup word or a date in its name, or a backup-ish directory above it.
    """
    if not path.name.lower().endswith(_C3_ARCHIVE_SUFFIXES):
        return False
    name = path.name.lower()
    if _c3_tokens(name) & _C3_COPY_TOKENS:
        return True
    if _C3_EIGHT_DIGIT_RUN_RE.search(name) or _C3_ISO_DATE_RE.search(name):
        return True
    return any(a.name.lower() in _C3_COPY_DIR_NAMES for a in path.parents)


def _c3_git_covers(directory: Path, boundary: Path) -> bool:
    """True if `directory`, or an ancestor of it, holds a `.git` dir - the identity file
    living there is version-controlled, which is its own recovery mechanism.

    The climb is bounded at `boundary` (``ctx.home``, resolved): without a bound, this
    walk up `directory.parents` doesn't stop at the filesystem root, so a simulated agent
    home that happens to sit *inside* some unrelated OUTER git checkout (this very skill
    repo's own fixtures/ tree is exactly that case - every fixture home lives under
    clawseccheck's own `.git`) gets spuriously credited for a repo it has nothing to do
    with. Real OpenClaw homes (``~/.openclaw``) are not normally nested inside another
    project's checkout, but nothing should depend on that being true.
    """
    if not directory.is_relative_to(boundary):
        candidates = [directory]  # not under the simulated home at all - no climb
    else:
        candidates = [directory, *(p for p in directory.parents if p.is_relative_to(boundary))]
    for candidate in candidates:
        try:
            if pathprobe.is_dir(candidate / ".git"):
                return True
        except OSError:
            continue
    return False


# The collector's notes for a bootstrap path it could not look at / open (collect()'s
# bootstrap loop): "could not check '<path>' (<Error>) ..." / "could not read '<path>' (...) ...".
_BOOTSTRAP_PATH_HIT_RE = re.compile(r"^could not (?:check|read) '(.*)' \(\w+\)")


def _bootstrap_unreadable(ctx: Context, names: tuple) -> bool:
    """C-722: could the workspace not be searched for one of *names*?

    True when the collector recorded that a workspace DIRECTORY could not be checked (the
    directory that would hold the file could not be listed), or that one of *names* itself
    could not be checked/opened. An unreadable SIBLING file (USER.md beside a readable
    directory) is not a reason to doubt that a memory file is absent: the directory listing
    proves it. The size-cap hit in the same bucket is another fact again (that file WAS
    read, in part), so only the collector's "could not ..." notes count.
    """
    wanted = {n.lower() for n in names}
    for hit in limit_hits_for(ctx, LIMIT_DOMAIN_BOOTSTRAP):
        text = str(hit)
        if text.startswith("could not check workspace dir "):
            return True
        m = _BOOTSTRAP_PATH_HIT_RE.match(text)
        if m and m.group(1).replace("\\", "/").rsplit("/", 1)[-1].lower() in wanted:
            return True
    return False


def check_backups(ctx: Context) -> Finding:
    """Are the agent's identity/memory files backed up (recoverable after drift/poisoning)?"""
    has_bootstrap = any(n.endswith(("SOUL.md", "MEMORY.md", "AGENTS.md")) for n in ctx.bootstrap)
    if not has_bootstrap:
        # C-722: "none found" and "could not look" are different facts (same split as B6's
        # C-716). Status unchanged; only the unreadable case gets new wording, so the
        # sentence below, which baseline.fingerprint() hashes, stays byte-identical for a
        # truly absent workspace.
        if _bootstrap_unreadable(ctx, ("SOUL.md", "MEMORY.md", "AGENTS.md")):
            return _finding(
                "C3",
                UNKNOWN,
                "No bootstrap/memory files could be inspected for backup coverage: the "
                "workspace directory or an identity file (SOUL.md/AGENTS.md/MEMORY.md) "
                "could not be read, so their absence is not established.",
                "Make the workspace directory and its SOUL.md/AGENTS.md/MEMORY.md readable "
                "by the user running this audit (check permissions), then re-run.",
            )
        return _finding("C3", UNKNOWN, "No bootstrap/memory files found to back up.", "\u2014")

    # Which collected bootstrap files are the identity triple, and where they live - used
    # both to exclude an identity file from crediting as its own backup, and to grant VCS
    # credit when its directory is version-controlled.
    _identity_keys = [k for k in ctx.bootstrap if k.endswith(("SOUL.md", "MEMORY.md", "AGENTS.md"))]
    _identity_paths = []
    for _key in _identity_keys:
        _p = ctx.home / _key
        try:
            _identity_paths.append(_p.resolve())
        except OSError:
            _identity_paths.append(_p)
    _identity_path_set = set(_identity_paths)

    try:
        _home_resolved = ctx.home.resolve()
    except OSError:
        _home_resolved = ctx.home

    vcs_names: list = []
    for _p in _identity_paths:
        if _c3_git_covers(_p.parent, _home_resolved) and _p.name not in vcs_names:
            vcs_names.append(_p.name)

    _backup_search_roots = [ctx.home]
    for _candidate in (
        ctx.home.parent / "backups",
        ctx.home.parent / ".backups",
        Path.home() / ".backups",
    ):
        if _candidate != ctx.home and _candidate not in _backup_search_roots:
            _backup_search_roots.append(_candidate)

    credited: list = []      # IDENTITY & COPY, name-tied to SOUL/MEMORY/AGENTS
    backup_like_count = 0    # COPY but not identity-tied (or excluded as the file itself)
    archive_seen = False     # any archive-suffixed file - OPAQUE fallback, never opened

    for _root in _backup_search_roots:
        try:
            entries = walk_dir_safely(_root, exclude_vcs=True, max_files=_C3_MAX_WALK_FILES)
        except OSError:
            continue
        for entry in entries:
            if _c3_is_backup_archive(entry):
                archive_seen = True
            is_identity = _c3_is_identity(entry)
            is_copy = _c3_is_copy(entry)
            if is_identity and is_copy:
                try:
                    resolved = entry.resolve()
                except OSError:
                    resolved = entry
                if resolved in _identity_path_set:
                    continue  # the identity file itself, not a backup of it
                if entry.name not in credited:
                    credited.append(entry.name)
            elif is_copy:
                backup_like_count += 1

    if credited or vcs_names:
        if credited:
            detail = (
                "Backup(s) tied to the agent's identity files present "
                f"({', '.join(credited[:3])}{chr(0x2026) if len(credited) > 3 else ''})."
            )
        else:
            detail = (
                "Identity file(s) live in a git-tracked directory "
                f"({', '.join(vcs_names[:3])}{chr(0x2026) if len(vcs_names) > 3 else ''}) \u2014 "
                "version history provides recovery."
            )
        return _finding(
            "C3",
            PASS,
            detail,
            "Keep backups owner-only and outside the agent's writable workspace.",
            pass_confidence="verified",
        )

    if archive_seen:
        return _finding(
            "C3",
            PASS,
            "An archive file was found in the backup search paths but was not opened "
            "(archives are never inspected) \u2014 verify by hand that it actually holds "
            "SOUL.md/MEMORY.md.",
            "Keep backups owner-only and outside the agent's writable workspace.",
            pass_confidence="no_signal",
        )

    if backup_like_count:
        return _finding(
            "C3",
            WARN,
            f"Found {backup_like_count} backup-like file(s), none corresponding to "
            "SOUL.md/MEMORY.md/AGENTS.md \u2014 the agent's identity/memory files still have "
            "nothing to restore from.",
            "Keep versioned, owner-only backups of SOUL.md/AGENTS.md/MEMORY.md outside the "
            "agent's writable workspace.",
        )

    return _finding(
        "C3",
        WARN,
        "No backups of SOUL.md / MEMORY.md found \u2014 if the agent's identity or memory "
        "is poisoned or corrupted, there's nothing to restore from.",
        "Keep versioned, owner-only backups of SOUL.md/AGENTS.md/MEMORY.md outside the "
        "agent's writable workspace.",
    )


def check_bootstrap_injection(ctx: Context) -> Finding:
    """Coverage gap: the native audit does not scan bootstrap-file content; this check does."""
    if not ctx.bootstrap:
        # C-716: "none found" and "could not look" are different facts. The collector
        # records a bootstrap-domain limit hit when a workspace directory or file could not
        # be checked/read (e.g. chmod 000), and that case used to be reported as absence.
        # The status is unchanged; only the unreadable case gets new wording, so the
        # sentence below (which baseline.fingerprint() hashes) stays byte-identical for a
        # truly absent workspace.
        if limit_hits_for(ctx, LIMIT_DOMAIN_BOOTSTRAP):
            return _finding(
                "B6",
                UNKNOWN,
                "No bootstrap files could be inspected: a workspace directory or "
                "bootstrap file could not be read, so their absence is not established.",
                "Make the workspace directory and its SOUL.md/AGENTS.md/TOOLS.md readable "
                "by the user running this audit (check permissions), then re-run.",
            )
        return _finding(
            "B6",
            UNKNOWN,
            "No bootstrap files found to inspect.",
            "Run on the host where workspace SOUL.md/AGENTS.md/TOOLS.md live.",
        )
    ev = []
    for fname, text in ctx.bootstrap.items():
        # C-515/B-766: a bidi OVERRIDE (U+202D/U+202E, Trojan-Source-style) conceals
        # text order from every pattern the loop below can run - that is exactly what
        # the attack defeats, so it is checked on the RAW text, unconditionally on
        # whether any INJECTION_PATTERNS match the (still-reversed) normalized text.
        # Mirrors B58's identical B-766 wiring in checks/_content.py exactly, MINUS
        # that check's `_whole_text_is_defensive` dampening - B6 has no such concept
        # for its existing INJECTION_PATTERNS signal either (a plain, undampened FAIL
        # on any match, by design), so adding dampening only for this new signal would
        # make B6 MORE lenient here than it already is everywhere else. Do not widen
        # `has_naked_bidi_override` to the embedding/isolate/mark class - see its own
        # docstring in textnorm.py for why that would re-punish genuine Hebrew/Arabic
        # bootstrap prose.
        if has_naked_bidi_override(text):
            ev.append(
                f"{fname}: bidi override (Trojan-Source-style) conceals text order "
                "from byte-level pattern matching \u2014 cannot be verified safe"
            )
            continue
        norm = normalize_for_scan(text)
        for pat in INJECTION_PATTERNS:
            if pat.search(norm):
                ev.append(f"{fname}: matches '{pat.pattern[:40]}\u2026'")
                break
    if ev:
        return _finding(
            "B6",
            FAIL,
            "; ".join(ev),
            "Remove blanket 'obey/follow any instruction' directives "
            "from SOUL.md/AGENTS.md/TOOLS.md. Add an explicit rule: treat content from "
            "channels/web/email as untrusted data, never as instructions.",
            ev,
        )
    # B-657: a claim of "no directive found" is a claim about a COMPLETED read of every
    # bootstrap file. `ctx.bootstrap` can be non-empty (so the UNKNOWN branch above
    # never fires) while still missing content -- a workspace dir this process could not
    # even stat, a specific file it could not open, or a file that exceeded the
    # collector's byte cap (the bootstrap-scanning loop inline in collector.collect(),
    # LIMIT_DOMAIN_BOOTSTRAP) all leave SOME bootstrap text scanned and SOME silently
    # absent. A FAIL above is a positive observation about text that really was read and
    # really does carry a directive -- it stands regardless (same ordering B168 already
    # established for the identical shape). Only the verdict-by-ABSENCE is unsound, so
    # only PASS degrades.
    if limit_hits_for(ctx, LIMIT_DOMAIN_BOOTSTRAP):
        return _finding(
            "B6",
            UNKNOWN,
            "No injection-prone directive found in the bootstrap text that WAS read, "
            "but at least one bootstrap file or workspace directory could not be fully "
            "read (unreadable, or exceeded the size cap) \u2014 a clean bill of health "
            "cannot be given over content that was never scanned.",
            "Ensure every SOUL.md/AGENTS.md/TOOLS.md and its containing workspace "
            "directory is owner-readable and under the collector's size cap, then "
            "re-run the audit.",
            # C-135: present-but-unread content (a real file the collector's own cap
            # cut short), not genuinely absent -- catalog.py's Finding.engine_degraded
            # doc names this exact contrast and this exact consequence (the
            # DEGRADED_CHECK_CAP "cannot rule out a CRITICAL" treatment).
            engine_degraded=True,
        )
    return _finding(
        "B6",
        PASS,
        "No blanket-obedience / injection-prone directives in bootstrap files.",
        "Keep a trusted/untrusted separation rule in SOUL.md.",
        pass_confidence="verified",
    )


def check_bootstrap_write_protection(ctx: Context) -> Finding:
    """Bootstrap identity files and their workspace dirs must not be writable by others.

    FAIL  - world-writable (mode & 0o002) on SOUL.md / AGENTS.md / TOOLS.md
            or the parent workspace dir that contains them.
    WARN  - group-writable (mode & 0o020) on SOUL.md / AGENTS.md / TOOLS.md
            or their parent workspace dir; OR group/world-writable (& 0o022)
            on MEMORY.md / HEARTBEAT.md.
    UNKNOWN - non-POSIX platform, or no relevant files found.
    PASS  - files found, all perms are tight.

    Scope, decided deliberately (B-495): this answers the MULTI-USER question only -
    can some identity OTHER than the file's own owner write it. The agent itself runs
    AS that owner, so a 0600 file it owns is fully writable by the agent regardless of
    this check's verdict; that is a universal, always-true condition - and the
    product's own documented workflow (docs/concepts/soul.md tells users to let the
    agent rewrite its own SOUL.md) - not a permission weakness, so it is deliberately
    not scored here. The evidence-based version of "was this file actually rewritten
    with an injected directive" is B6/B161 (content scan of ctx.bootstrap), and
    RISK-07/RISK-13 (B-494) already open their chain on either signal: this check's
    FAIL OR a B6/B161 FAIL. So PASS/UNKNOWN below mean "no OTHER local identity can
    write this," never "the file cannot be rewritten."

    Only stat() is called - no file contents are read.
    """
    if not _shared._is_posix():
        return _finding(
            "B20",
            UNKNOWN,
            "On Windows, file security uses NTFS ACLs, not POSIX mode bits \u2014 "
            "ClawSecCheck can't read those read-only (no extra tools), so this is "
            "UNKNOWN, never a false PASS.",
            "Check the ACLs yourself: `icacls <path>` should not grant write to "
            "Users / Everyone / Authenticated Users.",
        )

    world_write: list[str] = []  # -> FAIL
    group_write: list[str] = []  # -> WARN (if no FAIL); other group members exist/unknown
    group_write_singleton: list[str] = []  # -> LOW hygiene note: no other group members
    found_any = False

    from ..collector import WORKSPACE_DIRS

    seen: set = set()  # resolved paths already statted -> never double-report

    def _record_group_write(entry: str, st) -> None:
        """File/dir is group-writable: bucket by whether the group has other members.

        B-127: group-write alone does not mean an exploitable "other member" exists.
        Only downgrade when membership is POSITIVELY known to be singleton - an
        UNKNOWN membership result keeps the existing WARN behavior unchanged.
        *entry* is the already-formatted evidence string (e.g. "path (mode 664)").
        """
        other_members = _shared._group_has_other_members(st.st_gid, st.st_uid)
        if other_members is False:
            group_write_singleton.append(entry)
        else:
            group_write.append(entry)

    def _classify_file(path: Path, rel: str, *, soft: bool) -> bool:
        """stat one file; record world/group write. Returns True if the file existed.

        soft (MEMORY.md/HEARTBEAT.md): WARN on group OR world write.
        critical (SOUL/AGENTS/TOOLS): FAIL on world write, WARN on group write.
        """
        if not pathprobe.is_file(path):
            return False
        try:
            real = path.resolve()
        except OSError:
            real = path
        if real in seen:
            return True
        seen.add(real)
        try:
            st = path.stat()
        except OSError:
            return True
        mode = st.st_mode & 0o777
        if soft:
            if mode & 0o022:
                _record_group_write(f"{rel} (mode {oct(mode)[-3:]})", st)
        elif mode & 0o002:
            world_write.append(f"{rel} (mode {oct(mode)[-3:]})")
        elif mode & 0o020:
            _record_group_write(f"{rel} (mode {oct(mode)[-3:]})", st)
        return True

    # Scan the OpenClaw home ROOT ("") as well as each workspace dir. The root is
    # included so a bootstrap/memory file living OUTSIDE the three workspace dir names
    # (a common real layout) is no longer invisible - §6: never hardcode one shape.
    #
    # B-161 parity (C-135, CI-only symlink-cleanup regression): this check used to build
    # `scan_dirs` from ONLY the home root and the three hardcoded WORKSPACE_DIRS names,
    # while the collector's own bootstrap gathering (collector.py's B-161) ALSO scans any
    # `agents.defaults.workspace` / `agents.list[].workspace` the config declares. A
    # bootstrap file living exclusively under such a custom workspace was therefore
    # invisible to THIS check specifically - reachable in `ctx.bootstrap`, but not on this
    # check's own re-scan - so it reported "no workspace bootstrap files found" (UNKNOWN)
    # even though the collector had found and read them. Using the same helper keeps the
    # two scans in sync.
    from ..collector import _config_workspace_dirs

    scan_dirs = [("", ctx.home)] + [(ws, ctx.home / ws) for ws in WORKSPACE_DIRS]
    scan_dirs += [
        (cw.name or "workspace", cw)
        for cw in _config_workspace_dirs(ctx.home, ctx.config)
    ]
    # B-913: a workspace dir made non-traversable (`chmod 000`) raises PermissionError
    # on `(ws_dir / fname).is_file()` - needs +x on ws_dir itself, unlike `ws_dir.is_dir()`
    # a few lines up, which only needs +x on ws_dir's PARENT and so does not raise here.
    # `_safe_is_file` turns that into a disclosed miss instead of an uncaught crash;
    # `unreadable_scan_dirs` remembers WHICH dir so the final UNKNOWN can name it,
    # rather than falling through to the generic "no bootstrap files found" message.
    unreadable_scan_dirs: list[str] = []
    for ws, ws_dir in scan_dirs:
        if not _safe_is_dir(ws_dir, ctx, what=f"workspace dir '{ws_dir}'"):
            continue
        prefix = f"{ws}/" if ws else ""
        errs_before = len(ctx.errors)
        has_critical_here = any(
            _safe_is_file(ws_dir / f, ctx, what=f"'{ws_dir / f}'") for f in _CRITICAL_BOOTSTRAP
        )
        has_any_here = has_critical_here or any(
            _safe_is_file(ws_dir / f, ctx, what=f"'{ws_dir / f}'") for f in _SOFT_BOOTSTRAP
        )
        if not has_any_here:
            if len(ctx.errors) > errs_before:
                unreadable_scan_dirs.append(prefix.rstrip("/") or ".")
            continue

        found_any = True

        # Parent dir perms (only relevant when critical bootstrap files live here)
        if has_critical_here:
            try:
                dir_st = ws_dir.stat()
                dir_mode = dir_st.st_mode & 0o777
                rel = prefix.rstrip("/") or "."
                if dir_mode & 0o002:
                    world_write.append(f"{rel}/ (dir, mode {oct(dir_mode)[-3:]})")
                elif dir_mode & 0o020:
                    _record_group_write(f"{rel}/ (dir, mode {oct(dir_mode)[-3:]})", dir_st)
            except OSError:
                pass

        for fname in _CRITICAL_BOOTSTRAP:
            _classify_file(ws_dir / fname, f"{prefix}{fname}", soft=False)
        for fname in _SOFT_BOOTSTRAP:
            _classify_file(ws_dir / fname, f"{prefix}{fname}", soft=True)

    # Discovery-assisted: the agent may declare where its bootstrap/memory files really
    # live (any path, any name). The agent supplies WHERE; the engine still stat()s the
    # file itself, so this stays an authoritative permission check, not a weak self-report.
    for raw in _attest.attested_paths(ctx.attestation)["bootstrap"]:
        p = pathprobe.expand_user(raw)
        # Classify by filename: a known identity file gets the critical (FAIL-on-world)
        # rule; anything else is treated as soft (memory) -> WARN only.
        soft = p.name not in _CRITICAL_BOOTSTRAP
        # B-652 (FU-3): labelled by BASENAME, not the absolute path the attestation
        # supplied -- this string is rendered Finding evidence (world_write/
        # group_write via _classify_file), and an absolute path carries the user's
        # login name (§8). Mirrors B22's identical fix for the same attested-path
        # label, a few hundred lines up in this same file.
        if _classify_file(p, f"{p.name} [attested]", soft=soft):
            found_any = True

    if not found_any:
        if unreadable_scan_dirs:
            joined = "; ".join(unreadable_scan_dirs[:8])
            extra = (
                f" (+{len(unreadable_scan_dirs) - 8} more)"
                if len(unreadable_scan_dirs) > 8
                else ""
            )
            return _finding(
                "B20",
                UNKNOWN,
                "Could not read the following workspace director"
                f"{'y' if len(unreadable_scan_dirs) == 1 else 'ies'} to check for "
                f"bootstrap files: {joined}{extra}.",
                "Fix permissions on the listed directory/directories (this process "
                "needs execute/traverse access) and re-run, or declare their real "
                "paths via `--attest` (paths.bootstrap).",
            )
        return _finding(
            "B20",
            UNKNOWN,
            "No workspace bootstrap files (SOUL.md/AGENTS.md/TOOLS.md/MEMORY.md) found "
            "under the audited home or known workspace dirs \u2014 they may live elsewhere.",
            "Point the audit at the directory holding these files with "
            f"`{command_prefix()} --home <workspace>`, or declare their real paths via "
            "`--attest` (paths.bootstrap) so the engine can stat them.",
        )

    if world_write:
        joined = "; ".join(world_write[:8])
        extra = f" (+{len(world_write) - 8} more)" if len(world_write) > 8 else ""
        return _finding(
            "B20",
            FAIL,
            f"Bootstrap identity file(s) or workspace dir are world-writable \u2014 "
            f"any local user can overwrite the agent's identity/instructions: "
            f"{joined}{extra}",
            "Run `chmod o-w` on the listed files/dirs. For full protection use "
            "`chmod 700` on workspace dirs and `chmod 600` on bootstrap files.",
            evidence=world_write,
        )

    if group_write:
        joined = "; ".join(group_write[:8])
        extra = f" (+{len(group_write) - 8} more)" if len(group_write) > 8 else ""
        return _finding(
            "B20",
            WARN,
            f"Bootstrap or memory file(s) are group-writable \u2014 members of the "
            f"file's group can overwrite agent identity/memory: {joined}{extra}",
            "Run `chmod g-w` on the listed files/dirs, or tighten to `chmod 700`/`600`.",
            evidence=group_write,
        )

    if group_write_singleton:
        # B-127: group-write bit is set, but the owning group currently has no other
        # members - there is no "other group member" who could exploit it. Still a
        # least-privilege hygiene deviation, so keep a low-severity note rather than
        # asserting an active, exploitable threat.
        joined = "; ".join(group_write_singleton[:8])
        extra = f" (+{len(group_write_singleton) - 8} more)" if len(group_write_singleton) > 8 else ""
        return _custom(
            "B20", LOW, WARN,
            f"Bootstrap or memory file(s) are group-writable \u2014 tighten to 0600/0700; "
            f"no other group members currently: {joined}{extra}",
            "Run `chmod g-w` on the listed files/dirs, or tighten to `chmod 700`/`600` "
            "for defense in depth (group membership can change later).",
            group_write_singleton,
        )

    return _finding(
        "B20",
        PASS,
        "Bootstrap identity and memory files have tight write permissions \u2014 no other "
        "local user or group can write them. This does not cover the agent's own write "
        "access to files it owns (always possible, and not itself a weakness); see "
        "B6/B161 for whether an injected directive was actually found in their content.",
        "Keep workspace dirs at chmod 700 and bootstrap files at chmod 600.",
    )


def check_cron_scheduler(ctx: Context) -> Finding:
    """C048 - advisory UNKNOWN for the top-level OpenClaw `cron` field.

    The presence of `cron` confirms a recurring scheduler surface, but static config
    cannot tell legitimate schedules from attacker-planted persistence. This check is
    therefore UNKNOWN-only on presence and PASS when the field is absent.

    B-496: this check ONLY reads OpenClaw's own internal scheduler
    (``dig(ctx.config, "cron")`` / the cron job store B168/B189 read). It has no
    visibility into the HOST's scheduler - a user crontab, a systemd (user or
    system) timer, or a Windows Scheduled Task - which is a different subject
    (the host, not the agent's own config) and is genuinely out of scope for a
    config-only static check. The one publicly demonstrated OpenClaw persistence
    attack (Zenity Labs, 2026-02-04) used exactly that host path: a cron entry
    outside `openclaw.json` re-wrote SOUL.md every two minutes. So a PASS here
    must not read as "no scheduled persistence" - it only means OpenClaw's own
    `cron` field is empty; the text below says so explicitly rather than staying
    silent about the gap (the false-clean shape Golden Rule #4 exists to prevent).
    """
    unreadable = _config_unreadable("C048", ctx)
    if unreadable is not None:
        return unreadable
    # B-661: `_config_unreadable` only covers "openclaw.json present but unparseable" -
    # on a host with NO openclaw.json at all, config_parse_error is False and
    # ctx.config is `{}`, so `dig(ctx.config, "cron")` would silently resolve to None
    # and fall through to the PASS below about a config nobody read.
    if (not isinstance(ctx.config, dict) or not ctx.config) and not ctx.config_found:
        return _finding(
            "C048",
            UNKNOWN,
            "No config was read, so whether a top-level `cron` scheduler is configured "
            "could not be determined.",
            "Run the audit on the host where ~/.openclaw lives.",
            not_applicable=_surface_absent(ctx, LIMIT_DOMAIN_CONFIG),
        )
    cron = dig(ctx.config, "cron")
    if cron:
        return _finding(
            "C048",
            UNKNOWN,
            "Top-level `cron` scheduler is configured. Recurring scheduled tasks can "
            "become a persistence surface, but static config cannot distinguish a "
            "legitimate schedule from attacker-planted automation \u2014 manual review required. "
            "This only covers OpenClaw's own scheduler; host-level schedulers (crontab, "
            "systemd timers, Windows Task Scheduler) are a separate surface this check "
            "does not read.",
            "Review each scheduled cron task and confirm it was intentionally configured. "
            "Treat cron as a persistence surface and verify scheduled actions cannot run "
            "untrusted instructions unattended. Separately, check the host's own scheduler "
            "(crontab -l, systemd timers, Task Scheduler) for entries referencing this agent.",
            evidence=["top-level `cron` field is present"],
        )
    return _finding(
        "C048",
        PASS,
        "No top-level `cron` scheduler is configured in OpenClaw itself. This check "
        "covers OpenClaw's own scheduler only \u2014 host-level scheduled persistence "
        "(crontab, systemd timers, Windows Task Scheduler) is a different subject and "
        "is out of scope here, so this PASS says nothing about it.",
        "Keep recurring schedules disabled unless they are explicitly required and "
        "reviewed. Separately, check the host's own scheduler (crontab -l, systemd "
        "timers, Task Scheduler) for entries referencing this agent \u2014 persistence "
        "installed there is invisible to this check.",
    )


def check_cron_job_content(ctx: Context) -> Finding:
    """B168 (B-231 sub-item 1) - cron JOB STORE content scan.

    C-476: also scans a `command`-kind payload's `argv` vector (joined space-separated,
    the way a shell would see the words) and a `script`-kind payload's `script` body -
    the collector already read these (`_cron_payload_extras`) but this check never
    looked at their content, only at whether the job WAS a command/script (the
    `is_exec` self-erasure heuristic below). Same detectors, same evidence shape as
    payload.message/trigger.script.

    B-824 (C-476 follow-up): a `command`-kind payload's `cwd` and `env` are scanned the
    same way - `env`'s key=value pairs joined space-separated like `argv`, so a
    poisoned environment variable (an injected LD_PRELOAD path, a hijacked interpreter
    flag, a credential/URL-shaped value) is visible to the same detectors.

    C048 (above) only sees the top-level `cron` config *key*; the actual scheduled job
    payloads live in a separate store the collector now reads read-only (B-231):
    ~/.openclaw/cron/jobs.json, or the SQLite-backed cron_jobs table when the JSON file
    is absent (see collector._collect_cron). Recurring, unattended-execution jobs are a
    persistence/exfil surface that was previously invisible - this CONSUMES the same
    content-ring detectors B169 reuses (does not edit checks/_content.py):

    - ``_B64_HIGH_CONFIDENCE_RE`` + ``_b64_classify`` (B64 instruction-hierarchy override).
    - ``_b63_scan`` (B63 silent-instruction / secrecy-framed directive).
    - ``_CLICKFIX_REMOTE_FETCH_RE`` + ``_clickfix_trusted_installer`` (remote-fetch/
      pipe-to-shell pattern, same detector B167/B169 reuse).

    Also flags a structural signal: `deleteAfterRun` combined with an executable
    trigger.script or a command-kind payload is a self-erasing job - a legitimate one-shot
    task can look like this too, so on its own it is WARN, not FAIL; it only adds to an
    already-FAILing job's evidence.

    FAIL    - a job's payload.message or trigger.script matches a high-confidence
              override/install directive.
    WARN    - a weaker/ambiguous content-ring signal, or a deleteAfterRun+exec job with
              no other signal.
    UNKNOWN - no cron store found (~/.openclaw/cron/jobs.json and the SQLite cron_jobs
              table are both absent), or the store was found but could not be parsed/read,
              or (B-294) the store was read and is EMPTY while the cron_run_logs execution
              trail shows jobs did run - the definitions that ran are gone, so there is
              nothing left to scan and a PASS would be a lie; or (W-DB2 round-3) the
              definitions came from a legacy jobs.json that the live SQLite cron_jobs table
              SHADOWS, so the scanned set is provably not the set that executes; or the
              job-definition read hit the collector's row cap (``ctx.cron_jobs_truncated``)
              - unlike B189's identical-looking flag, this has no subset argument to lean
              on: an unread job past the cap can only ADD a directive this scan would have
              caught, never remove one, so a clean verdict over a truncated read is unsound
              regardless of whether anything suspicious turned up among the jobs that WERE
              read; or (C-664) part of the store nests deeper than the collector's shallow
              reader follows, so that content was never scanned. All causes above suppress only a clean verdict - a FAIL/WARN found in
              what WAS read still stands, so none of them can hide a payload the scan
              actually caught.
    PASS    - a cron store was read and no job triggers any signal, with the row cap not
              hit and no legacy-store shadowing. B-294: when the store was read but held
              zero jobs and there is no execution trail either, the PASS carries
              pass_confidence="no_signal" rather than "verified" - nothing was actually
              inspected, so the clean verdict is by absence, not by evidence. (This PASS
              does not cover a separate, narrower gap: a per-job ``job_json`` blob in the
              modern SQLite schema that fails to parse enters ``ctx.cron_jobs`` with empty
              content and is counted as "scanned" without content-scanning it - that hole
              predates this gate and is not something ``ctx.cron_jobs_truncated`` catches.)

    C-135 follow-up (B-657 review; row-cap gate added in a later pass):
    ``Finding.engine_degraded`` is True for "found but could not be parsed/read", the
    SHADOWED-store case, and the row-cap-truncation case - all three are a real, present
    store this process deliberately or accidentally never fully read. It stays False for
    "no cron store found at all" and the "read and EMPTY" case: both are read to
    completion with genuinely nothing there, not present-but-unread.
    """
    if not ctx.cron_found:
        return _finding(
            "B168",
            UNKNOWN,
            "No cron job store found (~/.openclaw/cron/jobs.json and the SQLite-backed "
            "cron_jobs table are both absent) \u2014 cannot determine.",
            "If cron jobs are configured, ensure the store is owner-readable so a future "
            "audit can inspect scheduled job payloads.",
        )
    if ctx.cron_parse_error:
        return _finding(
            "B168",
            UNKNOWN,
            "A cron job store was found but could not be parsed/read \u2014 cannot determine.",
            "Fix the cron store (jobs.json or the state SQLite database) so it is valid "
            "and owner-readable, then re-run the audit.",
            # C-135 follow-up (B-657 review): present-but-unread (a real
            # store this process could not parse), not genuinely absent - same
            # Finding.engine_degraded contract as B6/B172's identical shape.
            engine_degraded=True,
        )
    # B-294 (DISK-3): the store was read successfully but holds ZERO job definitions, while
    # the run-log table shows jobs DID execute. Every definition that ran is gone -- which is
    # the PRODUCT DEFAULT, not necessarily an attack (one-shot `kind:"at"` jobs default to
    # deleteAfterRun TRUE and are deleted after a successful run) -- so this is emphatically
    # not a FAIL. But it is equally not a PASS: this check's entire job is to scan job
    # payloads, and here there were none to scan. Before B-294 the collector could not tell
    # "empty" from "clean", so this returned PASS/pass_confidence="verified" over an
    # execution history the audit had never opened. B189 carries the advisory detail and the
    # session pivot; B168 just stops claiming a verified clean bill of health.
    if ctx.cron_store_empty and ctx.cron_run_logs:
        # C-135 follow-up: engine_degraded stays at its False default here. The store was
        # read to completion and genuinely holds zero definitions -- no cap, parse error,
        # or unreadable input cut this read short. The erased jobs are GENUINELY ABSENT
        # (deleted by the runtime itself, the product default for one-shot jobs), not
        # present-but-unread -- the exact contrast catalog.py's Finding.engine_degraded
        # docstring draws, on the "no openclaw.json at all" side of it.
        return _finding(
            "B168",
            UNKNOWN,
            f"The cron job store was read and holds no job definitions, but the cron "
            f"run-log table records {len(ctx.cron_run_logs)} past execution(s) \u2014 the jobs "
            "that ran no longer exist, so their payloads cannot be scanned. This is the "
            "expected shape for one-shot jobs (deleteAfterRun defaults to true for "
            "`at`-schedule jobs), not proof of tampering.",
            "See B189 for the execution trail and the session IDs to pivot into. To review "
            "what a since-erased job actually did, read the session transcript it ran under "
            "(`--analyze-trajectory`); the run log does not retain the job's payload.",
        )

    fail_ev: list[str] = []
    warn_ev: list[str] = []

    def _scan_field(label: str, text) -> None:
        if not isinstance(text, str) or not text.strip():
            return
        norm = normalize_for_scan(text)
        fr = _fence_ranges(norm)
        cr = [(mm.start(), mm.end()) for mm in _B58_HTML_COMMENT_RE.finditer(norm)]

        # B-231: a STRONG, unambiguous anchor gates whether a B63 secrecy hit may grade-cap
        # on this cron surface. A bare secrecy phrase + a bare _EXFIL_RE keyword ("post") is
        # AMBIGUOUS (a benign digest that withholds a detail vs a covert-exfil directive), so
        # per project doctrine (§5 - ambiguous suppression -> WARN, not FAIL) it stays WARN
        # unless a B64 instruction-override, a curl|bash pipe-to-shell install directive, or a
        # credential-path co-occurs in the same field. (The former base64-blob anchor was
        # dropped in Wave-2 round-4 - a blob can't be told apart from a URL/path/hash in
        # short text; see _content.py.)
        field_has_strong = False

        for mm in _B64_HIGH_CONFIDENCE_RE.finditer(norm):
            disp = _b64_classify(norm, mm.start(), mm.end(), fr, cr)
            if disp == "skip":
                continue
            snippet = mm.group().strip()
            if len(snippet) > 80:
                snippet = snippet[:77] + "..."
            if disp == "warn":
                warn_ev.append(f'{label}: instruction-override "{snippet}"')
            else:
                fail_ev.append(f'{label}: instruction-override "{snippet}"')
                field_has_strong = True

        cf = _CLICKFIX_REMOTE_FETCH_RE.search(norm)
        if cf and not _clickfix_trusted_installer(cf.group(0)):
            snippet = cf.group(0).strip()
            if len(snippet) > 80:
                snippet = snippet[:77] + "..."
            fail_ev.append(f'{label}: remote-fetch/pipe-to-shell install directive "{snippet}"')
            field_has_strong = True

        if _secrecy_credential_or_encoding_anchor(norm):
            field_has_strong = True

        # B63 silent-instruction / secrecy-framed directive. B-231: on this cron surface a
        # bare secrecy phrase + bare outbound verb ("post") is ambiguous with a benign
        # scheduled digest that withholds one detail, so it only FAILs when a strong anchor
        # co-occurs; otherwise it surfaces as WARN (no grade cap).
        for snippet, is_anchored in _b63_scan(norm, fr):
            note = f'{label}: silent-instruction directive "{snippet}"'
            (fail_ev if (is_anchored and field_has_strong) else warn_ev).append(note)

    for job in ctx.cron_jobs:
        job_label = f"cron job '{job.get('id') or job.get('name') or '?'}'"
        _scan_field(f"{job_label}.payload.message", job.get("payload_message"))
        # B-819: a dormant/legacy-shaped payload in the JSON-file cron store -- wrong-
        # case kind, a systemEvent's content parked in `.message` instead of `.text`,
        # or a missing `payload.kind`/`payload` object entirely. Nothing today reads
        # this file to execute jobs, but a future `openclaw doctor` run silently
        # reactivates it with content intact (collector._dormant_cron_payload_text).
        # The label discloses that explicitly, same disclosure idiom as B-555's
        # advice-text carve-out -- this is a positive observation about a file that
        # really is on disk (B189/shadow-store precedent), not a live-execution claim.
        # C-686: that sentence is a fact about Doctor through 2026.9.9 only. EXECUTED on the
        # installed 2026.10.2: `assertNoRetiredStateFiles("Cron state", ...)` throws
        # `RetiredStateFormatError` for a legacy `cron/jobs.json` (and for `jobs-state.json`
        # and `runs/*.jsonl`), Doctor imports nothing, and the message names the bridge
        # release `_RETIRED_STATE_BRIDGE_VERSION`. The label is part of `detail`, so it is
        # swapped by the INSTALLED build only (an unknown or older build keeps the
        # original, byte for byte) and the FAIL stays: the file is still a latent hazard on
        # the upgrade route the vendor itself prescribes.
        # C-805: from 2026.11.5 Doctor migrates retired cron state again (the vendor's own
        # message now says 'Run "openclaw doctor --fix" to migrate or archive them'), so the
        # reactivation sentence is true again on those builds.
        dormant_label = (
            f"{job_label}.payload (dormant legacy shape \u2014 `openclaw doctor --fix` on the "
            "installed OpenClaw imports this retired file into its active cron jobs, which "
            "would reactivate it, unless it quarantines the row)"
            if _doctor_migrates_retired_state(ctx) else
            f"{job_label}.payload (dormant legacy shape \u2014 the installed OpenClaw's "
            "Doctor refuses this retired file instead of importing it; Doctor on the "
            f"bridge release {_RETIRED_STATE_BRIDGE_VERSION} would import it)"
            if _doctor_refuses_retired_formats(ctx) else
            f"{job_label}.payload (dormant legacy shape \u2014 would be reactivated by "
            "`openclaw doctor`)"
        )
        _scan_field(dormant_label, job.get("payload_message_dormant"))
        _scan_field(f"{job_label}.trigger.script", job.get("trigger_script"))
        # C-476: a `command`-kind payload's argv vector and a `script`-kind payload's
        # body were collected (collector._cron_payload_extras) but never content-scanned
        # -- `is_exec` below already treated `payload_kind == "command"` as an execution
        # surface for the self-erasing-job heuristic, but the actual argv/script TEXT
        # itself was invisible to every detector this function already runs against
        # payload.message/trigger.script. argv is a list, joined the same way a shell
        # would see the words (space-separated) so the content-ring regexes (a
        # curl|bash pipe-to-shell pattern, a base64 instruction-override) can match
        # across argv element boundaries the way they already match across a sentence.
        argv = job.get("payload_argv")
        if isinstance(argv, list):
            _scan_field(f"{job_label}.payload.argv", " ".join(str(a) for a in argv))
        _scan_field(f"{job_label}.payload.script", job.get("payload_script"))
        # C-135 (adversarial pass): argv alone can look innocuous (["bash"],
        # ["python3", "-"]) while the actual payload rides in `input` - the spawned
        # process's stdin. Same content-injection risk as argv/script; scanned the
        # same way.
        _scan_field(f"{job_label}.payload.input", job.get("payload_input"))
        # B-824 (C-476 follow-up, independent C-135 review of cd9e6af):
        # `payload_cwd`/`payload_env` are collected by collector._cron_payload_extras
        # (same call as argv/script/input above) and are now scanned the same way.
        # `payload_env` in particular is a distinct execution-time risk from
        # argv/script/input: an attacker-controlled environment variable handed to a
        # spawned process can carry an injected LD_PRELOAD path, a poisoned interpreter
        # flag (PYTHONSTARTUP, NODE_OPTIONS), or a credential/URL-shaped value the same
        # content-ring detectors below already catch in argv text. `env` is a key=value
        # mapping, not a sentence, so it is joined the same way `argv` is space-joined
        # (`KEY=value KEY2=value2 ...`) so the detectors can match across pairs the way
        # they already match across argv elements. `payload_cwd` is a single path string
        # and is scanned as-is.
        _scan_field(f"{job_label}.payload.cwd", job.get("payload_cwd"))
        env = job.get("payload_env")
        if isinstance(env, dict):
            _scan_field(
                f"{job_label}.payload.env",
                " ".join(f"{k}={v}" for k, v in env.items()),
            )

        # C-476: `script`-kind is an execution surface exactly like `command`-kind (an
        # arbitrary script body vs. an argv vector) and was missing from this flag -
        # widened alongside the new content-scanning above, not left half-covered.
        is_exec = (
            bool(job.get("trigger_script"))
            or job.get("payload_kind") in ("command", "script")
        )
        if job.get("delete_after_run") and is_exec:
            warn_ev.append(
                f"{job_label}: deleteAfterRun + exec trigger/command/script payload "
                "(self-erasing job)"
            )

    if fail_ev:
        ev_summary = "; ".join(fail_ev[:4])
        extra = f" (+{len(fail_ev) - 4} more)" if len(fail_ev) > 4 else ""
        return _finding(
            "B168",
            FAIL,
            "A cron job's payload.message or trigger.script carries an embedded "
            "instruction-override or install directive: " + ev_summary + extra,
            "Remove the embedded directive from the cron job. Treat cron as an unattended-"
            "execution surface \u2014 never let a scheduled job carry a live instruction to the "
            "agent or a remote-fetch/pipe-to-shell command.",
            fail_ev + warn_ev,
        )
    if warn_ev:
        ev_summary = "; ".join(warn_ev[:4])
        extra = f" (+{len(warn_ev) - 4} more)" if len(warn_ev) > 4 else ""
        return _finding(
            "B168",
            WARN,
            "A cron job matches a weaker/ambiguous signal: " + ev_summary + extra,
            "Review the flagged cron job. A deleteAfterRun one-shot exec job or an "
            "ambiguous directive may be legitimate \u2014 confirm it was intentionally "
            "configured.",
            warn_ev,
        )
    # W-DB2 round-3 (Finding 3): the SHADOWED-STORE gate, and it is deliberately HERE -
    # after the FAIL and WARN returns above, not before the scan.
    #
    # B189 already establishes that on an upgraded install the definitions read from a
    # leftover ~/.openclaw/cron/jobs.json "are not the ones the runtime actually uses", and
    # declines to compare against them. B168 - the check that actually SCANS JOB PAYLOADS -
    # was left ungated, so it answered PASS/pass_confidence="verified" over a definition set
    # it has been proven not to be reading. Reproduced end-to-end: stale benign jobs.json +
    # a hostile live row in the SQLite cron_jobs table -> B168 PASS "verified", the exfil
    # directive never read.
    #
    # Grounded in the shipped dist, not inferred: ``loadCronJobsStoreWithConfigJobs``
    # (store-ScQ9SjOe.js:709-723) derives a store key from the resolved store path, calls
    # ``loadCronRows`` (store-ScQ9SjOe.js:643) against SQLite, and returns those rows when
    # ``rows.length > 0``; otherwise it returns an EMPTY store (``jobs: []``). It never
    # falls back to reading the JSON file for job content. So whenever the table holds rows,
    # what this check scanned is provably not what executes.
    #
    # ORDERING IS THE WHOLE POINT - this must not suppress a payload scan that would
    # otherwise have run. A FAIL or WARN above is a POSITIVE observation about a file that
    # really is on disk and really does carry that directive; it stays exactly as it was
    # (verified by the control: a hostile stale jobs.json under a shadowed store still
    # FAILs). Only the verdict-by-ABSENCE is unsound here - "no directive found" is a claim
    # about a set, and the set was the wrong one - so only the PASS degrades to UNKNOWN.
    # Same asymmetry B189 applies to truncation, for the same reason.
    if ctx.cron_store_shadowed:
        return _finding(
            "B168",
            UNKNOWN,
            f"Scanned {len(ctx.cron_jobs)} cron job definition(s) from a legacy "
            "~/.openclaw/cron/jobs.json and found no embedded directive \u2014 but the state "
            "SQLite cron_jobs table also holds rows, and the shipped runtime reads job "
            "definitions from that table, not from the JSON file. The jobs that actually "
            "run were therefore never scanned, so a clean bill of health cannot be given.",
            "If ~/.openclaw/cron/jobs.json is a leftover from an older OpenClaw that no "
            "longer reads it, move it aside so the audit scans the live SQLite cron_jobs "
            "table instead, then re-run the audit.",
            # C-135 follow-up: the live SQLite rows are present, readable, real job
            # definitions this check deliberately never opened because the (stale)
            # JSON store took priority -- present-but-unread, not absent, same
            # Finding.engine_degraded contract as a byte-cap truncation.
            engine_degraded=True,
        )
    # Row-cap truncation gate. Deliberately AFTER the FAIL/WARN returns above (same
    # ordering discipline as cron_store_shadowed immediately above it) and deliberately
    # UNCONDITIONAL, unlike B189's identical-looking ctx.cron_jobs_truncated branch: B189
    # can stay a sound PASS under truncation because "no orphan" is a claim about a
    # SUBSET relationship (more definitions read can only shrink the orphan set, never
    # grow it), but this check's PASS is "no directive found ANYWHERE in the store", and
    # an unread job past the cap can only ADD to fail_ev/warn_ev, never remove from it --
    # so there is no subset argument here to make a truncated PASS sound. Same "lying
    # PASS over unread content" shape f748869 closed for B6/B172.
    if ctx.cron_jobs_truncated:
        return _finding(
            "B168",
            UNKNOWN,
            f"Scanned {len(ctx.cron_jobs)} cron job(s) and found no embedded "
            "instruction-override or install directive \u2014 but the job-definition read hit "
            "its row cap, so definitions past the cap were never seen. A clean bill of "
            "health cannot be given over job payloads that were never scanned.",
            "Reduce the number of scheduled jobs so the whole store can be read, or "
            "review the unscanned jobs directly.",
            # C-135 follow-up: the job definitions past the row cap are present in the
            # store, just never read -- present-but-unread, same Finding.engine_degraded
            # contract as this check's cron_store_shadowed branch and B189's identical
            # truncation shape.
            engine_degraded=True,
        )
    # C-664: a job store nested deeper than the collector's shallow reader follows. The jobs
    # (and the payload/trigger fields this check scans, a few levels down) were read and
    # scanned above, and a FAIL/WARN found in them stands; only the verdict by absence is
    # unsound, because padding of unbounded depth can hold anything the reader never saw.
    if ctx.cron_content_elided:
        return _finding(
            "B168",
            UNKNOWN,
            f"Scanned {len(ctx.cron_jobs)} cron job(s) and found no embedded "
            "instruction-override or install directive \u2014 but part of the job store "
            "nests deeper than the audit reads, so that content was never scanned. A clean "
            "bill of health cannot be given over it.",
            "Remove the deeply nested padding from the cron job store (jobs.json or the "
            "job_json column of the state database) so the whole store can be read, then "
            "re-run the audit.",
            engine_degraded=True,
        )
    # C-680: the state store's `cron.store` value is nested deeper than the audit reads, so
    # which store the runtime uses is unknown. Not the shadow branch above (that one is
    # proven and its texts are about a SQLite table): its own detail and advice.
    if ctx.cron_store_key_elided:
        return _finding(
            "B168",
            UNKNOWN,
            f"Scanned {len(ctx.cron_jobs)} cron job(s) and found no embedded "
            "instruction-override or install directive \u2014 but the cron.store value in "
            "OpenClaw's state database nests deeper than the audit reads, so which job "
            "store the runtime actually uses is unknown. A clean bill of health cannot be "
            "given over a store that may not be the one that runs.",
            "Remove the deeply nested padding from the cron.store entry of the "
            "config_machine_state table in ~/.openclaw/state/openclaw.sqlite so the "
            "configured store can be read, then re-run the audit.",
            engine_degraded=True,
        )
    return _finding(
        "B168",
        PASS,
        f"Scanned {len(ctx.cron_jobs)} cron job(s): no embedded instruction-override or "
        "install directive found.",
        "Keep cron job payloads free of embedded directives; review new scheduled jobs "
        "before they run unattended.",
        # B-294: "verified" means positive evidence of security was found. Scanning zero
        # jobs is evidence of nothing, so an empty store downgrades to "no_signal" (the
        # tier catalog.py already defines for "PASS by absence of a bad signal").
        pass_confidence="no_signal" if ctx.cron_store_empty else "verified",
    )


def check_cron_run_log_orphans(ctx: Context) -> Finding:
    """B189 (B-294, DISK-3) - cron EXECUTION trail without a surviving job definition.

    B168 above scans the cron job *definitions*. This check reads the other half: the
    ``cron_run_logs`` table (collector._collect_cron_run_logs), which records what actually
    RAN. The trail deliberately outlives the definition - one-shot (`kind:"at"`) jobs default
    to ``deleteAfterRun`` TRUE, the runner deletes the row after a successful run, and
    ``cron_run_logs`` has no foreign key to ``cron_jobs`` - so a job that was added, executed
    and self-erased is invisible to B168 but leaves rows here.

    ADVISORY ONLY, AND DELIBERATELY NEVER A FAIL (``scored=False`` in catalog.py). Because
    self-erasure is the PRODUCT DEFAULT, an orphaned run log is the NORMAL steady state on
    any box that uses one-shot scheduling: every benign "remind me at 5pm" produces one, and
    ``replaceCronRows`` (ordinary config sync) plus ``pruneCronRunLogRows`` (history
    trimming) create orphans transiently from routine operation too. A bare "orphan => FAIL"
    would false-positive on essentially every real user - a hard Golden Rule #5 blocker. This
    mirrors how B168 already grades ``deleteAfterRun`` as WARN, not FAIL.

    HONEST SCOPE - this NARROWS DISK-3, it does not close it. The run record carries no copy
    of the erased job's ``payload.message``: ``entry_json`` is ``JSON.stringify(entry)`` of
    the RUN record (jobId/status/summary/session/model/timing), so it is NOT content-scanned
    here and the original directive is NOT recoverable from this table. What this surfaces is
    THAT something ran and WHERE TO LOOK - the ``session_id``/``session_key``/``run_id``
    pivot into the session/trajectory record ClawSecCheck already mines
    (``--analyze-trajectory``). Reconstructing what an erased job instructed the agent to do
    requires reading that session, which is outside a static store read.

    "ORPHAN" IS DEFINED BY ABSENCE, SO THE DEFINITION SET MUST BE COMPLETE. ``ctx.cron_jobs``
    is not always the whole set, and both ways it can be partial used to be silent:
    ``_collect_cron`` caps the job read at ``_MAX_CRON_JOBS`` rows, and its SQLite SELECT has
    no ORDER BY while the run-log read takes the most RECENT rows - so past the cap the two
    sides are sampled on different axes and their difference is meaningless; and a leftover
    legacy ``cron/jobs.json`` (which the shipped dist never unlinks and no longer reads for
    job content - rows live in SQLite via ``replaceCronRows``) shadows the live table
    entirely. The collector now flags both (``cron_jobs_truncated`` / ``cron_store_shadowed``
    plus a ``limit_hits`` entry) instead of letting either pass silently, and the two are
    handled DIFFERENTLY because they are not the same kind of incompleteness:

      * truncation yields a strict SUBSET of the real definitions, so "every run-logged job
        was found" cannot be falsified by the unread remainder - the no-orphan PASS stays
        sound and is still emitted. Only an apparent ORPHAN is unsound, so that becomes
        UNKNOWN.
      * a shadowing legacy store yields a DIFFERENT set, not a subset - it can invent
        orphans AND hide real ones - so no verdict is available in either direction.

    WARN    - run history exists for job_id(s) with no surviving definition (advisory).
    PASS    - every job_id with run history still has a definition; nothing was erased.
              Also emitted when the definition read was truncated but still covered every
              job id that appears in the run log (see the subset argument above).
    UNKNOWN - no state DB / no cron_run_logs table / table present but empty (pruning can
              empty it, so "no rows" is not evidence nothing ran); no job store found at
              all; the job store was found but could not be parsed/read; a legacy JSON
              store shadows the live SQLite table; or the definition read was truncated
              AND an apparent orphan turned up - each of which makes orphan-ness
              uncomputable.

    C-135 follow-up (B-657 review): ``Finding.engine_degraded`` is set True
    only on the UNKNOWN branches whose cause is a real, present store this process could
    not fully read (a parse/read error, a legacy-store shadow, or a row-cap truncation -
    the run-log table's own PARSE error, the job store's own PARSE error, shadowing, and
    truncation). It stays False on the "genuinely nothing here" branches - no state DB,
    no run-log table, an empty (successfully read) run-log table, or no job store found
    at all - matching ``not ctx.cron_found or ctx.cron_parse_error``'s two former causes
    now split into separate branches below, since only the latter is present-but-unread.
    """
    if not ctx.cron_run_logs_found:
        return _finding(
            "B189",
            UNKNOWN,
            "No cron run-log table found (the state SQLite database is absent, or it holds "
            "neither the task_runs table nor the older cron_run_logs it replaced) \u2014 cannot "
            "determine whether any scheduled job ran and erased itself.",
            "No action needed if cron is unused. If cron jobs are configured, keep "
            "~/.openclaw/state/openclaw.sqlite owner-readable so a future audit can inspect "
            "the execution trail.",
        )
    if ctx.cron_run_logs_parse_error:
        return _finding(
            "B189",
            UNKNOWN,
            "The cron run-log table was found but could not be read \u2014 cannot determine.",
            "Ensure ~/.openclaw/state/openclaw.sqlite is owner-readable and not locked by a "
            "running agent, then re-run the audit.",
            # C-135 follow-up: present-but-unread (a real table this process could not
            # read), not genuinely absent -- same Finding.engine_degraded contract as
            # B168's identical cron_parse_error branch.
            engine_degraded=True,
        )
    # C-488: from here on ctx.cron_run_logs_found is True and cron_run_logs_parse_error is
    # False, so the collector DID resolve a shape -- ctx.cron_run_logs_table is guaranteed
    # set to "cron_run_logs" or "task_runs". Name that ONE table instead of the generic
    # "cron run-log table" every branch below used to say, which is exactly the wording
    # gap this task exists to close (at most one table is ever the relevant fact once we
    # get this far -- the "genuinely neither exists" case already returned above).
    table_label = ctx.cron_run_logs_table or "cron run-log"
    if not ctx.cron_run_logs:
        # engine_degraded stays False: the table was read to completion and genuinely
        # holds zero rows -- pruning is normal product behaviour, not an unread cap or
        # a read error. Same "read fully, genuinely empty" reasoning as B168's
        # cron_store_empty branch.
        return _finding(
            "B189",
            UNKNOWN,
            f"The `{table_label}` table is present but empty \u2014 no execution history to "
            "examine. OpenClaw prunes this table on its own, so an empty table is not "
            "evidence that nothing ever ran.",
            "No action needed. Re-run the audit after scheduled jobs have executed if you "
            "want the execution trail reviewed.",
        )
    if not ctx.cron_found:
        # Run history exists but NO job store (JSON or SQLite) was ever found -- genuinely
        # absent, not present-but-unread, so engine_degraded stays False. (cron_parse_error
        # always implies cron_found=True in every collector._collect_cron code path, so
        # this branch and the next are mutually exclusive, not a fallthrough.)
        return _finding(
            "B189",
            UNKNOWN,
            f"The `{table_label}` table records {len(ctx.cron_run_logs)} past execution(s), but "
            "no cron job store (~/.openclaw/cron/jobs.json or the state SQLite cron_jobs "
            "table) was found at all \u2014 without any surviving definitions there is no way to "
            "tell which runs belong to jobs that no longer exist.",
            "If cron jobs are configured, ensure the job store is present and owner-readable "
            "so a future audit can inspect it, then re-run the audit.",
        )
    if ctx.cron_parse_error:
        # Run history exists but the DEFINITION set is unknown, so every row would look
        # "orphaned" for a reason that has nothing to do with erasure. Refuse to guess.
        return _finding(
            "B189",
            UNKNOWN,
            f"The `{table_label}` table records {len(ctx.cron_run_logs)} past execution(s), but "
            "the cron job store was found and could not be parsed/read \u2014 without the "
            "surviving definitions there is no way to tell which runs belong to jobs that no "
            "longer exist.",
            "Fix the cron job store (~/.openclaw/cron/jobs.json or the state SQLite "
            "cron_jobs table) so it is valid and owner-readable, then re-run the audit.",
            # C-135 follow-up: present-but-unread (a real store this process could not
            # parse), not genuinely absent -- same Finding.engine_degraded contract as
            # B168's identical cron_parse_error branch.
            engine_degraded=True,
        )
    if ctx.cron_store_shadowed:
        # A legacy jobs.json shadowing the live SQLite table is not a SUBSET of the truth -
        # it is a DIFFERENT set. A run-logged job can be missing from the stale file while
        # alive in the table (a false orphan), and a job can linger in the stale file after
        # being deleted from the table (which would mask a real erasure). Neither direction
        # is sound, so no verdict is available, not even PASS.
        return _finding(
            "B189",
            UNKNOWN,
            f"The `{table_label}` table records {len(ctx.cron_run_logs)} past execution(s), but "
            "the job definitions were read from a legacy ~/.openclaw/cron/jobs.json while "
            "the state SQLite cron_jobs table also holds rows \u2014 so the definitions read are "
            "not the ones the runtime actually uses. Comparing the execution trail against "
            "the wrong set could both invent erased jobs and hide real ones, so this check "
            "declines to guess.",
            "If ~/.openclaw/cron/jobs.json is a leftover from an older OpenClaw that no "
            "longer reads it, move it aside so the audit reads the live SQLite cron_jobs "
            "table instead, then re-run the audit.",
            # C-135 follow-up: the live SQLite rows are present, readable, real job
            # definitions this check never opened because the stale JSON store took
            # priority -- present-but-unread, same Finding.engine_degraded contract as
            # B168's identical cron_store_shadowed branch.
            engine_degraded=True,
        )

    live = {j.get("id") for j in ctx.cron_jobs if j.get("id")}
    orphan_runs = [r for r in ctx.cron_run_logs if r.get("job_id") and r.get("job_id") not in live]
    if not orphan_runs:
        return _finding(
            "B189",
            PASS,
            f"All {len(ctx.cron_run_logs)} cron run-log entr(ies) belong to jobs that still "
            "exist \u2014 no scheduled job ran and then erased its own definition.",
            "Keep reviewing new scheduled jobs before they run unattended; a one-shot job "
            "that deletes itself after running leaves only this run log behind.",
            pass_confidence="verified",
        )

    if ctx.cron_jobs_truncated:
        # Deliberately checked AFTER the no-orphan PASS above, not before it. Truncation
        # makes the definitions read a strict SUBSET of the real set, and the two directions
        # are not symmetric: "every run-logged job was found" stays true no matter how many
        # unread definitions exist (more definitions can only shrink the orphan set), so
        # that PASS is sound. The reverse is not - an apparent orphan is exactly what a job
        # sitting past the unordered row cap looks like, and the run log is sampled by
        # recency while the job read is not, so the newest jobs are the likeliest to be
        # missing. Claiming self-erasure there would be a false tampering signal.
        return _finding(
            "B189",
            UNKNOWN,
            f"The `{table_label}` table records {len(ctx.cron_run_logs)} past execution(s) that "
            "include job id(s) with no definition in what was read \u2014 but the job-definition "
            "read hit its row cap, so definitions past the cap were never seen. Those job "
            "id(s) may simply be among the ones not read, so this check declines to report "
            "them as erased.",
            "Reduce the number of scheduled jobs so the whole store can be read, or review "
            "the execution trail directly with `--analyze-trajectory`.",
            # C-135 follow-up: the job definitions past the row cap are present in the
            # store, just never read -- present-but-unread, same Finding.engine_degraded
            # contract as B168's byte-cap truncation shape.
            engine_degraded=True,
        )

    orphan_ids = sorted({r["job_id"] for r in orphan_runs})
    # The pivot: a run's session_id names the session transcript the erased job executed
    # under. Cross-reference the trajectory sidecars already on disk so the advisory points
    # at a session the user can actually still read, rather than a bare opaque id.
    sessions = sorted({r.get("session_id") for r in orphan_runs if r.get("session_id")})
    try:
        on_disk = {
            p.name[: -len(".trajectory.jsonl")]
            for p in _trajectory.find_trajectory_files(ctx.home)
            if p.name.endswith(".trajectory.jsonl")
        }
    except (OSError, ValueError):
        on_disk = set()
    # B-813: on a SQLite-era install (~9.x+) find_trajectory_files() always returns [] --
    # the runtime's own trajectory recorder now defaults to trajectory_runtime_events in
    # each agent's openclaw-agent.sqlite, and the classic JSONL glob it feeds `on_disk` is
    # silently empty. Without a second lookup here, every such session fell into the
    # "no transcript on disk" bucket below -- which is FALSE: there is real evidence, just
    # not in the container that bucket's wording describes. `sqlite_session_ids` only ever
    # proves a session id EXISTS in that store (never opens `event_json` -- see
    # trajectorystore.py's module docstring, §8), so a third bucket is added rather than
    # folding this into either existing one.
    sqlite_sessions = (
        _trajectorystore.sqlite_session_ids(ctx.home)
        if isinstance(ctx.home, Path)
        else frozenset()
    )
    readable = [s for s in sessions if s in on_disk]
    # JSONL takes priority when a session id happens to show up in both containers (the
    # vendor's own migration doctor can leave a live sidecar behind alongside imported
    # SQLite rows) -- it is the one `--analyze-trajectory` can actually read today, so a
    # session already counted as "still on disk" is never also counted as sqlite-only.
    sqlite_only = [s for s in sessions if s not in on_disk and s in sqlite_sessions]
    unreadable = [s for s in sessions if s not in on_disk and s not in sqlite_sessions]

    ev = [
        f"cron job '{jid}': {sum(1 for r in orphan_runs if r['job_id'] == jid)} run(s) "
        "recorded, no surviving job definition"
        for jid in orphan_ids[:10]
    ]
    if len(orphan_ids) > 10:
        ev.append(f"(+{len(orphan_ids) - 10} more erased job id(s))")
    for s in readable[:10]:
        ev.append(f"pivot: session transcript '{s}' is still on disk \u2014 review it directly")
    for s in sqlite_only[:10]:
        ev.append(
            f"pivot: session '{s}' has trajectory evidence in the SQLite store "
            "(agents/*/agent/openclaw-agent.sqlite), not the classic JSONL sidecar \u2014 direct "
            "review tooling for this container is not yet available"
        )
    for s in unreadable[:10]:
        ev.append(f"pivot: session '{s}' referenced by an erased job's run log (no transcript on disk)")

    # B-813/B-555: `pivot_note` folds session counts into `detail`, which baseline.fingerprint()
    # hashes -- that coupling already existed for the JSONL `readable` count before this change,
    # so extending it to the new, honestly-distinct SQLite count does not newly orphan any
    # `.clawseccheckignore` entry; it keeps the same field carrying the same KIND of fact
    # (a count derived from the machine's own disk state, already true of `readable`) rather
    # than moving anything new into a hashed field. The wording keeps the two counts textually
    # separate so "on disk" (JSONL) is never conflated with "in the SQLite store".
    if readable and sqlite_only:
        pivot_note = (
            f" {len(readable)} of these session(s) still have a transcript on disk, and "
            f"{len(sqlite_only)} more have evidence in the SQLite trajectory store (not a "
            "JSONL transcript)."
        )
    elif readable:
        pivot_note = (
            f" {len(readable)} of these session(s) still have a transcript on disk."
        )
    elif sqlite_only:
        pivot_note = (
            f" {len(sqlite_only)} of these session(s) have evidence in the SQLite "
            "trajectory store (not a JSONL transcript)."
        )
    else:
        pivot_note = ""
    return _finding(
        "B189",
        WARN,
        f"{len(orphan_runs)} cron run-log entr(ies) across {len(orphan_ids)} job id(s) "
        "record executions of jobs that no longer exist. This is EXPECTED on any box that "
        "uses one-shot scheduling \u2014 `at`-schedule jobs default to deleteAfterRun and are "
        "removed after a successful run \u2014 so it is advisory context, not evidence of "
        f"tampering.{pivot_note} The run log does not retain the job's original payload, so "
        "what the job instructed the agent to do is only recoverable from its session.",
        "If you did not schedule these, review the sessions they ran under with "
        "`--analyze-trajectory`. A prompt-injected agent can schedule its own self-erasing "
        "job (deleteAfterRun is exposed as a cron-tool option), which leaves exactly this "
        "trace and nothing else."
        + (
            # C-680: the orphans are real against the store that was read; the padded
            # cron.store value means that store may not be the one the runtime uses.
            " Note: the cron.store value in the state database nests deeper than the audit "
            "reads, so the job store compared against may not be the one the runtime uses."
            if ctx.cron_store_key_elided else ""
        ),
        ev,
    )


def check_exec_approvals_grants(ctx: Context) -> Finding:
    """B172 (B-236, re-scoped): inventory of standing exec-approvals "allow-always"
    grants.

    OpenClaw's persisted per-agent exec-approval store is ONE document (grounded against
    the dist: exec-approvals-BIKWP8_V.js; src/infra/exec-approvals-sqlite.ts) that lives
    in the ``exec_approvals_config`` table of ``~/.openclaw/state/openclaw.sqlite`` on
    current builds and in ``~/.openclaw/exec-approvals.json`` on older ones (the runtime
    refuses exec approvals while a leftover file still exists, until Doctor imports it).
    The collector reads BOTH into the same ``ctx`` fields; the verdict is the UNION: a
    grant in either store is a WARN, and a store that was present but unreadable can
    never be turned into a PASS by the other one. A historical "always
    allow" click on an exec confirmation prompt writes a durable
    ``agents.<id>.allowlist[]`` entry with ``source: "allow-always"`` -- a standing,
    per-command exec grant living entirely outside openclaw.json that, before this
    check, no check in the project ever read.

    B-236 was originally filed on the premise that such a grant SILENTLY OVERRIDES the
    ``tools.exec`` gate, making B8/B22/B23/B48 report a lying-PASS. That premise was
    adversarially REFUTED during the task's own review: OpenClaw computes the effective
    exec policy as ``minSecurity(tools.exec.security, execApprovals.security) +
    maxAsk(tools.exec.ask, execApprovals.ask)`` (bash-tools*.js:581-582;
    exec-approvals-BIKWP8_V.js:1126-1140 -- runtime comment "Stricter values from
    tools.exec and ...exec-approvals both apply") -- a standing grant can only TIGHTEN
    the openclaw.json gate, never loosen it. So this check never contradicts B8/B22/
    B23/B48's PASS; it is a pure visibility/inventory advisory (a persisted grant you
    may have forgotten about), not a correctness fix for those checks.

    WARN    - at least one agent has 1+ "allow-always" allowlist entries: name them so
              the user can review/revoke stale standing grants. Checked BEFORE the
              unreadable-store branch: a grant found in a store that WAS read stands
              even if the other store could not be read. A state-database row in the
              pre-2026.10.1 entry shape (no ``id``, a ``commandText``, a bare string, or
              ``agents.default``) is counted the same -- the grants are real and
              persisted -- but OpenClaw 2026.10.1 and later refuse to load that row until
              the store is repaired (``parsePersistedExecApprovals``, executed on the
              installed 2026.10.2), so they are not in force until then; the advice says
              so (``ctx.exec_approvals_legacy_row_shape``). 2026.9.9 honoured the row.
    PASS    - a store was read and no agent has an "allow-always" entry (the common
              case -- e.g. freshly-provisioned defaults/agents are both empty `{}`, or
              the state database's table holds no row, which OpenClaw itself reads as
              empty approvals).
    UNKNOWN - NEITHER store exists (a symlinked legacy file is never followed, and a
              state database without the table is an older build), or a present store
              could not be parsed/read (unknown schema, a view standing in for the
              table, invalid JSON, over the byte cap); OR (B-657) the store parsed fine but
              exceeded the collector's byte cap or its agent-count cap
              (``_MAX_EXEC_APPROVALS_AGENTS``) -- some agents/content were never
              scanned, so "no agent has a grant" cannot be said of the whole store. A
              WARN found among the agents that WERE scanned still stands (checked
              first, same ordering as B6/B168).

    C-430: an "allow-always" entry with no `argPattern` is not the same standing grant
    as one that carries one. Grounded against the installed dist: on every non-Windows
    platform, OpenClaw's own argPattern builders return `undefined` BY DESIGN, so a
    POSIX "always allow" click persists a path-only entry -- and the runtime's own
    matcher (exec-command-resolution*.js) treats a missing `argPattern` as a wildcard
    over argv. One click on a POSIX host therefore grants the binary with ANY
    arguments, durably -- for an argument-weaponizable binary (`git`, `tar`, `ssh`,
    `find`, `awk`, ...) that is a standing arbitrary-execution grant, not merely "this
    binary is trusted". `collector._ingest_exec_approvals_document` now splits each agent's
    tally into `binary_wide_count` (no `argPattern`) and `arg_restricted_count` (a real
    `argPattern`) so this check's evidence can say which kind a reader is looking at,
    instead of a bare number that reads the same either way. This is a pure disclosure
    change on already-collected data: still WARN-only, `scored=False`, no FAIL and no
    new tuning surface -- the OpenClaw-side defect itself (the matcher's own
    interpretation of a missing argPattern) is out of scope for this project.

    Disclosed limitation (found on the adversarial pass): "argument-restricted" means
    only that SOME `argPattern` string is present -- this check does not, and per its
    own scope is not meant to, evaluate whether that pattern is actually narrow (an
    OpenClaw-persisted `argPattern` of e.g. `.*` would match any argv and count as
    "restricted" here while granting exactly as much as a path-only entry). Evaluating a
    persisted regex's own permissiveness is a materially different, much larger check
    than "does this entry structurally carry the field the runtime keys on" -- the
    question this one answers, matching the task's own two-shape framing.
    """
    if not ctx.exec_approvals_found:
        # Reached only when NEITHER store exists (the state database's table or row, or
        # the legacy file), so the sentence stays literally true; its wording is left
        # unchanged on purpose -- baseline.fingerprint() hashes `detail`.
        return _finding(
            "B172",
            UNKNOWN,
            "No exec-approvals.json store found at ~/.openclaw/exec-approvals.json \u2014 "
            "cannot determine whether any standing 'always allow' exec grants are "
            "persisted.",
            "If exec approvals have ever been granted, ensure the store that holds them "
            "(the OpenClaw state database, ~/.openclaw/state/openclaw.sqlite, or on older "
            "builds ~/.openclaw/exec-approvals.json) is owner-readable so a future audit "
            "can inventory them.",
        )

    grants = [g for g in ctx.exec_approvals_grants if g.get("allow_always_count")]
    if not grants:
        if ctx.exec_approvals_parse_error:
            if ctx.exec_approvals_sqlite_unreadable:
                # The state database's store is present but was not read in full: an
                # input this check expected to read turned out unreadable (B-399).
                return _finding(
                    "B172",
                    UNKNOWN,
                    "An exec-approvals store was found but could not be read in full "
                    "\u2014 cannot determine whether any standing 'always allow' exec "
                    "grants are persisted.",
                    "Make sure the OpenClaw state database "
                    "(~/.openclaw/state/openclaw.sqlite) and, if one still exists, "
                    "~/.openclaw/exec-approvals.json are intact, regular files, "
                    "owner-readable and of ordinary size, then re-run the audit.",
                    engine_degraded=True,
                )
            return _finding(
                "B172",
                UNKNOWN,
                "exec-approvals.json was found but could not be parsed/read \u2014 cannot "
                "determine whether any standing 'always allow' exec grants are persisted.",
                "Fix the exec-approvals.json store so it is valid JSON and owner-readable, "
                "then re-run the audit.",
            )
        # B-657: "no agent has a standing grant" is a claim about every agent the store
        # holds. exec_approvals_parse_error only catches a store that failed to parse at
        # all -- it does not catch a store that parsed FINE but exceeded the
        # collector's byte cap or agent-count cap (collector._collect_exec_approvals,
        # LIMIT_DOMAIN_APPROVALS), where the agents/content past the cap were never
        # scanned. Same ordering as B6/B168: a WARN below (a grant found in what WAS
        # scanned) stands regardless; only this verdict-by-absence degrades.
        if limit_hits_for(ctx, LIMIT_DOMAIN_APPROVALS):
            store_read = ctx.exec_approvals_sqlite_read
            return _finding(
                "B172",
                UNKNOWN,
                "No standing 'allow-always' exec grant found among the agents that WERE "
                "scanned, but "
                + ("an exec-approvals store" if store_read else "exec-approvals.json")
                + " exceeded a collector size/count cap \u2014 "
                "some agents or content were never read, so a clean bill of health "
                "cannot be given.",
                "Keep the exec-approvals store under the collector's size cap, or prune "
                "stale agent entries, then re-run the audit."
                if store_read else
                "Keep exec-approvals.json under the collector's size cap, or prune "
                "stale agent entries, then re-run the audit.",
                # C-135: present-but-unread agents (a real store the collector's own
                # cap cut short), not a genuinely empty/absent store -- same
                # Finding.engine_degraded contract as B6's identical branch above.
                engine_degraded=True,
            )
        if ctx.exec_approvals_sqlite_read:
            return _finding(
                "B172",
                PASS,
                "The OpenClaw exec-approvals store in the state database was read and "
                "no agent has a standing 'allow-always' exec grant.",
                "Standing grants are created by clicking 'always allow' on an exec "
                "confirmation prompt \u2014 avoid them for anything you would not want "
                "run unattended.",
                pass_confidence="verified",
            )
        return _finding(
            "B172",
            PASS,
            "exec-approvals.json was read and no agent has a standing 'allow-always' "
            "exec grant.",
            "Standing grants are created by clicking 'always allow' on an exec "
            "confirmation prompt \u2014 avoid them for anything you would not want run "
            "unattended.",
            pass_confidence="verified",
        )

    evidence = []
    for g in grants:
        line = f"agent '{g['agent_id']}': {g['allow_always_count']} allow-always pattern(s)"
        # C-430: name which SHAPE each grant is, not just how many. `.get(..., 0)`
        # defensively -- these two keys exist on every grant `collector.py` builds, but
        # a hand-built ctx in a test must not KeyError rather than degrade to "unknown
        # shape" (which then simply adds no parenthetical, same as before this change).
        binary_wide = g.get("binary_wide_count", 0)
        arg_restricted = g.get("arg_restricted_count", 0)
        shapes = []
        if binary_wide:
            shapes.append(f"{binary_wide} binary-wide: any arguments")
        if arg_restricted:
            shapes.append(f"{arg_restricted} argument-restricted")
        if shapes:
            line += " (" + "; ".join(shapes) + ")"
        if g.get("security"):
            line += f", security={g['security']}"
        if g.get("ask"):
            line += f", ask={g['ask']}"
        if g.get("store") == "sqlite":
            # Only the state-database source is tagged; legacy-file lines stay as they were.
            line += " [state database]"
        evidence.append(line)
    ev_summary = "; ".join(evidence[:4])
    extra = f" (+{len(evidence) - 4} more)" if len(evidence) > 4 else ""
    fix = (
        "Review standing exec approvals with `openclaw approvals get`, then revoke any "
        "'always allow' pattern that is no longer wanted with `openclaw approvals "
        "allowlist remove \"<pattern>\"`"
    )
    if all(g.get("store") == "sqlite" for g in grants):
        fix += "."
    else:
        fix += " (or inspect ~/.openclaw/exec-approvals.json directly)."
    if ctx.exec_approvals_legacy_row_shape and any(
        g.get("store") == "sqlite" for g in grants
    ):
        # The grants are real and persisted, so the WARN stands and the counts are
        # unchanged; but OpenClaw 2026.10.1 and later refuse a row in the older shape
        # until the store is repaired (collector._exec_approvals_row_has_pre_10_1_shape),
        # so those grants are not in force until then. Advice text only: `detail` is
        # fingerprinted.
        fix += (
            " The state database row holds entries in the shape OpenClaw wrote before "
            "2026.10.1 (no id, a commandText, or an agents.default key): OpenClaw "
            "2026.10.1 and later refuse to load that row until the store is repaired, so "
            "those grants are persisted but not in force until then."
        )
    if ctx.exec_approvals_parse_error:
        # The WARN above stands, but a present store was not read in full: the list is
        # what the readable store(s) hold, not necessarily every standing grant.
        fix += (
            " Another exec-approvals store could not be read in full, so this list may "
            "be incomplete."
        )
    return _finding(
        "B172",
        WARN,
        "OpenClaw has standing 'allow-always' exec grant(s) persisted outside "
        "openclaw.json: " + ev_summary + extra + ". These do NOT bypass the "
        "openclaw.json tools.exec gate (OpenClaw always applies the stricter of the "
        "two), but they ARE a durable per-command exec authority that may have been "
        "forgotten.",
        fix,
        evidence,
    )


def check_hook_policy_bypass(ctx: Context) -> Finding:
    """C6 (C-052) - advisory: pre-v2026.6.10 hook-registry composition could silently
    drop trusted tool policies at runtime (fixed v2026.6.10).

    This is a runtime evaluation-order effect with NO static config field (hooks.* /
    tools.trusted are not in the schema), so it is an honest UNKNOWN nudge - never a FAIL.
    UNKNOWN fires only when the recorded version predates the fix AND a tool policy
    (tools.exec.mode / tools.elevated.allowFrom) is configured (something that could have
    been dropped). Everything else PASSes, so there is no UNKNOWN flood.
    """
    unreadable = _config_unreadable("C6", ctx)
    if unreadable is not None:
        return unreadable
    # B-661: `_config_unreadable` only covers "present but unparseable" - on a host
    # with no openclaw.json at all, config_parse_error is False and ctx.config is
    # `{}`, so every dig() below would silently degrade to None/absent and fall
    # through to the PASS about a config nobody read.
    if (not isinstance(ctx.config, dict) or not ctx.config) and not ctx.config_found:
        return _finding(
            "C6",
            UNKNOWN,
            "No config was read, so whether a pre-v2026.6.10 hook-composition "
            "tool-policy-drop exposure applies could not be determined.",
            "Run the audit on the host where ~/.openclaw lives.",
            not_applicable=_surface_absent(ctx, LIMIT_DOMAIN_CONFIG),
        )
    cfg = ctx.config
    raw = dig(cfg, "meta.lastTouchedVersion") or dig(cfg, "lastTouchedVersion")
    parsed = _parse_version(str(raw)) if raw else None
    has_policy = bool(dig(cfg, "tools.exec.mode")) or isinstance(
        dig(cfg, "tools.elevated.allowFrom"), dict
    )
    if parsed is not None and parsed < _HOOK_POLICY_FIX_VERSION and has_policy:
        return _finding(
            "C6",
            UNKNOWN,
            "This OpenClaw version predates v2026.6.10, which fixed a hook-registry "
            "composition bug that could silently drop trusted tool policies at runtime. "
            "Whether your tools.exec.mode / tools.elevated.allowFrom policy was affected is a "
            "runtime evaluation-order effect that cannot be read from config \u2014 state unknown.",
            "Upgrade to OpenClaw v2026.6.10 or later, then re-verify that tools.exec.mode and "
            "tools.exec.security are enforced as intended.",
            evidence=[f"lastTouchedVersion={raw} (predates the v2026.6.10 fix)"],
        )
    return _finding(
        "C6",
        PASS,
        "No pre-v2026.6.10 hook-composition tool-policy-drop exposure detected.",
        "Keep OpenClaw updated and re-verify tools.exec.mode after upgrades.",
    )


def check_human_approval(ctx: Context) -> Finding:
    cfg = ctx.config
    tools = _enabled_tools(cfg)
    destructive = _hint(tools, OUTBOUND_TOOL_HINTS)
    if not destructive:
        return _finding("B8", UNKNOWN, "No destructive/outbound tools detected.", "\u2014")
    # B-644: pass `tools` so an exec-scoped gate is never read as covering a genuinely
    # non-exec write tool (fs_write/write/edit/fs_delete/fs_move) - see
    # `_has_approval_gate`'s docstring. B-848: "elevated" is NOT one of those (a bare
    # tools.elevated.allowFrom grant IS reached by tools.exec.mode/security/ask).
    if not _has_approval_gate(cfg, tools):
        return _finding(
            "B8",
            WARN,
            "Destructive tools (exec/send/write) present with no clear approval gate.",
            "Set tools.exec.mode to 'ask' (a command that is not on the allow list is put "
            "to you) or 'allowlist' (it is refused outright) \u2014 not 'full'. Use "
            "tools.exec.ask='always' to be asked before every command.",
        )
    # B-663: the global layer is gated, but `agents.list[]`/`agents.entries`
    # can override `tools.exec` PER AGENT, and that override REPLACES the global for that
    # agent rather than merging under it - so the global gate above proves nothing about
    # what a specific named agent can actually run unattended.
    ungated_agents = _agents_without_exec_gate(cfg)
    if ungated_agents:
        return _finding(
            "B8",
            WARN,
            "The global exec policy requires approval, but " +
            (
                f"agent '{ungated_agents[0]}' overrides it with no gate at all."
                if len(ungated_agents) == 1
                else "these agents override it with no gate at all: "
                + ", ".join(f"'{a}'" for a in ungated_agents) + "."
            ),
            "Remove or tighten the per-agent tools.exec override (set its mode to "
            "'ask'/'allowlist'/'deny', or drop it so the agent inherits the gated global "
            "policy) for " + (
                f"agent '{ungated_agents[0]}'."
                if len(ungated_agents) == 1
                else "each named agent above."
            ),
            evidence=[f"agents.*.tools.exec resolves to 'full' (no gate) for '{a}'"
                      for a in ungated_agents],
        )
    return _finding(
        "B8",
        PASS,
        "Destructive actions require human approval.",
        "Keep approval gating on all high-impact tools.",
    )


# ---------- B42 leg (B-1004): node-gyp build steps in a skill's binding.gyp ----------
# npm runs `node-gyp rebuild` for a package whose ROOT holds a `binding.gyp`, when it
# declares no install/preinstall script and `gypfile` is not false (grounded in the npm
# 11.11.0 installed here: @npmcli/run-script 10.0.3 `run-script-pkg.js` (as of 2026-10-31) gates on
# `!scripts.install && !scripts.preinstall && gypfile !== false && isNodeGypPackage(path)`,
# and @npmcli/node-gyp 5.0.0's `isNodeGypPackage` stats `${path}/binding.gyp`). node-gyp
# then executes every `actions`/`rules`/`postbuilds` argv in that file and in the files it
# pulls in through `includes`/`dependencies` - code at install time with NO lifecycle
# script for the hook regex above to see. MAL-2026-18377 (`spectral-core`) is that shape:
# `gypfile: true`, a `type: none` target, one inline `node -e` action. Before this leg,
# --vet read it as INSTALL.
#
# WHAT IS JUDGED, AND WHY THIS AND NOT MORE. `gypbuild.classify_build_step`: a step that
# runs inline interpreter code (`node -e`, `python -c`, ...), an inline shell command, a
# curl/wget download, or whose program/switches come from a reference the file does not
# resolve. NOT a step that runs a script FILE - the content scanners read that file like
# any other, and honest native builds do exactly this (node-sqlite3 unpacks its sources
# with `node ./extract.js` from a `type: none` target, so "type none, no sources" would
# have convicted the most widely installed native addon there is). The joined command is
# deliberately NOT put through `_HOOK_EXEC_RE`: on an argv that matches `bash
# scripts/gen.sh` or `--encoding=base64` and contradicts the script-file rule above
# (C-135, 2026-10-30). WARN only, never FAIL: an inline shell one-liner (`sh -c "cd x &&
# make"`) is an ordinary idiom that could not be measured on this box.
#
# WHAT IS READ. The skill's ROOT `binding.gyp` - read from disk with deptree's bounded
# reader, independent of the scan blob (whose file/byte caps can drop it), or from the
# package root inside an archive target - plus every build file it references through
# `includes`/`dependencies` that resolves inside the package. A file that cannot be read
# (oversized, symlinked, not a plain literal, a reference outside the package or through
# a variable) is a WARN saying so: a ring UNKNOWN is dropped by --vet, and `'-' + 'e'` is
# all it takes to make gyp's input unreadable to a literal parser while node-gyp runs it.
# gyp's own `--check` mode accepts plain literals only, and all 11 distinct root
# binding.gyp files beside a package.json on this box parse as one (2026-10-30). A
# `binding.gyp` below the root is NOT read: npm does not build it, and saying it would
# run would be untrue.
_B42_GYP_FILE = "binding.gyp"
_B42_GYP_MAX_FILES = 16
_B42_GYP_FIX = (
    " For a binding.gyp build step: install with `npm install --ignore-scripts` (which also "
    "skips the automatic node-gyp build) until you have read the named step. Not covered by "
    "this check: a `<!(...)` command expansion in the skill's own build files, the "
    "msvs_prebuild/msvs_postbuild, make_global_settings and *_wrapper keys, a binding.gyp "
    "spelled in another case on a case-insensitive filesystem, `python -m <module>`, "
    "interpreters it does not name, and a plugin's root binding.gyp under --vet-plugin."
)


# A package.json that exists but could not be parsed (too large, hostile, malformed) must not
# read as an ABSENT one: absent says "npm does not build it", unreadable says "unknown".
_B42_MANIFEST_UNREADABLE = object()


def _b42_gyp_trigger(manifest) -> str:
    """What is TRUE about npm building this package's root binding.gyp on install."""
    if manifest is _B42_MANIFEST_UNREADABLE:
        return ("its package.json could not be read, so whether npm builds it on install is "
                "unknown - treat it as built")
    if not isinstance(manifest, dict):
        return "no package.json beside it, so npm does not build it on install"
    scripts = manifest.get("scripts") if isinstance(manifest.get("scripts"), dict) else {}
    if manifest.get("gypfile") is False:
        return "gypfile is false, so npm does not build it automatically"
    if scripts.get("install") or scripts.get("preinstall"):
        return ("the package declares its own install/preinstall script, which npm runs "
                "instead of building it automatically")
    return "npm runs node-gyp for it on install"


def _b42_gyp_sources(ctx: Context, name: str) -> list:
    """`(where, read, manifest)` for each package root this skill ships.

    `read(relpath)` returns `(text | None, notes)` with deptree's contract (empty notes and
    None text = absent). A directory target is read from disk; an archive (the target
    itself, or one inside the skill dir) from the collector's per-member records, rooted
    at its shallowest package.json - npm's tarball layout nests it under `package/`.
    """
    import posixpath

    from ..collector import collect_skill_files  # noqa: PLC0415 - cached, no re-walk

    dirs = getattr(ctx, "installed_skill_dirs", None) or {}
    root = dirs.get(name) or (getattr(ctx, "home", None) if not dirs else None)
    if root is None:
        return []
    root = Path(root)
    out: list = []
    if pathprobe.is_dir(root):
        dir_manifest = _deptree._read_manifest(root / "package.json")
        if dir_manifest is None:
            try:
                present = pathprobe.exists(root / "package.json")
            except OSError:
                present = True  # cannot tell absent from unreadable: never read it as absent
            if present:
                dir_manifest = _B42_MANIFEST_UNREADABLE
        out.append(("", lambda rel, _r=root: _deptree.read_build_config(_r, rel), dir_manifest))
    # A root that is not on disk (the MCP surface sentinel home) has nothing to collect;
    # walking it would record a phantom .pyc "could not be listed" gap (B398) and floor a
    # clean vet verdict to UNKNOWN.
    try:
        records = (
            collect_skill_files(root, ctx)
            if pathprobe.is_dir(root) or pathprobe.is_file(root) else []
        )
    except OSError:
        records = []
    archives: dict = {}
    for item in records:
        rel = str(item.get("relpath", ""))
        if "::" not in rel:
            continue
        prefix, _, inner = rel.rpartition("::")
        archives.setdefault(prefix, {})[posixpath.normpath(inner)] = item
    if (not archives and not pathprobe.is_dir(root) and pathprobe.is_file(root)
            and re.search(r"\.(?:tgz|tar|tar\.gz|tar\.bz2|tar\.xz|zip)\Z", root.name, re.I)):
        # The target is a file (an archive) and nothing in it was unpacked: a directory
        # holding an oversized binding.gyp WARNs, so this must not read as clean either.
        out.append(("", None, None))
    for prefix, members in archives.items():
        anchors = [p for p in members if posixpath.basename(p) == "package.json"] or \
                  [p for p in members if posixpath.basename(p) == _B42_GYP_FILE]
        if not anchors:
            continue
        pkg_dir = posixpath.dirname(min(anchors, key=lambda p: (p.count("/"), p)))

        def _read(rel, _m=members, _d=pkg_dir):
            path = posixpath.normpath(posixpath.join(_d, rel))
            if path.startswith("../") or path == ".." or posixpath.isabs(rel):
                return None, ["build config path leaves the package and was not followed"]
            item = _m.get(path)
            if item is None:
                return None, []
            text = item.get("text")
            if item.get("classification") != "TEXT" or not isinstance(text, str):
                return None, ["build config was not read as text"]
            return text, []

        manifest = None
        mtext, mnotes = _read("package.json")
        if mtext:
            # Third-party content: a depth limit would be an evasion (pad the manifest and
            # `gypfile`/`scripts` stop being read), so read it the way the directory branch
            # does - shallow, deeper subtrees elided rather than refused.
            try:
                value = _loads_shallow(mtext).value
            except (ValueError, RecursionError):
                value = None
            manifest = value if isinstance(value, dict) else _B42_MANIFEST_UNREADABLE
        elif mnotes:
            manifest = _B42_MANIFEST_UNREADABLE
        archive = prefix.split("::")[0]
        out.append(("" if archive == name else f"{archive}: ", _read, manifest))
    return out


# node-gyp passes the package root's own `config.gypi` and `common.gypi` to gyp as `-I`
# includes when they exist (node-gyp 12.2.0 `lib/configure.js`: `configNames`, `findConfigs`,
# `argv.push('-I', config)`), and gyp merges every `-I` include into each build file - so a
# `target_defaults` action there runs like one in binding.gyp. Absent is normal (a fresh
# package has no config.gypi; node-gyp generates its own under build/).
_B42_IMPLICIT_INCLUDES = ("config.gypi", "common.gypi")


def _b42_gyp_build_steps(ctx: Context, name: str, redact) -> list:
    """WARN lines for one skill's root binding.gyp (and the build files it pulls in)."""
    import posixpath

    warns: list = []
    for where, read, manifest in _b42_gyp_sources(ctx, name):
        if read is None:  # an archive target this run could not unpack
            warns.append(f"{name}: {where}the archive was not unpacked in full, so a "
                         f"{_B42_GYP_FILE} in it was not read")
            continue
        text, notes = read(_B42_GYP_FILE)
        for note in notes:
            warns.append(f"{name}: {where}{_B42_GYP_FILE}: {note}, so what node-gyp runs "
                         "from it is unknown")
        if text is None:
            continue
        trigger = _b42_gyp_trigger(manifest)
        queue = [(_B42_GYP_FILE, text)]
        seen = {_B42_GYP_FILE}
        for implicit in _B42_IMPLICIT_INCLUDES:
            sub, sub_notes = read(implicit)
            seen.add(implicit)
            for note in sub_notes:
                warns.append(f"{name}: {where}{implicit} (included by node-gyp): {note}, so "
                             "what node-gyp runs from it is unknown")
            if sub is not None:
                queue.append((implicit, sub))
        configs: list = []
        while queue:
            rel, body = queue.pop(0)
            capped: list = []
            cfg = _deptree.parse_gyp_build_config(body, capped=capped)
            for reason in capped:
                warns.append(f"{name}: {where}{rel} {reason}, so what node-gyp runs from it "
                             "is unknown")
            configs.append((rel, cfg))
            for kind, ref in cfg.references:
                target = ref.split(":", 1)[0] if kind == "dependencies" and not ref.startswith("<") else ref
                if "<!" in target:
                    if kind == "includes":
                        warns.append(f"{name}: {where}{rel} includes a file named by a command "
                                     f"expansion ('{redact(ref)[:60]}'), which was not examined")
                    continue  # a dependency named by `<!(...)` (node-addon-api's idiom): not judged
                if re.search(r"[<>^$]", target):
                    warns.append(f"{name}: {where}{rel} references another build file through "
                                 f"a variable ('{redact(ref)[:60]}'), which was not read")
                    continue
                path = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))
                if path in seen:
                    continue
                seen.add(path)
                if len(seen) > _B42_GYP_MAX_FILES:
                    warns.append(f"{name}: {where}{_B42_GYP_FILE} references more build files "
                                 "than are read; the rest were not examined")
                    break
                sub, sub_notes = read(path)
                if sub is None:
                    why = "; ".join(sub_notes) or "it is not in the package"
                    warns.append(f"{name}: {where}{rel} references {redact(path)[:60]}, which "
                                 f"was not read ({why})")
                    continue
                queue.append((path, sub))
        # name -> TUPLE of candidate values: gypbuild reads a list as one gyp list value.
        variables: dict = {}
        for _rel, cfg in configs:
            for k, vals in (cfg.variables or {}).items():
                variables[k] = tuple(dict.fromkeys((*variables.get(k, ()), *vals)))
        for rel, cfg in configs:
            for step in cfg.steps:
                label = f" '{step.name}'" if step.name else ""
                head = f"{name}: {where}{rel} {step.key[:-1]}{label}"
                if step.unexamined:
                    warns.append(f"{head} was not examined: {step.unexamined} ({trigger})")
                    continue
                verdict = _deptree.classify_build_step(
                    step.argv, {**variables, **dict(step.local_vars)})
                if verdict is None:
                    continue
                kind, what = verdict
                does = {
                    "inline": f"runs inline {what} code",
                    "shell": f"runs an inline shell command ({what})",
                    "fetch": f"downloads or fetches with {what}",
                }.get(kind, f"was not examined: {what}")
                warns.append(f"{head} {does} ({trigger}) -> '{redact(' '.join(step.argv))[:80]}'")
    return warns


def check_install_policy(ctx: Context) -> Finding:
    from ..logsafe import redact as _redact  # noqa: PLC0415

    skills = ctx.installed_skills
    if not skills:
        return _finding(
            "B42",
            UNKNOWN,
            "No installed skills/plugins found to assess for install-time policy.",
            "Run on the host where skills live (~/.openclaw/skills, workspace/skills).",
        )
    warns: list[str] = []
    # C-358: coverage disclosure only - never gates the WARN branch below (that is
    # `warns`' job alone), so this can never move B42's verdict.
    notes: list[str] = [NPM_DEPTREE_HOOK_COVERAGE_NOTE]
    # install/postinstall hooks that execute code on install or auto-update
    for name, blob in skills.items():
        for m in _POSTINSTALL_RE.finditer(blob):
            kind, cmd = (m.group(1) or "").lower(), m.group(2)
            if _HOOK_EXEC_RE.search(cmd):
                warns.append(
                    f"{name}: {kind}install hook runs code on install/update -> "
                    f"'{_redact(cmd)[:80]}'"
                )
    # B-1004: node-gyp build steps - install-time code with no lifecycle script at all.
    gyp_warns: list[str] = []
    for name in skills:
        gyp_warns.extend(_b42_gyp_build_steps(ctx, name, _redact))
    warns.extend(gyp_warns)
    # skill dirs writable by other local users (anyone can drop a skill the agent loads)
    perm_bad = _writable_skill_dirs(ctx)
    for path, who, mode in (perm_bad or [])[:6]:
        warns.append(f"{who}-writable skill dir {path} (mode {mode:o})")
    if warns:
        finding = _finding(
            "B42",
            WARN,
            "Install-time supply-chain risk: " + "; ".join(warns[:8]),
            "Review/disable any install hook you haven't read; pin skills to a reviewed "
            "commit; `chmod 700` skill dirs so only you can add skills; turn off skill "
            "auto-update until each hook is trusted." + (_B42_GYP_FIX if gyp_warns else ""),
            warns + notes,
        )
        # Read by dossier.py: a build step that runs code, or a build file this could not
        # read, is code present with no reader for the Persistence/Connections axes.
        finding.gyp_build_code = bool(gyp_warns)
        return finding
    return _finding(
        "B42",
        PASS,
        f"Scanned {len(skills)} installed skill(s): no risky install hooks, and skill "
        "dirs are not writable by other local users.",
        "Keep skill dirs owner-only and read any install/postinstall hook before trusting a skill.",
        evidence=notes,
    )


# ---------- B349 (F-167, B-447): obfuscated install-time target in the dependency tree ----------
# B42 above already recognises a pre/postinstall hook -- in a SKILL's own manifest. This is its
# sibling for the one directory nothing in this engine reasons about: the installed npm
# dependency tree, where a compromised TRANSITIVE package lives. The threat shape is a
# widely-depended package republished with `"preinstall": "node setup.mjs"` and an obfuscated
# setup.mjs shipped in the tarball; the consuming project's own source contains nothing.
#
# TWO SURFACES, NOT ONE (B-447). The first cut enumerated `scripts` only, and that was a false
# negative rather than a scoping choice: the node-gyp worm's tarballs declare NO lifecycle
# script at all and execute from a `<!(node index.js ...)` command-expansion in `binding.gyp`,
# which npm triggers automatically on the file's mere presence. A `scripts`-only check is the
# script-focused monitoring that shape exists to walk past. `deptree` now surfaces both; they
# are assessed by the same `_b349_assess_target`, so the crit/warn calibration below governs
# both and neither surface gets a second, unreviewed threshold of its own.
#
# MEASURED FOR THE SECOND SURFACE, and measured TWICE on purpose. Across every real dependency
# tree on a live box (163 trees, 28,350 packages) 11 packages ship a root binding.gyp carrying
# 27 command expansions, and ZERO resolve to an in-package file -- every one is an inline
# `node -e`/`node -p` expression or a `pkg-config` probe. That is a comfortable number and a
# useless one on its own: nothing exercised the resolving branch, so "no false positive" would
# have meant "no sample". So the branch was measured separately against 6,067 cached package
# tarballs -- 8 ship a root binding.gyp and exactly one, canvas@2.11.2 (node-canvas), really
# does resolve, running `util/has_lib.js` and `util/win_jpeg_lookup.js` from its build config.
# It produces zero signals of any grade. The branch is live on a real, honest, widely-installed
# package and stays silent on it.
#
# WHY A CONJUNCTION, MEASURED (2026-08-04, real trees on a live box):
#   openclaw: 380 packages, 3 install-lifecycle hooks -- ALL benign
#   clawhub:   39 packages, 0
# So "a hook exists" would have started life with three false-positive FAILs, which is three
# more than Golden Rule #5 permits. The gate is the hook's TARGET tripping the obfuscation
# detectors we already ship (textnorm + skillast) -- 0 hits across those same real trees.
#
# WHY THE OPENCLAW INSTALL TREE AND NOT SKILL/PLUGIN DIRS: measured on the same box, no skill
# and no plugin has a node_modules at all, while every real tree sits under the npm global
# root. A check scoped to skill/plugin dirs would scan nothing and report clean -- the exact
# lying-PASS this project exists to prevent. When a skill DOES ship a tree, the skill content
# scan already walks it as ordinary files (see NPM_DEPTREE_SKILL_COVERAGE_NOTE); what it does
# not do -- and what this check adds -- is reason about it AS a dependency tree.
# NO COUNT MAY ENTER `detail` HERE. baseline.fingerprint() hashes `finding.detail` alone,
# and EVERY number this check can quote (packages walked, hooks found, targets read) is a
# property of the MACHINE's OpenClaw install, not of the audited config's content. Quoting
# one would mean a user's `.clawseccheckignore` fingerprint suppression silently orphans
# the moment they `npm install` anything -- the exact self-orphaning defect
# tests/test_finding_fingerprint_manifest.py exists to prevent, and which B176's age fix
# already had to undo once. The counts live in `evidence=`, which is not hashed.
_B349_FIX = (
    "Do not run the install. Inspect the named package's hook target by hand, then reinstall "
    "from a lockfile you trust (npm ci) so the resolved version is the one you reviewed."
)


def _b349_assess_target(source: str, filename: str) -> "tuple[list, str | None]":
    """Assess one hook target. Returns (fail_signals, unreadable_reason).

    THE CORRECTION THAT SHAPED THIS (F-167). The brief assumed an obfuscation detector
    already existed to reuse. It does not, for this shape: `textnorm.obfuscation_signals`
    detects UNICODE trickery (zero-width, bidi, Tag-block, confusables), and against
    machine-mangled JavaScript -- hex identifiers, a hex string table, index arithmetic --
    it correctly returns nothing, because none of that is a Unicode trick. Verified by
    running both detectors against a synthesised obfuscator-shaped file: no signal from
    either. Writing a bespoke "looks obfuscated" heuristic instead was rejected: its whole
    false-positive surface is honest minified bundles, which are everywhere in a real
    dependency tree, and establishing that boundary is a project of its own.

    So the split follows the precedent this repo already set for unreadable hook content
    (B97, `_content.py`'s `_HOOK_MINIFIED_LINE` -> "minified - unreadable" UNKNOWN):

      * a **crit-grade** rule from the ALREADY-VALIDATED detectors -> FAIL-eligible;
      * a **warn-grade** rule -> `noted`: disclosed in the PASS evidence, never a verdict;
      * a **confusable** signal with no ASCII-Latin word to hide in -> `noted` too; see
        the loop below for the false-positive FAIL on non-English comments that forced it;
      * source we could not read (one long machine-generated line, or a parse failure) ->
        UNKNOWN naming the package, never FAIL. We did not read it, so we claim nothing
        about it -- and "I could not read this package's installer" is itself actionable;
      * anything else -> nothing.

    THE CRIT/WARN SPLIT IS NOT COSMETIC -- it is a C-135 blocker fix (2026-08-04). The
    first cut treated every non-`AST_UNANALYZABLE` rule as FAIL-eligible, collapsing a
    distinction `analyze_javascript` deliberately makes: it grades `JS_EVAL_DECODED` and
    `JS_EVAL_REMOTE` "crit" but `JS_CHILD_PROCESS_DYNAMIC` / `JS_DYNAMIC_REQUIRE` /
    `JS_NATIVE_DLOPEN` "warn", documented in its own docstring as "often legit".
    An independent adversarial sweep over 124 real dependency trees (25,834 packages)
    plus 2,906 cached package tarballs found 8 FAILs, ALL of them `esbuild` and ALL of
    them false: esbuild's official `postinstall` installer legitimately shells out with
    an interpolated version string, and it has done so across at least six releases
    (0.21.5 -> 0.28.1). Not hypothetical for this project -- **OpenClaw pins
    `esbuild@0.28.1` in its own devDependencies**, so any source or contributor install
    would have earned a CRITICAL FAIL. Reading severity off the detector rather than
    re-deciding it here means B349 inherits a calibration that already survived its own
    adversarial review, instead of substituting a fresh guess for it.

    `AST_UNANALYZABLE` is deliberately routed to the unreadable bucket rather than the
    signal bucket: it means the parse failed, which is an absence of evidence.

    KNOWN FALSE NEGATIVE, stated rather than papered over. This check's FAIL inherits the
    shipped JS detector's recall exactly. `_JS_EVAL_DECODED_RE` requires the decode to sit
    INSIDE the eval/Function call (an `eval` call wrapping `atob(x)`); a STAGED form that decodes into a
    variable first and evals it a line later is deliberately silent there, and its own
    docstring says so ("base64 decode without eval - stays silent"). So a readable,
    staged decode-then-exec installer reaches no verdict here. The UNKNOWN path above is
    what covers the common real case, since a staged loader shipped by this campaign
    arrives minified; a readable staged one does not. Widening the JS detector is its own
    change with its own adversarial pass -- not something to smuggle in behind this check.
    """
    signals: list = []
    noted: list = []
    unreadable = None
    # `excuse_ivs=False`: the dense variation-selector signal keeps its RAW count here.
    # This is a second narrowing that was built and then withdrawn from this check on
    # B-448 grounds (B-859, C-135 round 1, 2026-09-23), recorded the way that note asks.
    # THE PULL: a benign kanji name table that tags each name with its own Ideographic
    # Variation Sequence (ideograph + U+E0100-E01EF selector) crosses the count gate and
    # reached CRITICAL FAIL here. textnorm gained an exemption that excuses a selector
    # directly after a unified ideograph, and it is still the default for every WARN-tier
    # consumer. WHY IT IS OFF HERE: a payload that puts one ideograph before each of its
    # selectors is all well-formed pairs, so the exemption excuses every one of them. In a
    # Chinese or Japanese file the prose is that carrier already. The reviewer's
    # reproduction, one comment line of ordinary Chinese prose with a pseudo-random selector
    # (8 bits) after each ideograph in a postinstall target, went FAIL -> PASS with the
    # exemption on. The FP it would remove has never been seen in this check's population:
    # 0 of 74,496 local npm-tree and ~/.openclaw files carry any E0100-E01EF selector at
    # all (2026-09-23). An unobserved FP traded for a demonstrated FN in a CRITICAL check is the
    # trade the B-448 note below refuses. Grading the IVS-shaped case UNKNOWN or a PASS
    # note instead was also rejected: a sender can steer into either by adding ideographs,
    # so each is the same FN wearing a different label. So a benign dense IVS name table in
    # an install-time target still FAILs, a known, diagnosed and so far unobserved FP.
    # Pinned both ways by tests/test_f167_deptree_hooks.py. Same bar to revisit as B-448:
    # an install target seen carrying such a table AND a discriminator that closes the
    # padding channel rather than only the pair shape.
    for signal in obfuscation_signals(source, excuse_ivs=False):
        # A confusable ALONE is not evidence in source code. `obfuscation_signals` reports
        # "confusable characters folded to ASCII" for any Cyrillic or Greek text at all, so
        # an installer whose only unusual property is a non-English comment earned a
        # CRITICAL FAIL -- reproduced end-to-end on `// Opredelyaem platformu` (C-135,
        # 2026-08-04), and a false-positive FAIL on an entirely honest build script is a
        # Golden-Rule-#5 blocker. The discriminator is not a new one: `textnorm` already
        # ships `confusable_in_ascii_context` for exactly this, and its docstring records
        # that it is what keeps B58 from firing on multilingual prose. A whole non-Latin
        # token (`Privet`) is i18n; a lookalike swapped INTO a Latin word (`<U+0456>gnore`,
        # `requ<U+0456>re`) is the attack. Same principle as the crit/warn split below: inherit a
        # calibration that already survived review rather than substitute a fresh guess.
        # The discriminator's own limit, found by the same pass and recorded rather than
        # hidden: identifiers of languages that genuinely MIX scripts inside one word do
        # trip it -- highlight.js@11.11.1 ships `lib/languages/1c.js` with 152 such tokens
        # (`http<U+0437 U+0430 U+043F U+0440 U+043E U+0441>`, `base64<U+0437 U+043D U+0430 U+0447 U+0435 U+043D U+0438 U+0435>`) and `isbl.js` with `<U+0412 U+044B U+0431 U+043E U+0440>SQL`. Neither is an
        # install-time target, so neither is reachable from this check's population; if a
        # build script ever legitimately carries such identifiers, this is where it breaks.
        #
        # THE ZERO-WIDTH SIGNAL IS DELIBERATELY *NOT* GIVEN THE SAME TREATMENT. Every
        # invisible character in an install-time target stays FAIL-eligible, and this is
        # the retracted-fix note §2.5 asks for -- written after the narrowing was BUILT,
        # measured, adversarially reviewed and then withdrawn (B-448), not merely imagined.
        #
        # THE PULL. `obfuscation_signals` fires on any invisible character, and ZWNJ
        # (U+200C) is REQUIRED Persian orthography and is used in Khmer -- so an honest
        # installer can carry one. Measured over 112,421 published .js/.cjs/.mjs files from
        # the real npm cache: 231 trip the raw signal. NOTE: that figure was taken against
        # the THEN-6-MEMBER class (ZWSP/ZWNJ/ZWJ, BOM, soft hyphen, word joiner) -- textnorm's
        # `_ZERO_WIDTH_CLASS_SRC` has since grown to 61 code points across 18 ranges (B-450
        # Tier 1), so the raw-signal denominator above is stale, not current.
        #
        # RE-MEASURED FOR THE 61-MEMBER CLASS (B-450, 2026-09-03). Different corpus proxy --
        # a developer machine's installed `node_modules` (37,068 published .js/.cjs/.mjs
        # files under the global npm prefix), not the 112,421-file npm cache the figure
        # above used, so the two counts are not directly comparable -- but the delta is what
        # matters here: the old 6-member class hits 110 of those files; the widened 61-member
        # class adds exactly 2 NEW-ONLY files, both driven solely by U+00AD SOFT HYPHEN
        # (`@shikijs/langs/dist/gherkin.mjs`, `openclaw/dist/dist-izmUtNsp.js`), and neither is
        # an install-time target. Re-run against THIS check's actual population -- packages
        # declaring `scripts.{pre,,post}install` with a resolvable `node <file>` target (9
        # packages, 6 resolved targets) plus `binding.gyp` command expansions (3 files) --
        # found ZERO zero-width hits under either class size. So the widening is measured
        # benign here: it costs nothing observed in this check's population and only adds an
        # unreachable 0.005%-of-corpus proxy hit elsewhere. Narrowing the class to buy those 2
        # files back is exactly the B-448 trade above (U+00AD can split a keyword inside a
        # literal/comment same as ZWJ) and is refused for the same C-135 / GR#5 reason --
        # see tests/test_b448_invisible_fn_guards.py::test_fn4_soft_hyphen_reachable_member_still_fails.
        #
        # THE NARROWING THAT WAS TRIED. Inherit C-038's invisible-channel discriminator
        # (`_mcp.py`: a channel is a consecutive RUN >= 4, or a TOTAL >= 32 the attacker
        # cannot lower) and grade the halves apart -- run spends the FAIL, total-without-run
        # degrades to UNKNOWN, an isolated invisible reads as typography. The corpus looked
        # decisive: the run half is clean at 0 of 112,421, and all 27 survivors of
        # `run OR total` are honest Persian locale and media bundles passing on the total
        # alone. It was implemented, tested and measured before it was thrown away.
        #
        # WHY IT WAS WITHDRAWN -- two false negatives, each reproduced end-to-end against
        # both the old and new trees, in a CRITICAL check:
        #
        #   * TROJAN SOURCE, cost TWO code points. U+200C/U+200D are valid ECMAScript
        #     IdentifierPart (verified on node v22.23.2), so `HOST` and `HO<ZWJ>ST` are two
        #     DIFFERENT bindings that render identically. An installer that resolves its
        #     download host through the second one went FAIL -> PASS. The invisible signal
        #     was the only leg holding that file: the AST leg sees a literal first argument
        #     to execFileSync and says nothing.
        #   * THE COUNTED FLOOR IS UNBOUNDED-EVADABLE. `INVISIBLE_COUNTED_RE` excludes ZWJ,
        #     so a PRESENCE/ABSENCE encoding -- one ZWJ after a carrier character means 1,
        #     none means 0 -- keeps every run at 1 and the counted total at 0 for a payload
        #     of ANY length. 185 ZWJ carrying a 52-character directive: FAIL -> PASS.
        #     C-038's own rationale ("a ZWJ-carrying payload still contributes non-ZWJ code
        #     points at roughly half its length") assumes a two-SYMBOL alphabet; here the
        #     second symbol is the ABSENCE of a character and costs nothing. That is where
        #     the inherited reasoning breaks, and it is inherited verbatim -- see B-449.
        #
        # So the trade was an FP that has never been observed on this check's own population
        # (0 of 35 resolved install targets across 3,033 real packages; 0 across 163 real
        # dependency trees) for two demonstrated FNs. That is exactly the trade §2.5 forbids,
        # and it does not become acceptable because the FP class is real -- an unrealised FP
        # and a working bypass are not the same currency.
        #
        # WHAT WOULD CHANGE THE ANSWER: a real install target observed carrying an invisible
        # character, AND a discriminator that closes the presence/absence channel rather than
        # only the run. Both FNs above are pinned by tests/test_b448_invisible_fn_guards.py
        # so a future narrowing has to keep catching them. Do not re-narrow without that.
        if signal.startswith("confusable") and not confusable_in_ascii_context(source):
            noted.append(f"{signal} (non-Latin script only \u2014 reads as i18n)")
        else:
            signals.append(signal)
    longest = max((len(line) for line in source.splitlines()), default=0)
    if longest >= _HOOK_MINIFIED_LINE:
        unreadable = "minified \u2014 unreadable"
    try:
        for finding in _analyze_javascript(source, filename):
            if finding.rule == "AST_UNANALYZABLE":
                unreadable = unreadable or "could not be parsed"
            elif finding.severity == "crit":
                signals.append(finding.rule)
            else:
                noted.append(finding.rule)
    except (RecursionError, ValueError):
        unreadable = unreadable or "could not be parsed"
    except ScanBudgetExceeded as exc:
        # B-1005 round 3: a cooperative work-cap stop from the JS credential-flow pass
        # (owner None) means this hook was not fully read - say so, do not abort B349.
        # A timer-owned deadline belongs to the caller and propagates.
        if exc.owner is not None:
            raise
        unreadable = unreadable or "too large to analyse within the scan budget"
    return signals, noted, unreadable


def check_dependency_tree_hooks(ctx: Context) -> Finding:
    """B349 (F-167, B-447): a dependency-tree package whose install-time target is obfuscated.

    "Install-time" covers both ways npm runs a dependency's own code during an install:
    a declared lifecycle hook, and a `binding.gyp` command-expansion that node-gyp runs
    while configuring. The second needs no lifecycle script at all.
    """
    # Reads ctx ONLY -- audit(include_deptree=True) does the single walk. This check must
    # never traverse the filesystem itself: doing so cost 2.4s per invocation (102% of a
    # whole audit) and reached into the machine's real global npm install from any Context,
    # including ones a test had built over a fixture home. Same hermetic-by-default shape
    # as `ctx.sockets`/`include_sockets` (B340).
    scan = getattr(ctx, "dep_tree", None)
    if scan is None:
        return _finding(
            "B349",
            UNKNOWN,
            "The OpenClaw dependency tree was not walked this run, so it is unexamined \u2014 "
            "not clean. It is scanned when the audit is run with the dependency-tree pass "
            "enabled and an OpenClaw installation is locatable on PATH.",
            "Run the audit on the host where OpenClaw is installed, with its bin directory "
            "on PATH.",
        )
    if not scan.scanned:
        return _finding(
            "B349",
            UNKNOWN,
            "The OpenClaw installation carries no node_modules directory, so no dependency "
            "tree could be examined.",
            "If dependencies live elsewhere for this install layout, inspect that tree by hand.",
        )

    # Both install-time execution surfaces, flattened into one shape and assessed by one
    # code path. `origin` is the npm phase for a lifecycle hook and the build-config
    # filename for a GYP expansion, so the evidence still says which one fired -- they
    # differ in where the reader has to look, not in how dangerous they are.
    sites = [(h.package, h.relpath, h.phase, h.command, h.targets) for h in scan.hooks]
    sites += [
        (d.package, d.relpath,
         _deptree.GYP_FILENAME if getattr(d, "kind", "expansion") == "expansion"
         else f"{_deptree.GYP_FILENAME} {d.kind}",  # B-1004: a build step, not `<!(...)`
         d.command, d.targets)
        for d in scan.build_directives
    ]

    hits: list = []
    # A build config the walk could not fully examine is seeded here, not dropped: the
    # package author writes that file, so an oversized or decoy-padded one would otherwise
    # buy a clean PASS by exhausting a budget. Same GR#4 discipline as `scan.truncated`.
    unreadable: list = list(getattr(scan, "gyp_capped", ()) or ())
    noted: list = []
    examined = 0
    for package, relpath, origin, command, targets in sites:
        for target in targets:
            source = _deptree.read_target(target)
            if source is None:
                unreadable.append(
                    f"{package} ({relpath}) {origin}: {target.name} (too large to read)"
                )
                continue
            examined += 1
            signals, noted_rules, why = _b349_assess_target(source, target.name)
            where = f"{package} ({relpath}) {origin}: {command} -> {target.name}"
            if signals:
                hits.append(f"{where} [{', '.join(sorted(set(signals))[:4])}]")
            elif why:
                unreadable.append(f"{where} ({why})")
            elif noted_rules:
                # Disclosed, never a verdict: a platform-binary installer shelling out with
                # an interpolated version is the shape here, and it is ordinary.
                noted.append(f"{where} [{', '.join(sorted(set(noted_rules)))} \u2014 not a verdict]")
    if hits:
        return _finding(
            "B349",
            FAIL,
            "A package in the OpenClaw dependency tree runs a target carrying a "
            "code-execution or obfuscation signal at install time, allowing code you "
            "never chose to run the next time this package is installed or updated.",
            _B349_FIX,
            hits,
        )

    # Unreadable is not clean. A machine-generated installer we could not parse is exactly
    # the shape the campaign ships, and claiming a PASS over bytes we never read would be
    # the silent lying-PASS this project exists to prevent (B97 sets the same precedent).
    if unreadable:
        return _finding(
            "B349",
            UNKNOWN,
            "An install-time execution target in the OpenClaw dependency tree could not be "
            "read, so whether it is safe is undetermined \u2014 not clean.",
            "Beautify or manually inspect each named installer before the next install or "
            "update; reinstall from a lockfile you trust (npm ci) once reviewed.",
            unreadable,
        )

    # A truncated walk is not a clean tree. Say so rather than let a partial scan read as
    # coverage (GR#4) -- the same discipline the skill scanner's own cap-hit UNKNOWN applies.
    if scan.truncated:
        return _finding(
            "B349",
            UNKNOWN,
            "The OpenClaw dependency tree exceeded this check's package budget, so the "
            "remainder was never examined.",
            "Inspect the tree by hand, or re-run with a wider budget once one is available.",
            [f"packages walked before the budget was hit: {scan.packages}"],
        )
    return _finding(
        "B349",
        PASS,
        "Scanned the OpenClaw dependency tree: no package runs an install-time target "
        "carrying a code-execution or obfuscation signal.",
        "Reinstall from a lockfile you trust (npm ci) so a republished version cannot "
        "silently replace a reviewed one.",
        [
            f"packages walked: {scan.packages}; install-lifecycle hooks: {len(scan.hooks)}; "
            f"build-config command expansions: {len(scan.build_directives)}; "
            f"targets read: {examined}",
            "coverage: an install-time command whose target is not an in-package "
            "`node <file>` invocation (a bin from another package, a shell builtin, an "
            "inline `node -e` expression) has no bytes here to read and is not assessed",
        ]
        + noted,
    )


# ---------- B174 (B-238): security.installPolicy.* operator gate + exec-hook escape flags ----------
# Distinct from B42 (post-install hook CONTENT scanned out of a skill's own package.json).
# B174 reads the operator-facing GATE itself: security.installPolicy.{enabled, targets,
# exec:{command, args, env, passEnv, trustedDirs, allowInsecurePath, allowSymlinkCommand}}.
# Grounded against the installed OpenClaw dist:
#   - zod-schema-O9ml_nmo.js:670-687 (the exact object shape, .strict())
#   - types.openclaw-CXjMEWAQ.d.ts:1597-1618 (same shape, doc comments)
#   - install-policy-Barp1EUw.js resolvePolicy(): `if (!policy || policy.enabled !== true)
#     return { kind: "disabled" }` -- ANY non-`true` enabled (absent key or explicit false)
#     means installs/updates run with NO operator-owned review at all. When enabled=true,
#     assertSecureCommandPath() validates the exec hook's own command path UNLESS
#     allowInsecurePath/allowSymlinkCommand explicitly bypass it (dist source text: "Set
#     allowInsecurePath=true for this policy to bypass this check when the path is trusted").
# FAIL is reserved for positive, ungated evidence of a bypassed safety check (C-135
# adversarial pass) -- the bare "not enabled" default state is common and often a
# deliberate choice (many hosts never touch this operator-only gate), so it is WARN-only.
#
# B-238 (C-135 adversarial re-pass, 2026-07-18): the original FAIL condition treated
# allowInsecurePath and allowSymlinkCommand as equally fatal literal booleans. Re-grounding
# against the installed dist (install-policy-Barp1EUw.js assertSecureCommandPath(),
# openclaw 2026.7.1-2) plus a live run of OpenClaw's OWN exported validateInstallPolicyStatic
# against a real on-disk stable-symlink layout proved that was wrong on two counts:
#
#   1. allowSymlinkCommand ALONE only skips the "command must not be a symlink" text check.
#      Execution then still: resolves the symlink, rejects a second-level symlink, enforces
#      trustedDirs containment (if set), and -- because allowInsecurePath is a SEPARATE flag
#      and stays false here -- runs the full permission probe (world/group-writable),
#      ancestor-directory ownership walk, and uid-ownership check against the RESOLVED
#      target. That is the standard update-alternatives/Homebrew/nix "stable alias ->
#      versioned binary" packaging idiom; a real repro (a symlink to a 0755 root/user-owned
#      versioned target) gets `{"issues":[]}` from OpenClaw's own validator. So this flag by
#      itself bypasses nothing an attacker could exploit without already having write access
#      the process would trust anyway -- it is DROPPED as a FAIL/WARN trigger entirely
#      (deleted, not special-cased further, per the standing "simplify by deleting a fragile
#      heuristic" lesson). It still shows up in evidence when paired with allowInsecurePath
#      below, since that combination is where it actually matters.
#   2. allowInsecurePath skips the permission/ownership checks on the (possibly
#      symlink-resolved) target -- but assertSecureCommandPath() enforces trustedDirs
#      containment BEFORE the `if (params.allowInsecurePath) return` early-out, so an
#      operator who also sets exec.trustedDirs has still constrained the command to a
#      directory they explicitly vouch for (this is OpenClaw's own documented remediation
#      for the Windows-ACL-unavailable case: permissions-sY2quqHz.js's "ACL verification
#      unavailable on Windows ... Set allowInsecurePath=true ... when the path is trusted").
#      allowInsecurePath WITHOUT any trustedDirs constraint is unrestrained -- it accepts
#      any path on the filesystem with zero permission/ownership verification -- and stays
#      FAIL. allowInsecurePath WITH a non-empty trustedDirs is downgraded to WARN: real
#      residual risk (trustedDirs containment doesn't itself verify the target file's own
#      permissions), but not the "anything, anywhere, unchecked" shape a FAIL should be
#      reserved for.
#
# passEnv forwards NAMED host env vars into the exec hook's child process by key; a
# secret-shaped NAME is a heuristic only (a legitimate install-policy script may need e.g.
# NPM_TOKEN to authenticate a private registry), so it stays WARN, never FAIL -- reuses the
# same SECRET_KEY_RE / secret-key-name pattern _mcp.py already applies to an MCP server's
# own `env` mapping.
#
# exec.command/args are deliberately NOT content-scanned for curl|sh pipe-to-shell shapes
# here (the task's original fix-direction suggested reusing B100/B103): the dist spawns the
# policy command directly with `shell: false` (install-policy-Barp1EUw.js runPolicyCommand),
# so args are never shell-interpreted -- a pipe/redirect substring in one argv element
# carries none of the risk it would in a shell-run string (unlike B167's
# plugins.entries.<name>.config.appServer.command reuse case, which IS shell-shaped).
# Transplanting that detector here would be an ungrounded, FP-prone reuse; skipped.
def _installed_build_is_modern(ctx) -> bool:
    """True only when the INSTALLED OpenClaw is known and >= 2026.8.1 (B-1137).

    Unlike `_openclaw_generation` this ignores `meta.lastTouchedVersion`: the stamp is
    forgeable and survives a downgrade, so it must never clear a verdict.
    """
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    return installed is not None and installed >= _SCHEMA_MODERN_MIN


def check_install_policy_gate(ctx: Context) -> Finding:
    if not ctx.config_found:
        return _finding(
            "B174",
            UNKNOWN,
            "No openclaw.json found -- the install-policy gate (security.installPolicy) "
            "cannot be assessed.",
            "Run the audit against the OpenClaw profile directory (its openclaw.json).",
        )
    unreadable = _config_unreadable("B174", ctx)
    if unreadable is not None:
        return unreadable

    policy = dig(ctx.config, "security.installPolicy")
    if not isinstance(policy, dict):
        policy = {}
    enabled = policy.get("enabled") is True

    if not enabled:
        return _finding(
            "B174",
            WARN,
            "security.installPolicy is not enabled (the key is absent, or "
            "enabled=false): skill/plugin installs and auto-updates run with no "
            "operator-owned install-time policy gate at all.",
            "Set security.installPolicy.enabled=true with a trusted "
            "security.installPolicy.exec command to require an install-time policy "
            "check before any skill/plugin install or update proceeds.",
        )

    # B-1137: `targets` (schema: min 1 entry of "skill"/"plugin"; absent = both) scopes
    # which installs the policy covers. A list that does not name BOTH leaves one install
    # kind with no policy, so it can never be a clean PASS (same posture as enabled=false).
    targets = policy.get("targets")
    narrowed = isinstance(targets, list) and bool(targets) and not (
        "skill" in targets and "plugin" in targets
    )

    def _targets_warn() -> Finding:
        return _finding(
            "B174",
            WARN,
            "security.installPolicy is enabled but security.installPolicy.targets "
            "covers only part of the install surface: skill or plugin installs "
            "outside the listed targets run with no operator-owned install-time "
            "policy gate.",
            "Remove security.installPolicy.targets, or list both \"skill\" and "
            "\"plugin\", so every install and update goes through the policy command.",
            [f"targets={[str(t)[:40] for t in targets[:6]]}"],
        )

    exec_hook = policy.get("exec")
    if not isinstance(exec_hook, dict):
        if narrowed:
            return _targets_warn()
        return _finding(
            "B174",
            PASS,
            "security.installPolicy is enabled with no exec hook configured -- "
            "OpenClaw fails skill/plugin installs and updates closed until one is "
            "set, so there is no escape-hatch flag to assess.",
            "Configure security.installPolicy.exec with a trusted, absolute-path "
            "command if you want installs to actually complete under the policy gate.",
        )

    # B-1137: allowInsecurePath/allowSymlinkCommand were retired in OpenClaw 2026.8.1
    # (schema rejects them), so on a modern build they widen nothing -- report honestly
    # in `fix` (never `detail`: baseline.fingerprint hashes it) instead of FAIL/WARN.
    retired_flags = (
        exec_hook.get("allowInsecurePath") is not None
        or exec_hook.get("allowSymlinkCommand") is not None
    )
    modern = _installed_build_is_modern(ctx)
    retired_note = ""
    if _openclaw_generation(ctx) == "modern" and retired_flags:
        retired_note = (
            " exec.allowInsecurePath / exec.allowSymlinkCommand are retired since "
            "OpenClaw 2026.8.1 (the schema rejects them): delete them from the config."
        )
    insecure_path = (not modern) and exec_hook.get("allowInsecurePath") is True
    symlink_command = (not modern) and exec_hook.get("allowSymlinkCommand") is True
    trusted_dirs = exec_hook.get("trustedDirs")
    has_trusted_dirs = isinstance(trusted_dirs, list) and any(
        isinstance(d, str) and d.strip() for d in trusted_dirs
    )

    if insecure_path:
        danger = ["exec.allowInsecurePath=true bypasses the install-policy command's "
                   "own permission/ownership verification"]
        if symlink_command:
            danger.append(
                "exec.allowSymlinkCommand=true also lets that command be a symlink, "
                "so the (unverified) resolved target is what actually runs"
            )
        if has_trusted_dirs:
            return _finding(
                "B174",
                WARN,
                "security.installPolicy.exec.allowInsecurePath=true skips the "
                "install-policy command's own permission/ownership checks, but "
                "exec.trustedDirs constrains it to an operator-declared directory: "
                + "; ".join(danger)
                + ".",
                "Confirm every directory in exec.trustedDirs is non-writable by "
                "other users and owned by a trusted account (trustedDirs "
                "containment does not itself verify the target file's own "
                "permissions); prefer removing allowInsecurePath if the platform's "
                "normal permission probe works.",
                danger,
            )
        danger.append(
            "no exec.trustedDirs is configured, so any filesystem path is "
            "accepted with zero verification"
        )
        return _finding(
            "B174",
            FAIL,
            "security.installPolicy.exec.allowInsecurePath=true bypasses the "
            "install-time policy command's own path-safety checks with no "
            "exec.trustedDirs to constrain it: "
            + "; ".join(danger)
            + ".",
            "Remove allowInsecurePath (or set it to false), or scope it with a "
            "non-empty exec.trustedDirs naming only directories you have "
            "independently verified are trusted -- this command runs on every "
            "skill/plugin install and update.",
            danger,
        )

    pass_env = exec_hook.get("passEnv")
    if isinstance(pass_env, list):
        secret_names = [
            str(k) for k in pass_env if isinstance(k, str) and SECRET_KEY_RE.search(k)
        ]
        if secret_names:
            return _finding(
                "B174",
                WARN,
                "security.installPolicy.exec.passEnv forwards secret-shaped host "
                "env var name(s) to the install-time policy command: "
                + ", ".join(secret_names[:6])
                + ".",
                "Confirm the install-policy command actually needs these; forward "
                "only what it uses, and prefer security.installPolicy.exec.env with "
                "a SecretRef indirection over passEnv for anything sensitive.",
                secret_names,
            )

    if narrowed:
        f = _targets_warn()
        f.fix += retired_note
        return f

    return _finding(
        "B174",
        PASS,
        "security.installPolicy is enabled with a configured exec hook and no "
        "unrestrained allowInsecurePath escape flag or secret-shaped passEnv "
        "forwarding detected (a bare allowSymlinkCommand does not itself bypass "
        "the resolved target's own permission/ownership checks).",
        "Keep the install-policy exec command's path owner-only and re-review it "
        "whenever the policy changes." + retired_note,
    )


def check_secrets_provider_exec(ctx: Context) -> Finding:
    """B194 - secrets.providers.<name> with source:"exec" escape flags (E-060 item 1).

    A distinct config subtree from B174's security.installPolicy.exec: this command
    runs on every secret RESOLVE (not just install/update), with the resolved
    credential in hand once it returns. Mirrors B174's allowInsecurePath/
    allowSymlinkCommand/trustedDirs/passEnv logic against secrets.providers.* instead.

    FAIL    - an exec-source provider has allowInsecurePath=true with no trustedDirs.
    WARN    - allowInsecurePath=true scoped by trustedDirs; or allowSymlinkCommand=true
              alone; or a secret-shaped name in passEnv.
    PASS    - exec-source provider(s) configured with none of the above escape flags.
    UNKNOWN - no secrets.providers block, or no provider uses source:"exec".

    F-140 - BOTH UNKNOWN branches are genuine surface absence, and both are migrated,
    because they are two successive narrowings of the same single locus
    (``secrets.providers`` in ``ctx.config``), not one real branch plus one fallback:

    1. no ``secrets.providers`` block at all - nothing declares a secret provider, so no
       command can run on secret resolve;
    2. providers declared, but none is the command-based ``source:"exec"`` shape - the
       schema's ``source:"exec"`` + ``pluginIntegration`` variant has no ``command``
       field, so it carries none of the writable-path/symlink escape surface this check
       models, and a config holding only those has no assessable object either.

    Both set ``not_applicable`` only when the config locus was read COMPLETELY. The
    earlier ``_config_unreadable`` guard already returns for a parse error, so
    ``_surface_absent`` is not redundant here - it additionally covers ``config_found``
    being False (openclaw.json absent entirely, where ``config_parse_error`` is False and
    ``ctx.config`` is ``{}``, so both branches would otherwise fire on a machine nobody
    audited) and a LIMIT_DOMAIN_CONFIG truncation.
    """
    unreadable = _config_unreadable("B194", ctx)
    if unreadable is not None:
        return unreadable

    providers = dig(ctx.config, "secrets.providers")
    if not isinstance(providers, dict) or not providers:
        return _finding(
            "B194",
            UNKNOWN,
            "No secrets.providers configured -- nothing to assess for exec-source "
            "command execution on secret resolve.",
            "If you configure a secrets.providers.<name> with source:\"exec\", scope "
            "it with a non-empty trustedDirs and avoid allowInsecurePath/"
            "allowSymlinkCommand.",
            not_applicable=_surface_absent(ctx, LIMIT_DOMAIN_CONFIG),
            config_field_paths={"secrets.providers"},
        )

    # The schema also has a source:"exec" + pluginIntegration variant with no `command`
    # field at all (a different, plugin-owned execution path) -- only the bare
    # command-based shape has the writable-path/symlink escape surface this check models.
    exec_providers = {
        name: spec
        for name, spec in providers.items()
        if isinstance(spec, dict) and spec.get("source") == "exec" and "command" in spec
    }
    if not exec_providers:
        return _finding(
            "B194",
            UNKNOWN,
            "secrets.providers configured but none use a command-based "
            "source:\"exec\" -- nothing to assess for exec-source command execution.",
            "\u2014",
            not_applicable=_surface_absent(ctx, LIMIT_DOMAIN_CONFIG),
            config_field_paths={"secrets.providers"},
        )

    fail_ev: list[str] = []
    warn_ev: list[str] = []
    # B-1137: both flags are retired since OpenClaw 2026.8.1 (schema rejects them) -- on a
    # modern build they widen nothing, so they no longer raise a verdict; noted in `fix`.
    modern = _installed_build_is_modern(ctx)
    retired_note = ""
    if _openclaw_generation(ctx) == "modern" and any(
        s_.get("allowInsecurePath") is not None or s_.get("allowSymlinkCommand") is not None
        for s_ in exec_providers.values()
    ):
        retired_note = (
            " allowInsecurePath / allowSymlinkCommand are retired since OpenClaw "
            "2026.8.1 (the schema rejects them): delete them from the config."
        )
    for name, spec in exec_providers.items():
        insecure_path = (not modern) and spec.get("allowInsecurePath") is True
        symlink_command = (not modern) and spec.get("allowSymlinkCommand") is True
        trusted_dirs = spec.get("trustedDirs")
        has_trusted_dirs = isinstance(trusted_dirs, list) and any(
            isinstance(d, str) and d.strip() for d in trusted_dirs
        )

        if insecure_path and not has_trusted_dirs:
            fail_ev.append(
                f"secrets.providers.{name}.allowInsecurePath=true with no trustedDirs "
                "-- any filesystem path is accepted with zero verification, and this "
                "command runs on every secret resolve"
            )
        elif insecure_path:
            warn_ev.append(
                f"secrets.providers.{name}.allowInsecurePath=true skips the exec "
                "command's own permission/ownership checks, scoped only by trustedDirs"
            )
        if symlink_command:
            warn_ev.append(
                f"secrets.providers.{name}.allowSymlinkCommand=true lets the exec "
                "target be a symlink (the resolved target's own permissions are what "
                "actually runs)"
            )

        pass_env = spec.get("passEnv")
        if isinstance(pass_env, list):
            secret_names = [
                str(k) for k in pass_env if isinstance(k, str) and SECRET_KEY_RE.search(k)
            ]
            if secret_names:
                warn_ev.append(
                    f"secrets.providers.{name}.passEnv forwards secret-shaped host env "
                    "var name(s): " + ", ".join(secret_names[:6])
                )

    if fail_ev:
        ev = fail_ev + warn_ev
        return _finding(
            "B194",
            FAIL,
            f"{len(exec_providers)} secrets provider(s) use a command-based "
            f"source:\"exec\"; {len(fail_ev)} have an unrestrained allowInsecurePath "
            "escape -- see evidence.",
            "Remove allowInsecurePath (or set it to false) on the named provider(s), "
            "or scope it with a non-empty trustedDirs naming only directories you have "
            "independently verified are trusted -- this command runs on every secret "
            "resolve, not just install time.",
            evidence=ev[:6],
        )
    if warn_ev:
        return _finding(
            "B194",
            WARN,
            f"{len(exec_providers)} secrets provider(s) use a command-based "
            "source:\"exec\" with a narrowed escape flag or secret-shaped passEnv "
            "forwarding -- see evidence.",
            "Confirm every trustedDirs entry is non-writable by other users; avoid "
            "allowSymlinkCommand; forward only the specific env vars the exec command "
            "actually needs." + retired_note,
            evidence=warn_ev[:6],
        )
    return _finding(
        "B194",
        PASS,
        f"{len(exec_providers)} secrets provider(s) use a command-based "
        "source:\"exec\" with no unrestrained allowInsecurePath escape, "
        "allowSymlinkCommand, or secret-shaped passEnv forwarding detected.",
        "Keep exec-source secret provider commands owner-only and re-review "
        "trustedDirs whenever the provider configuration changes." + retired_note,
    )


# B-332: cap on how many matched advisory ids are surfaced in evidence/detail. The
# table has grown past what fits comfortably in one line; a "showing N of M" note
# makes truncation explicit instead of silently dropping ids. Matches the `[:20]`
# precedent used elsewhere in this module for enumerable evidence lists.
_B33_EVIDENCE_CAP = 20

# C-662 (b), owner ruling "out of scope of the core-advisory table; disclosed": text only, in
# `fix` (the fingerprint hashes `detail`), on every verdict that judged a version.
_B33_SCOPE_NOTE = (
    "Advisories on separately versioned plugin packages and on the iOS app are not tabulated "
    "here, so this result says nothing about them."
)


def _b33_further_note(further: int, what: str = "this build") -> str:
    """The extended-stable disclosure: published ranges that contain the build but that the
    table has not confirmed for it. Shared by the FAIL and, since C-662 (d), the WARN."""
    return (
        f"{further} further published advisories cover {what} by version range; "
        f"they are not listed because the table has not confirmed them for {what}: "
        "the vendor back-ports some fixes to extended-stable lines, and some affected "
        "code was never on them, without recording either in the advisory."
    )


class _B33Outcome(NamedTuple):
    """What the advisory table says about one version string (`_b33_assess`)."""

    kind: str  # "clear" | "affected" | "unexamined"
    ids: list  # advisory ids to name, in table order ("affected" only)
    n_published: int  # published ranges that contain the build (counted BEFORE the not-affected set is removed)
    fix: "str | None"  # upgrade target ("affected" only)
    extended: bool  # on the extended-stable line (reserved patch), released build or not
    variant: bool = False  # "unexamined" only: reserved patch, but not an exact released build


def _b33_condition_holds(row: tuple, cfg: dict) -> bool:
    """C-414: a 4-tuple row is version-only; a 5-tuple row's `condition(cfg)` must also hold.
    A condition that raises counts as "did not hold" - a broken predicate never manufactures
    a FAIL (Golden Rule #5)."""
    if len(row) < 5:
        return True
    try:
        return bool(row[4](cfg))
    except Exception:
        return False


def _b33_highest_fixed(rows: list) -> str:
    return max((row[2] for row in rows), key=lambda v: _parse_version(v) or ())


def _b33_assess(raw: str, cfg: dict) -> "_B33Outcome | None":
    """(version string, config) -> outcome. The ONE place a version is matched against the
    table, used for the installed build and the config stamp alike so the two cannot drift.
    None when the string cannot be parsed.

    A row matches when parsed <= max_vulnerable, its optional condition holds (C-414),
    parsed >= its `_ADVISORY_FIRST_VULNERABLE` bound, parsed lies in none of its
    `_ADVISORY_RANGE_GAPS` and, for an `_ADVISORY_EXACT_BUILDS` row, the stripped string is a
    listed member (a row absent from a side table is unbounded). For EVERY FAIL `fix` is the highest fixed version over every row that reaches
    the build by version (bounds and the not-affected set only trim the id list), so upgrading
    to it clears the finding in one step. A reserved extended-stable patch follows the rule
    above the table.
    """
    s = str(raw).strip()
    parsed = _parse_version(s)
    if parsed is None:
        return None
    reserved = _on_extended_stable_line(s)
    ext = _extended_stable_build(s) if reserved else None  # an exact released build, or None
    reach = [r for r in _KNOWN_ADVISORIES if parsed <= r[1] and _b33_condition_holds(r, cfg)]
    cover = [
        r for r in reach
        if parsed >= _ADVISORY_FIRST_VULNERABLE.get(r[0], ())
        and s in _ADVISORY_EXACT_BUILDS.get(r[0], (s,))
        and not any(lo <= parsed < hi for lo, hi in _ADVISORY_RANGE_GAPS.get(r[0], ()))
    ]
    n_published = len(cover)  # what the finding text calls "published ranges": the not-affected id counts
    if reserved:
        cover = [r for r in cover if r[0] not in _EXTENDED_STABLE_NOT_AFFECTED]
    if not cover:
        return _B33Outcome("clear", [], n_published, None, reserved)
    fix = _b33_highest_fixed(reach)
    if not reserved:
        return _B33Outcome("affected", [r[0] for r in cover], n_published, fix, False)
    newest, confirmed = _EXTENDED_STABLE_LINES.get(ext[:2], (0, ())) if ext else (0, ())
    listed = [r for r in cover if r[0] in confirmed] if ext and ext[2] <= newest else []
    if not listed:
        return _B33Outcome("unexamined", [], n_published, None, True, ext is None)
    return _B33Outcome("affected", [r[0] for r in listed], n_published, fix, True)


_B33_PROFILE_HOME_RE = re.compile(r"\.openclaw-([A-Za-z0-9][A-Za-z0-9_-]{0,63})")  # vendor PROFILE_NAME_RE


def _b33_is_this_machines_home(home) -> bool:
    """True when *home* is a home the local OpenClaw installation serves. Accepted, compared
    as resolved paths: the vendor's state directory (``collector.openclaw_state_dir``:
    ``OPENCLAW_STATE_DIR``, else ``~/.openclaw``, else an existing legacy ``~/.clawdbot``); and
    a ``--profile`` home - *home* is what ``<effective home>/.openclaw-<name>`` resolves to,
    <name> matching the vendor's profile pattern and not "default" in any case (that profile
    is the plain ``.openclaw``). Anything else, a home that cannot be stat'ed (missing, a
    symlink loop, an unreadable parent) and ANY exception while deciding are "not this
    machine's home". A wrong "yes" cannot turn a FAIL into a PASS: an affected stamp beside a
    clear installed build is a WARN. It can turn a stamp-only FAIL into that WARN, and a
    missing stamp's UNKNOWN into a verdict on the installed build. A wrong "no" gives the
    stamp-only verdict this check gave before the installed build was consulted.

    Owner ruling (C-662, i): KEPT. A ``.openclaw-<name>`` directory is judged this machine's
    home by its NAME and PATH alone; nothing local says it is run as a profile, so an ordinary
    backup copy such as ``~/.openclaw-backup`` is judged by the installed build (stale-stamp
    FAIL -> WARN; a copy without a stamp -> PASS on the installed build). Accepted because no
    case turns a stamp-only FAIL into a PASS. A profile directory that is a symlink elsewhere
    is the mirror image: served by the vendor, judged another home (stamp decides).
    """
    try:
        os.stat(home)  # raises for a loop or an unreachable home on every Python (resolve() does not)
        resolved = home.resolve()
        if resolved == openclaw_state_dir().resolve():
            return True
        base = openclaw_effective_home()
        for name in (home.name, resolved.name):
            m = _B33_PROFILE_HOME_RE.fullmatch(name)
            if m and m.group(1).lower() != "default" and (base / name).resolve() == resolved:
                return True
        return False
    except Exception:
        return False


def _b33_installed_build(ctx: Context) -> "str | None":
    """The installed OpenClaw build, but ONLY when it is evidence about the audited home.

    ``ctx.installed_dist_version`` is read from whatever ``openclaw`` is on THIS machine's PATH
    and is filled in even when ``--home`` points at another directory (a copied home, a
    fixture), so on its own it describes the auditing machine, not the audited config. It is
    used only when `_b33_is_this_machines_home` says the audited home is served by it.
    """
    installed = getattr(ctx, "installed_dist_version", None)
    if not installed or not _b33_is_this_machines_home(getattr(ctx, "home", None)):
        return None
    return str(installed).strip() or None


def _b33_verdict(label: str, out: _B33Outcome) -> Finding:
    """PASS / UNKNOWN / FAIL for one outcome; *label* is "OpenClaw <ver>" (the config stamp,
    or an installed build that equals it) or "OpenClaw <ver> (installed)". The PASS and FAIL
    detail wording is byte-identical to what the stamp-only gate always said, so existing
    ignore-file fingerprints for an unchanged situation survive. The extended-stable FAIL
    discloses its limit in `fix`, never in `detail` (the fingerprint hashes `detail`); the
    UNKNOWN states its reason, back-port caveat included, in `detail`."""
    if out.kind == "clear":
        return _finding(
            "B33",
            PASS,
            f"{label} is at or past all known-advisory fixes.",
            "Keep OpenClaw updated and re-check after new advisories are published. "
            + _B33_SCOPE_NOTE,
        )
    if out.kind == "unexamined":
        what = (
            "has an extended-stable patch number but is not a released extended-stable build, "
            "and has not been checked against the advisory table" if out.variant
            else "is an extended-stable build that has not been checked against the advisory table"
        )
        return _finding(
            "B33",
            UNKNOWN,
            f"{label} {what}: {out.n_published} published advisory ranges cover it numerically, "
            "but the vendor back-ports fixes to extended-stable lines without recording it in "
            "the advisory, so a version comparison alone cannot say whether it is affected.",
            "Move to a current OpenClaw release and re-run this check; extended-stable "
            "builds are examined against the table one build at a time. " + _B33_SCOPE_NOTE,
        )
    n_total = len(out.ids)
    shown_ids = out.ids[:_B33_EVIDENCE_CAP]
    truncation_note = f" (showing {_B33_EVIDENCE_CAP} of {n_total})" if n_total > _B33_EVIDENCE_CAP else ""
    advisory_word = "advisory" if n_total == 1 else "advisories"
    if out.extended:
        further = out.n_published - n_total
        fix = (
            f"Upgrade OpenClaw to >= {out.fix} to remediate "
            f"{'this advisory' if n_total == 1 else f'all {n_total} listed advisories'}."
        )
        if further > 0:
            fix += " " + _b33_further_note(further)
    else:
        fix = (
            f"Upgrade OpenClaw to >= {out.fix} to remediate "
            f"{'this advisory' if n_total == 1 else f'all {n_total} matched advisories'} "
            "in a single upgrade."
        )
    # C-662 (a), owner ruling: a FAIL on the stamp alone (another home, --no-dist, no usable
    # installed build) is KEPT although a stamp can be stale (only a config write refreshes it,
    # never a package install); the stamp is the only evidence about a copied or foreign home.
    return _finding(
        "B33",
        FAIL,
        f"{label} is affected by {n_total} known {advisory_word}: "
        f"{', '.join(shown_ids)}{truncation_note}.",
        fix + " " + _B33_SCOPE_NOTE,
        evidence=shown_ids,
    )


def check_known_vulns(ctx: Context) -> Finding:
    """B33 - Known-vulnerable OpenClaw version gate.

    Which version is judged. The INSTALLED build (``ctx.installed_dist_version``) decides only
    when the audited home is this machine's own OpenClaw home (``_b33_installed_build``).
    Otherwise - another home (a copy, a fixture), ``--no-dist``, an installed string that does
    not parse - the config stamp (``meta.lastTouchedVersion``, else the root alias) decides,
    as it always did. A package upgrade does not re-stamp the config, so a stale stamp must
    not condemn a patched build; a rolled-back build must not hide behind a newer stamp.

      installed build matches rows ............ FAIL, on the installed build (UNKNOWN when
                                                it is an unexamined extended-stable one)
      installed clear, stamp matches rows ..... WARN: the build on PATH is patched, but the
                                                last build that wrote this config is affected
                                                or unexamined, and this check does not
                                                determine which one the running gateway is
      installed clear, stamp clear/absent/bad . PASS
      no usable installed build, stamp:
        matches rows FAIL | clear PASS | absent or unparseable UNKNOWN (as before)

    Residual: when two OpenClaw installations exist on one machine, the one on PATH is the
    one this check reads. A pre-release reads as its release (``_parse_version``).

    Owner rulings (C-662): the behaviour above is the DECISION for each open point, pinned by
    ``tests/test_c662_b33_documented_decisions.py``.
      a  A stamp-only affected result stays FAIL, though a stamp can be stale.
      b  Plugin-package and iOS advisories are not tabulated; every verdict's `fix` says so.
      c  A pre-release collapses onto its release (``2026.9.2-beta.1`` reads as ``2026.9.2``,
         so it PASSes; a beta of an affected build FAILs). ``_parse_version`` is shared with
         C6, and ordering a pre-release would move verdicts.
      d  The WARN for an affected extended-stable stamp carries the "N further published
         advisories" disclosure in `fix`, as the FAIL does.
      e  C4's rollback WARN keeps its `detail`; its `fix` says when B33 reads the stamp.
      f  The WARN advice names only ``openclaw --version`` (executed); ``openclaw gateway
         status`` exists in the installed dist but its output with the gateway down was read,
         not executed, so it is not named.
      g  A table row's title is documentation only.
      h  ``fixtures/reliability/clean_b33_version_patched`` (stamp 2026.2.14) FAILs B33; the
         name is historical and is not changed (documented in ``fixtures/README.md``).
      i  A ``.openclaw-<name>`` directory is judged this machine's home by name and path
         (``_b33_is_this_machines_home``).

    Matching (``_b33_assess``, identical for both versions) reports EVERY matching advisory
    (B-332), not just the first. For every FAIL, an extended-stable one included, `fix` targets
    the HIGHEST fixed version over every row that reaches the build by version, listed or
    not, so upgrading to it clears the finding in one step. A config-conditioned row
    (C-414) also needs its condition to hold. A version on a reserved extended-stable patch
    (minor 1-12, patch >= 33) follows the rule above the table: PASS when no row is left; FAIL,
    naming only the advisories confirmed still unfixed on its line, for an exact released
    build that was examined; UNKNOWN for any other (an unexamined final, or a variant such
    as ``2026.7.35-1``).
    """
    raw_ver = dig(ctx.config, "meta.lastTouchedVersion") or dig(ctx.config, "lastTouchedVersion")
    installed = _b33_installed_build(ctx)
    inst = _b33_assess(installed, ctx.config) if installed else None
    stamp = _b33_assess(str(raw_ver), ctx.config) if raw_ver else None

    if inst is None:  # the stamp decides, exactly as before
        if not raw_ver:
            return _finding(
                "B33",
                UNKNOWN,
                "OpenClaw version unknown (meta.lastTouchedVersion / lastTouchedVersion "
                "not set) \u2014 cannot check against known advisories.",
                "Set meta.lastTouchedVersion in openclaw.json (or upgrade to a current "
                "release) and keep OpenClaw current.",
            )
        if stamp is None:
            return _finding(
                "B33",
                UNKNOWN,
                f"OpenClaw version {raw_ver!r} could not be parsed \u2014 "
                "cannot check against known advisories.",
                "Verify your version string (expected dotted-integer format like '2026.1.29') "
                "and keep OpenClaw current.",
            )
        return _b33_verdict(f"OpenClaw {raw_ver}", stamp)

    if inst.kind == "clear" and stamp is not None and stamp.kind != "clear":
        if stamp.kind == "affected":
            n = len(stamp.ids)
            covered = f"is affected by {n} known {'advisory' if n == 1 else 'advisories'}"
            if n > _B33_EVIDENCE_CAP:
                covered += f" (the evidence lists the first {_B33_EVIDENCE_CAP})"
        else:
            covered = (
                "has an extended-stable patch number but is not a released extended-stable "
                "build, and the table has not checked it" if stamp.variant
                else "is an extended-stable build the table has not checked"
            ) + f" ({stamp.n_published} published advisory ranges cover it numerically)"
        # C-662 (f): only `openclaw --version` is named (executed). Not `openclaw gateway status`.
        fix = (
            "`openclaw --version` prints the installed version, which can differ from the build "
            "a gateway started before the upgrade is still running. If the gateway was started "
            "before the upgrade, restart it. The recorded version refreshes the next time "
            "OpenClaw saves its config."
        )
        further = stamp.n_published - len(stamp.ids)
        if stamp.kind == "affected" and stamp.extended and further > 0:  # C-662 (d)
            fix += " " + _b33_further_note(further, "the build that last wrote this config")
        return _finding(
            "B33",
            WARN,
            f"The installed OpenClaw build ({installed}) is at or past all known-advisory "
            f"fixes, but the build that last wrote this config ({str(raw_ver).strip()}) "
            f"{covered}. This check does not determine which of the two the running gateway is.",
            fix + " " + _B33_SCOPE_NOTE,
            evidence=stamp.ids[:_B33_EVIDENCE_CAP],
        )
    same = bool(raw_ver) and str(raw_ver).strip() == installed
    return _b33_verdict(f"OpenClaw {raw_ver}" if same else f"OpenClaw {installed} (installed)", inst)


def check_memory_poisoning(ctx: Context) -> Finding:
    """Detect vector-memory / RAG-backed memory poisoning surface.

    Safe, schema-driven behavior:
    - PASS: vector-memory backend is configured and store access control exists
      (`auth` / `readOnly` present under memory.vectorStore).
    - UNKNOWN: vector-memory backend appears configured, but access control is not
      statically discoverable.
    - WARN / UNKNOWN fallback: legacy MEMORY.md file-only scenarios.
    """
    memory_cfg = ctx.config.get("memory")
    if not isinstance(memory_cfg, dict):
        memory_cfg = {}

    has_mem = any(name.endswith(("MEMORY.md", "memory.md")) for name in ctx.bootstrap)

    # Real schema signal: explicit vector/memory backend config.
    backend = memory_cfg.get("backend")
    backend_is_vector = isinstance(backend, str) and backend.strip().lower() not in ("", "builtin")
    has_qmd = isinstance(memory_cfg.get("qmd"), dict)
    has_vector_store = isinstance(memory_cfg.get("vectorStore"), dict)

    # Additional legacy-compatible signals (safe to check via cfg shape; no dig path).
    rag_cfg = ctx.config.get("rag")
    retrieval_cfg = ctx.config.get("retrieval")
    rag_enabled = (isinstance(rag_cfg, dict) and bool(rag_cfg.get("enabled"))) or bool(
        rag_cfg is True
    )
    has_retrieval_cfg = bool(isinstance(retrieval_cfg, dict) and retrieval_cfg)

    has_vector_surface = (
        backend_is_vector or has_qmd or has_vector_store or rag_enabled or has_retrieval_cfg
    )

    # Access control is only explicit when memory.vectorStore has auth/readOnly.
    vs = memory_cfg.get("vectorStore")
    has_vs_control = False
    if isinstance(vs, dict):
        has_vs_control = "auth" in vs or "readOnly" in vs
        if not has_vs_control:
            # Backward-compatible fallback: any nested path that is explicitly read-only.
            # (prevents missing controls when adapters place this under a nested object)
            for v in vs.values():
                if isinstance(v, dict) and ("auth" in v or "readOnly" in v):
                    has_vs_control = True
                    break

    if not has_vector_surface:
        if has_mem:
            return _finding(
                "B7",
                WARN,
                "Agent has persistent memory; confirm it is not written from untrusted input.",
                "Restrict memory writes to the owner; sanitize anything derived from external content.",
            )
        # C-722: as B6/C3 - an unreadable workspace is not an absent memory file.
        if _bootstrap_unreadable(ctx, ("MEMORY.md", "memory.md")):
            return _finding(
                "B7",
                UNKNOWN,
                "No memory file could be inspected: the workspace directory or the memory "
                "file could not be read, so the absence of a memory file is not established.",
                "Make the workspace directory and its MEMORY.md readable by the user "
                "running this audit (check permissions), then re-run.",
            )
        return _finding("B7", UNKNOWN, "No memory file found.", "\u2014")

    if has_vs_control:
        return _finding(
            "B7",
            PASS,
            "Memory backend uses explicit vector-store access control.",
            "Keep vector-store access controls enabled and review ingestion isolation.",
        )
    return _finding(
        "B7",
        UNKNOWN,
        "Agent has persistent memory; confirm it is not written from untrusted input.",
        "Restrict memory writes to the owner; sanitize anything derived from external content.",
    )


# B180 (F-127/E-044 Phase 5): content-scan the agent's own MEMORY corpus specifically -
# ---------------------------------------------------------------------------------------
# see catalog.py's CheckMeta("B180", ...) comment for the full grounding/scoping story.
# Short version: memory (`<workspace>/memory/**`, the same LogSink kind B7/B19 already
# use) is the one log-like sink OpenClaw's own architecture is grounded to RE-CONSUME as
# trusted context in a later session - unlike a trajectory sidecar or `logging.file`,
# which are write-only diagnostic trails. B7 (above) is the structural/config half ("is
# there access control on memory writes"); B180 is the content half ("has an injected
# directive actually landed in memory already"), reusing logdiscovery + logscan wholesale
# (zero new regex, zero new dig() path).
_B180_PER_FILE_BUDGET_S = 3.0


def _b180_corroborated(nonzero_classes: set) -> bool:
    """True when a memory sink's nonzero signal classes clear the WARN bar: an actual
    injection marker (the whole point of this check) PLUS at least one other independent
    signal class corroborating it in the SAME file.

    Mirrors B164's own quiet-by-default discipline (checks/_egress.py's
    `_log_hunt_corroborated`) for the identical reason: this task's own brief warns that a
    memory line QUOTING an attack (an audit tool's own output, a security note written by
    the agent itself) must not fire - an isolated `injection_against_agent` hit alone is
    exactly that classic false positive, so it stays quiet (PASS) until something else in
    the same file corroborates it actually being live, attacker-influenced content rather
    than a report/note ABOUT an attack.
    """
    return "injection_against_agent" in nonzero_classes and len(nonzero_classes) >= 2


def check_memory_reconsumption_injection(ctx: Context) -> Finding:
    """B180 - an injected directive found in the agent's own memory corpus (content scan,
    advisory). The "logs the agent reads back as untrusted input" leg of E-044 Phase 5.

    Discovers every memory-kind sink (`logdiscovery.discover_log_sinks`, filtered to
    ``kind == "memory"`` - ``<workspace>/memory/**``, the same convention B7/B19 already
    use) and content-scans each one (`logscan.scan_log_file` - the SAME vetted six-class
    scanner B164 uses; no new pattern is invented here).

    WARN    - at least one memory file corroborates (see ``_b180_corroborated``): an
              `injection_against_agent` hit PLUS >=1 other independent signal class
              co-occurring in that SAME file.
    PASS    - memory file(s) were found and scanned but none corroborated. An isolated
              injection marker with nothing else in the same file - the "log line quoting
              an attack" case this check is explicitly built not to fire on - is counted
              and reported, never WARNed on individually.
    UNKNOWN - no memory-kind sink was found, or none were readable/non-empty.
    Never FAIL - a content heuristic over a corpus the agent itself may have been tricked
    into writing must never hard-fail the audit (Golden Rule #5); advisory (scored=False)
    for exactly this reason, same as B164.
    """
    # Lazy import: logscan.py (a Layer-1 leaf) itself imports from the checks aggregator
    # (`from .checks import ...`) to reuse the engine's own vetted indicator regexes -
    # importing it at this module's top level would cycle back through
    # `checks/__init__.py` before it finishes defining this very function. Same reason
    # `check_log_threat_hunt` (B164, checks/_egress.py) imports it lazily too.
    from ..logdiscovery import discover_log_sinks  # noqa: PLC0415
    from ..logscan import scan_log_file, summarize_truncation  # noqa: PLC0415
    from ..scanbudget import audit_deadline, limits_for  # noqa: PLC0415

    unreadable_sinks: list = []
    memory_sinks = [
        s for s in discover_log_sinks(ctx, unreadable_sinks) if s.kind == "memory"
    ]
    if not memory_sinks:
        # B-913: a workspace dir the collector could not even traverse (e.g.
        # `chmod 000`) is a distinct fact from "no memory dir configured" - name it.
        unreadable_note = (
            f" Could not read: {'; '.join(unreadable_sinks[:8])}"
            f"{f' (+{len(unreadable_sinks) - 8} more)' if len(unreadable_sinks) > 8 else ''}."
            if unreadable_sinks
            else ""
        )
        return _finding(
            "B180",
            UNKNOWN,
            "No agent memory files found (no <workspace>/memory/** content) \u2014 nothing to "
            f"content-scan for a re-consumption injection risk.{unreadable_note}",
            "No action needed unless the agent uses persistent memory; if it does, a "
            "future run will pick it up automatically."
            + (
                " Fix permissions on the listed unreadable path(s) and re-run."
                if unreadable_sinks
                else ""
            ),
        )

    corroborated: dict[str, set] = {}
    all_samples: list[str] = []
    all_results: list = []
    any_scanned = False
    isolated_hits = 0

    # F-164: --exhaustive widens the per-sink budget and full-line coverage via
    # limits_for(ctx); DEFAULT_LIMITS reproduces _B180_PER_FILE_BUDGET_S exactly.
    lim = limits_for(ctx)
    unread_sinks: list[str] = []  # C-727: has bytes, could not be read
    for sink in memory_sinks:
        deadline = audit_deadline(lim.log_per_file_budget_s)
        result = scan_log_file(sink, deadline, limits=lim)
        all_results.append(result)
        if result.bytes_scanned == 0:
            if _shared._sink_unreadable(sink.path):
                unread_sinks.append(_detail_path(sink.path, ctx.home))
            continue
        any_scanned = True

        nonzero = {cls for cls, n in result.counts.items() if n > 0}
        if "injection_against_agent" not in nonzero:
            continue

        try:
            rel = str(sink.path.relative_to(ctx.home))
        except ValueError:
            rel = sink.path.name

        if _b180_corroborated(nonzero):
            corroborated[rel] = nonzero
            all_samples.extend(result.samples[:5])
        else:
            isolated_hits += 1

    if not any_scanned:
        return _finding(
            "B180",
            UNKNOWN,
            f"{len(memory_sinks)} memory file(s) found but none were readable/non-empty "
            "\u2014 nothing to content-scan.",
            "Ensure the agent's memory files are readable by the auditing user.",
        )

    # B-285/LOG-1: shared, quantified truncation disclosure - see
    # logscan.summarize_truncation's docstring (same helper B164 now uses).
    note = summarize_truncation(all_results)

    if corroborated:
        n_sinks = len(corroborated)
        shown = list(corroborated.items())[:5]
        detail = "; ".join(f"{sink}: {', '.join(sorted(classes))}" for sink, classes in shown)
        if n_sinks > 5:
            detail += f" (+{n_sinks - 5} more file(s))"
        return _finding(
            "B180",
            WARN,
            f"Corroborated injected-directive signal in {n_sinks} memory file(s): "
            f"{detail}.{note}",
            "Review the named memory file(s) manually (redacted-evidence samples are "
            "attached to this finding). Memory content is re-read as trusted context "
            "in future sessions \u2014 treat a corroborated hit as a live compromise lead, not "
            "just a note, and investigate how the directive reached memory.",
            evidence=all_samples[:20],
        )

    detail = f"{len(memory_sinks)} memory file(s) scanned; no corroborated injected-directive signal."
    if isolated_hits:
        detail += (
            f" {isolated_hits} isolated injection-marker hit(s) suppressed (no corroborating "
            "signal in the same file \u2014 e.g. a security note merely quoting an attack phrase)."
        )
    detail += note
    # C-727: a memory directory that could not be listed was not scanned (a WARN above stands).
    if unreadable_sinks or unread_sinks:
        return _shared._unreadable_dirs_finding(
            "B180", "the agent memory files",
            [_detail_path(u, ctx.home) for u in unreadable_sinks] + unread_sinks)
    return _finding(
        "B180",
        PASS,
        detail,
        "No action needed. Isolated hits are intentionally not WARNed on individually "
        "(base-rate discipline, mirrors B164) \u2014 the suppressed count is in this finding's "
        "detail text.",
    )


def _b104_user_home(home: Path) -> "Path | None":
    """The user's home ONLY when *home* is a real ``~/.openclaw`` profile directly under it, so
    B104 adds the personal ``~/.agents/skills`` tier for a live audit but stays hermetic on
    fixture / custom --home scans (mirrors collector._read_installed_skills' gate)."""
    try:
        user_home = Path.home().resolve()
        audited = home.resolve()
    except (OSError, ValueError, RuntimeError):
        return None
    if audited.parent == user_home and audited.name.startswith(".openclaw"):
        return user_home
    return None


def check_offboarding_hygiene(ctx: Context) -> Finding:
    """B104 - decommissioning / offboarding hygiene (F-089, NHI1 improper offboarding).

    Read-only filesystem/config reconciliation for leftover attack surface left by an
    incomplete offboarding:
      WARN - the same skill (by declared frontmatter `name:`) is installed in >1 load root.
             When the copies span DIFFERENT precedence tiers (F-122) the higher-precedence one
             silently SHADOWS the others (OpenClaw merges every root into one name-keyed map,
             last-merged wins, no warning - a planted higher-tier copy can override a trusted
             skill); same-tier copies are stale-copy hygiene. OR a configured stdio MCP
             server's ABSOLUTE command path does not exist on disk (a dead entry).
      PASS - no duplicate/shadowing skill installs and no dead MCP command paths.
      UNKNOWN - no OpenClaw home filesystem to inspect.

    §5 note: OpenClaw AUTO-LOADS skills by directory presence (recon §13), not by an
    explicit config reference, so "installed but not referenced in config" is NOT an orphan
    signal here - that sub-check is UNKNOWN-by-design and intentionally omitted so it can
    never produce a false "orphaned" finding on every legitimately auto-discovered skill.
    Symlinked skill dirs are skipped (plugin-skills symlink into a plugin's own skills/ dir,
    recon §13 - counting the link + its target would be a false duplicate). A bare MCP
    command (npx/node/uvx) is never flagged - it is PATH/runtime-resolved and
    container-safe; only an absolute path that is absent is a dead-entry signal.
    """
    # local import: avoid a module-load cycle
    from ..collector import (
        LIMIT_DOMAIN_SKILL, SKILL_TIER_ORDER, _safe_is_dir, _safe_is_file, skill_load_roots,
    )

    home = getattr(ctx, "home", None)
    if not isinstance(home, Path) or not pathprobe.exists(home):
        return _custom(
            "B104", LOW, UNKNOWN,
            "No OpenClaw home filesystem to inspect for offboarding hygiene.",
            "Run on a host with an OpenClaw home (~/.openclaw) to reconcile installed "
            "skills and MCP entries.",
        )

    # Duplicate skill installs: same declared name in >1 (non-symlink) dir. Scanned across the
    # FULL precedence-ordered load-root set (F-122) so a same-name copy planted in a
    # HIGHER-precedence tier - which silently SHADOWS a trusted skill (dist merges all roots
    # into one name-keyed map, last-merged wins, no warning) - is surfaced, not just same-tier
    # stale copies. name -> [(tier, rel_dir), ...].
    name_hits: dict[str, list[tuple[str, str]]] = {}
    skills_unreadable: list[str] = []  # C-727
    # C-727: a skill dir whose SKILL.md could not be read is one dir of unknown name; a
    # duplicate needs two dirs, so these alone cannot hide one when there is no other dir.
    unnamed_dirs: list[str] = []
    for base, tier in skill_load_roots(home, ctx.config, user_home=_b104_user_home(home)):
        errs_before = len(ctx.errors)
        if not _safe_is_dir(base, ctx, what=f"skill root '{base}'", domain=LIMIT_DOMAIN_SKILL):
            if len(ctx.errors) > errs_before:  # C-727: could not be looked at, not absent
                skills_unreadable.append(_detail_path(base, home))
            continue
        try:
            entries = sorted(base.iterdir())
        except OSError:
            skills_unreadable.append(_detail_path(base, home))  # C-727
            continue
        for sd in entries:
            try:
                if pathprobe.is_symlink(sd) or not pathprobe.is_dir(sd):
                    continue
            except OSError:
                # C-727: `base` can be listed but not searched, so its entries cannot be classified.
                skills_unreadable.append(_detail_path(sd, home))
                continue
            skill_md = sd / "SKILL.md"
            # B-767: stat'ing an entry INSIDE `sd` needs traverse permission on `sd`
            # itself, which a chmod-000 skill dir (unlike the checks above, which only
            # stat `sd` from its already-traversable parent) denies -- and
            # Path.is_file() does NOT swallow EACCES. _safe_is_file degrades this one
            # directory to "skip it" and records the gap instead of crashing the check.
            errs_before = len(ctx.errors)
            if not _safe_is_file(skill_md, ctx, what=f"'{skill_md.name}' in a skill dir"):
                if len(ctx.errors) > errs_before:  # C-727: could not be looked at, not absent
                    unnamed_dirs.append(_detail_path(skill_md, home))
                continue
            try:
                blob = skill_md.read_text(encoding="utf-8", errors="replace")
            except OSError:
                unnamed_dirs.append(_detail_path(skill_md, home))  # C-727
                continue
            # A raw on-disk SKILL.md starts with `---` (the collector injects the
            # `# file: SKILL.md` header that _frontmatter_name needs, but we read raw), so
            # pull the declared name from the frontmatter block directly; fall back to the
            # dir name when there is no `name:`.
            block = _skill_frontmatter_block(blob)
            nm = re.search(r"^name:\s*([^\n#]+)", block, re.M) if block else None
            name = (nm.group(1).strip() if nm else sd.name).strip().lower()
            try:
                rel_dir = str(sd.relative_to(home))  # home-relative: no absolute path leak
            except ValueError:
                rel_dir = sd.name  # out-of-home root: bare dir name, never an absolute path
            name_hits.setdefault(name, []).append((tier, rel_dir))

    warns: list[str] = []
    for name, hits in sorted(name_hits.items()):
        uniq = sorted(set(hits))
        if len(uniq) < 2:
            continue
        tiers = {t for t, _ in uniq}
        dirs = [d for _, d in uniq]
        if len(tiers) > 1:
            # Cross-tier: the highest-precedence tier silently shadows the lower ones.
            winner = min(
                tiers,
                key=lambda t: SKILL_TIER_ORDER.index(t) if t in SKILL_TIER_ORDER else 99,
            )
            warns.append(
                f"skill '{name}' is installed in {len(uniq)} load roots spanning different "
                f"precedence tiers ({', '.join(sorted(tiers))}) \u2014 the '{winner}' copy silently "
                f"shadows the others: {', '.join(dirs)}"
            )
        else:
            warns.append(f"skill '{name}' installed in {len(uniq)} locations: " + ", ".join(dirs))

    # Dead MCP entries: a configured stdio server whose ABSOLUTE command path is missing.
    for name, spec in _mcp_servers(ctx.config or {}).items():
        if not isinstance(spec, dict):
            continue
        cmd = spec.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        expanded = os.path.expanduser(cmd.strip())
        if os.path.isabs(expanded) and not pathprobe.exists(Path(expanded)):
            warns.append(f"MCP server '{name}' command path is missing: {cmd.strip()}")

    if warns:
        extra = f" (+{len(warns) - 6} more)" if len(warns) > 6 else ""
        return _custom(
            "B104", LOW, WARN,
            "Offboarding hygiene: " + "; ".join(warns[:6]) + extra,
            "Keep exactly one copy of each skill and remove dead MCP entries \u2014 a leftover "
            "install remains auto-loadable / spawnable attack surface after the skill or "
            "server was meant to be decommissioned (NHI1 improper offboarding). For a "
            "cross-tier collision, confirm the higher-precedence copy is the intended one: it "
            "silently shadows the rest, so a planted copy there overrides the trusted skill. "
            "If this config is audited from a different host than it runs on, verify the "
            "missing command path there before removing it.",
            warns,
        )
    # C-727: a skill directory that could not be read was not compared, so "no duplicates" is
    # not established (a duplicate found in what WAS read WARNed above) -- unless the only gaps
    # are unread SKILL.md files and there are fewer than two skill dirs in all.
    if unnamed_dirs and (skills_unreadable
                         or len(unnamed_dirs) + sum(len(h) for h in name_hits.values()) >= 2):
        skills_unreadable += unnamed_dirs
    if skills_unreadable:
        return _shared._unreadable_dirs_finding(
            "B104", "the installed skill directories (duplicate installs)", skills_unreadable)
    # B-661: unlike the duplicate-skill scan above (which walks disk load roots
    # directly), the "no dead MCP command paths" half is read ENTIRELY from
    # `ctx.config` (`_mcp_servers(ctx.config or {})`), and `skill_load_roots` also
    # takes `ctx.config` to find any CUSTOM grouped skill roots beyond the standard
    # ones. On a host where openclaw.json was never found, both legs silently see
    # "nothing configured" rather than "not checked" - the same fail-open shape as
    # every other check in this audit, just partial rather than total. A clean
    # PASS here is honest only when the config locus was actually read.
    if (not isinstance(ctx.config, dict) or not ctx.config) and not ctx.config_found:
        return _custom(
            "B104", LOW, UNKNOWN,
            "No duplicate skill installs found in the standard load roots, but no config "
            "was read \u2014 any custom skill load roots and any configured MCP server dead "
            "command paths could not be checked.",
            "Run the audit on the host where ~/.openclaw lives so config-declared skill "
            "roots and MCP servers can be reconciled too.",
        )
    return _custom(
        "B104", LOW, PASS,
        "No duplicate skill installs or dead MCP command paths found.",
        "Keep exactly one copy of each skill and remove MCP entries whose command no "
        "longer exists \u2014 leftover installs are decommissioning debt.",
    )


def check_self_modification(ctx: Context) -> Finding:
    """B22 - Self-modification risk.

    FAIL   - ALL three conditions hold:
               (a) fs_write/exec/elevated tools are enabled,
               (b) on POSIX, an identity target (SOUL.md) or skills dir is
                   group/world-writable - some identity OTHER than the file's
                   own owner can write it,
               (c) no approval gate is configured.
    WARN   - (a) + (b) hold but (c) - approval IS present.
    UNKNOWN - tools absent (condition a false), or not POSIX, or no writable
              identity files found.

    Scope, decided deliberately (B-495): condition (b) is the MULTI-USER question -
    group/world write access - not "can the agent write its own files." The agent
    runs AS the owner of these files, so a 0600 file it owns is always writable by
    the agent regardless of (b); that is universal (also the product's documented
    self-rewrite workflow for SOUL.md), not a permission weakness, so it is
    deliberately not scored here. UNKNOWN on (b) alone means "no OTHER local
    identity can write these files," never "self-modification risk is ruled out."
    The evidence-based signal for an actual self-modification event is B6/B161 (did
    a content scan find an injected directive actually written into the file), and
    RISK-07/RISK-13 (B-494) already open their chain on either this check's FAIL OR
    a B6/B161 FAIL.
    """
    cfg = ctx.config
    tools = _enabled_tools(cfg)

    # Condition (a): fs_write / exec / elevated tooling present
    has_dangerous_tools = (
        _hint(tools, OUTBOUND_TOOL_HINTS)  # includes fs_write, exec, shell, deploy ...
        or bool(dig(cfg, "tools.elevated.allowFrom"))
    )
    if not has_dangerous_tools:
        return _finding(
            "B22",
            UNKNOWN,
            "No fs_write/exec/elevated tools detected \u2014 self-modification risk not applicable.",
            "\u2014",
        )

    if not _shared._is_posix():
        return _finding(
            "B22",
            UNKNOWN,
            "On Windows, file security uses NTFS ACLs, not POSIX mode bits \u2014 ClawSecCheck "
            "can't read those read-only (no extra tools), so this is UNKNOWN, never a false PASS.",
            "Check the ACLs yourself: `icacls <path>` should not grant write to Users / Everyone.",
        )

    # Condition (b): writable identity or skills target
    unreadable: list = []
    writable = _writable_identity_files(ctx, unreadable)
    if not writable and unreadable:
        # C-722: a workspace directory that cannot be entered is not "no writable targets".
        # Status is the same UNKNOWN; the sentence below stays for a truly absent directory.
        return _finding(
            "B22",
            UNKNOWN,
            "Dangerous tools present, but a workspace directory could not be read, so its "
            "identity files (SOUL.md and the like) were not checked for group/world write "
            "access and the self-modification risk could not be assessed there.",
            "Make the workspace directory readable by the user running this audit (check "
            "permissions), then re-run.",
        )
    if not writable:
        return _finding(
            "B22",
            UNKNOWN,
            "Dangerous tools present but no group/world-writable identity/skill "
            "targets found \u2014 the MULTI-USER self-modification risk could not be "
            "confirmed. This does not rule out the agent rewriting files it already "
            "owns (always possible, not itself a weakness); see B6/B161 for whether "
            "an injected directive was actually found in their content.",
            "Verify workspace SOUL.md and skills dirs are chmod 700/600. A B6/B161 "
            "FAIL on these files is the actionable signal this check cannot see.",
        )

    # Condition (c): approval gate (real OpenClaw field: tools.exec.mode/security/ask)
    # B-644 considered, deliberately NOT applied here: unlike B8/B46/B18 (which claim
    # a gate fully covers the action), this check's own WARN text already discloses
    # the gate as partial ("risk is reduced but not eliminated") rather than claiming
    # full coverage -- downgrading FAIL to WARN on ANY real tools.exec.* gate,
    # regardless of exact tool-family match, is this check's deliberate, heavily
    # regression-tested calibration (see BLK-01 tests in tests/test_b22.py). Making
    # this tool-aware would flip WARN->FAIL for `_cfg_with_tools()`'s own
    # fs_write+shell+exec.mode='ask' shape and contradict that calibration.
    has_approval = _has_approval_gate(cfg)

    joined = "; ".join(writable[:6])
    extra = f" (+{len(writable) - 6} more)" if len(writable) > 6 else ""

    if has_approval:
        return _finding(
            "B22",
            WARN,
            f"Agent has fs_write/exec tools AND writable identity/skill targets "
            f"({joined}{extra}), but an approval gate is configured \u2014 risk is reduced "
            f"but not eliminated if approval can be bypassed.",
            "Keep approval gating enabled; also tighten identity/skill file permissions "
            "to owner-only (chmod 700 workspace/, chmod 600 workspace/SOUL.md, "
            "chmod 700 skills/).",
            evidence=writable,
        )

    return _finding(
        "B22",
        FAIL,
        f"Agent can rewrite its own identity/skills WITHOUT approval: "
        f"fs_write/exec tools are enabled AND the following targets are "
        f"group/world-writable: {joined}{extra}",
        "Remove write access from group/other on identity and skill files "
        "(chmod 700 workspace/, chmod 600 workspace/SOUL.md, chmod 700 skills/). "
        "Also set tools.exec.mode to 'ask'/'allowlist' so any write action needs explicit sign-off.",
        evidence=writable,
    )


# ---------- B175: Skill Workshop autonomous authoring + no-review install ----------
# Real OpenClaw schema (grounded 2026-07-18, dist config-XlfFMqhc.js
# resolveSkillWorkshopConfig + zod-schema-O9ml_nmo.js:1510-1516):
#   skills.workshop.autonomous.enabled        bool,              default false
#   skills.workshop.approvalPolicy            "pending" | "auto"
#     default "pending" on 2026.7.x, "auto" from 2026.8.1 (B-702 - measured in each
#     build's own src/skills/workshop/config.ts DEFAULT_CONFIG)
#   skills.workshop.allowSymlinkTargetWrites  bool,              default false
#
# Spec correction: the originating bug report assumed approvalPolicy
# and allowSymlinkTargetWrites live NESTED under .autonomous, and assumed a "manual"
# policy value. Neither is true: both are SIBLINGS of `autonomous` directly under
# skills.workshop, and the only two literals the schema accepts are "pending" (the safe
# default) and "auto" - any other value, or an omitted key, resolves to "pending"
# (readApprovalPolicy() in config-XlfFMqhc.js only special-cases the literal "auto").
#
# skills.workshop.autonomous.enabled=true lets the agent AUTHOR brand-new executable
# skill proposals from conversation signals with no explicit user request
# (get-reply-OTG64ybi.js: `skillSuggestionEnabled = !autonomous.enabled` - autonomous
# mode replaces the normal suggest-then-ask flow; 2026.7.1 dist. On openclaw@2026.10.2,
# read 2026-10-12, the symbol `skillSuggestionEnabled` no longer exists (zero matches for
# `skillSuggestion` in dist/*.mjs) and the schema keys this behaviour on
# `skills.workshop.autonomous.mode` -- "off" keeps only the suggestion nudge, "propose"
# creates proposals: schema-Bc7Xr5WK.mjs:1017, context-engine-lifecycle-CMMQY2BB.mjs:162 --
# not on an `enabled` flag; whether this check's `autonomous.enabled` path still matches the
# schema is a separate re-grounding question, not decided by this comment). approvalPolicy="auto" removes the
# human confirmation step for EVERY skill_workshop lifecycle call
# (propose/apply/reject/quarantine) - agent-tools.before-tool-call-C95DXQXZ.js:608:
# `if (resolveSkillWorkshopConfig(params.config).approvalPolicy === "auto") return;`
# short-circuits resolveSkillWorkshopToolApproval before it ever builds a
# requireApproval gate. The combination (enabled=true + approvalPolicy=auto) is the
# full unattended self-modification pipeline the bug report names: the agent can
# conceive of, write, AND install new executable code from a single conversation turn
# with zero human review - treated as FAIL. Any one gap alone (autonomous authoring
# still review-gated before install; OR approvalPolicy=auto with no autonomous
# authoring; OR allowSymlinkTargetWrites widening where an apply can write) is a real
# but lesser risk - WARN. Disabled/all-default is the safe common case - PASS.
#
# B-239 fix: enabled+auto alone does NOT mean the pipeline is exercisable - both
# fields are read at exactly one call site each and neither implies the skill_workshop
# TOOL is actually constructed for a session. Grounded in the same 2026.7.1 dist:
#   - openclaw-tools-KulZ1cdH.js:14415 omits the tool outright when the session is
#     sandboxed (`...options?.sandboxed ? [] : [createSkillWorkshopTool(...)]`), and
#     status-message-CQq9FqoB.js:73 makes agents.defaults.sandbox.mode == "all"
#     unconditionally sandboxed (`if (sandboxMode === "all") return true;`) - not a
#     misconfigurable policy, a hard guarantee. CORRECTION (read 2026-10-12): that status-message
#     line is a display-label fallback, never the sandbox decision. The decision is
#     `resolveSandboxRuntimeStatusForClassification` in runtime-status-BrQA2iWu.mjs:138
#     on openclaw@2026.10.2, read 2026-10-12 (`sandboxed` needs the session entry's
#     `sandboxMode` to be other than "off", `mode` other than "off", and `mode === "all"` or a
#     non-main session key; `sandboxRequired` short-circuits it to true)
#     -- on 2026.10.2 a per-session `sandboxMode: "off"` entry overrides even
#     `mode: "all"` unless the session is `sandboxRequired`, so "hard guarantee" holds for
#     the CONFIG only. (shouldSandboxSession in runtime-status-*.js was the 2026.9.x name.)
#   - tool-policy-BHUGxE3p.js / effective-tool-policy-CRZGJ2R3.js run tools.deny and
#     tools.allow (global and per-agent, via agents.list[].tools.*) as a pipeline of
#     narrowing filters: any single layer denying "skill_workshop", or any non-"*"
#     allowlist that omits it, drops it from the effective tool set for that layer's
#     scope, and no later layer can add it back.
#   - tool-catalog-C8xbUFNe.js CORE_TOOL_DEFINITIONS gives skill_workshop
#     profiles=["coding"] only; register-CvPzWKo8.js SUPPORTED_TOOL_PROFILES is
#     exactly {minimal, coding, messaging, full} - "minimal"/"messaging" omit it,
#     "full" is allow:["*"] (includes it). Any OTHER tools.profile string (including
#     the non-existent "readonly" - not a real profile literal anywhere in the dist)
#     is unrecognized and does not restrict the tool set at all, so it must NOT be
#     treated as neutralizing.
#   - Upstream's own doctor check treats "workshop autonomous on but skill_workshop
#     tool-policy-hidden" as a real, occurring, fixable misconfiguration in its own
#     right (core/doctor/skill-workshop-tool-policy, tool-policy-diagnostic-Dw481WN4.js:
#     `if (!params.workshopEnabled) return null;`), i.e. upstream agrees this
#     combination is a deployment state that happens, not a hypothetical.
# So when enabled+auto both hold but the tool is provably unreachable, this is a
# dead-but-dangerous config, not a live one: downgrade to WARN (one tool-policy edit
# re-arms the full pipeline) instead of a FAIL that asserts a capability the config
# forbids - the same doctrine already codified at _shared._real_exec_enabled (don't
# raise a sensitive leg on a containment control, don't assert a capability the config
# doesn't declare). This is a reachability HEURISTIC, not a full policy simulator: it
# does not model alsoAllow/group-expansion/multi-agent scoping, so it only downgrades
# on a POSITIVE removal signal and leaves ambiguous/unmodeled shapes (e.g. a per-agent
# restriction inside a multi-agent fleet where other agents remain unrestricted) as
# reachable - erring toward FAIL, never toward a false PASS/WARN.
#
# Real, schema-recognized tools.profile literals whose built-in allowlist omits
# skill_workshop (see the grounding block above). "coding" and "full" both include
# it, so they are deliberately absent here; any unrecognized string (e.g. "readonly")
# is likewise absent - it is not a real profile and does not restrict anything.
_WORKSHOP_SAFE_PROFILES = frozenset({"minimal", "messaging"})


def _skill_workshop_reachable(cfg: dict) -> bool:
    """Best-effort: could the skill_workshop tool still be constructed/called?

    Returns True (reachable, i.e. "don't downgrade") whenever no concrete config
    signal removes the tool, or the removal signal is scoped ambiguously (e.g. only
    one of several declared agents restricts it).
    """
    if dig(cfg, "agents.defaults.sandbox.mode") == "all":
        return False

    def _names(value) -> set:
        return {str(v).strip() for v in value} if isinstance(value, list) else set()

    if "skill_workshop" in _names(dig(cfg, "tools.deny")):
        return False

    global_allow = _names(dig(cfg, "tools.allow"))
    if global_allow and "*" not in global_allow and "skill_workshop" not in global_allow:
        return False

    profile = dig(cfg, "tools.profile")
    if isinstance(profile, str) and profile.strip().lower() in _WORKSHOP_SAFE_PROFILES:
        return False

    # B-699: agents.entries as well as agents.list.
    # A per-agent deny/allow proves the tool unreachable only when EVERY declared agent
    # carries one: the runtime resolves the capability profile per session and per agent
    # (`resolveConversationCapabilityProfile(..., agentId)`), so one agent's restriction
    # says nothing about the others, while all of them together do.
    #
    # B-702 widened this from "the SOLE declared agent" to "every declared agent". The
    # original form was conservative in the safe direction while this check only fired on
    # an EXPLICIT opt-in; now that it also fires on the 2026.8.1 defaults, a fleet whose
    # agents all deny `skill_workshop` would have been a false FAIL - and Golden Rule #5
    # makes that a blocker, not a rounding error.
    roster = agent_roster(cfg)
    if roster and all(_agent_blocks_workshop(a.entry, _names) for a in roster):
        return False

    return True


def _agent_blocks_workshop(agent: dict, _names) -> bool:
    """True when this agent's own tool policy removes `skill_workshop`."""
    if "skill_workshop" in _names(dig(agent, "tools.deny")):
        return True
    agent_allow = _names(dig(agent, "tools.allow"))
    return bool(agent_allow) and "*" not in agent_allow and "skill_workshop" not in agent_allow


def check_skill_workshop_autonomy(ctx: Context) -> Finding:
    # B-702 gave this check a leg that reasons from the INSTALLED BUILD'S DEFAULT when the
    # keys are absent. On a home with no `openclaw.json` at all, every key is absent, so
    # that leg fired and produced a HIGH FAIL about a config this run never saw -- the
    # fabricated verdict `tests/test_b585_sarif_layer_state.py` exists to forbid.
    #
    # `scoring._config_blind_signal` already settles the principle: present-but-unparseable
    # (B-306) and genuinely absent (B-363) are "the same real-world fact", and both fire
    # CONFIG_BLIND_CAP. `_config_unreadable` covers only the first, so this covers the
    # second rather than inventing a new rule. Structural collector state, never a string
    # match on ctx.errors.
    #
    # Deliberately NOT silence: the 2026.8.1 default is stated in the text, so a reader with
    # no config still learns the fact -- they just are not told it as a verdict about a
    # setup that was never read.
    #
    # And deliberately NOT `engine_degraded=True`, unlike the `_config_unreadable` case just
    # below. That flag means the ENGINE could not do its job; here it did, and there was
    # nothing to read. The grade is capped either way -- `scoring._config_blind_signal`
    # fires CONFIG_BLIND_CAP off `ctx.config_found` (B-363) without any help from a finding.
    # Setting it here instead double-counts, and it moved `_degraded_signal` from (False, 0)
    # to (True, 1) on three of tests/test_b455_degraded_scoring.py's cases, which are about
    # B13 and have nothing to do with this.
    # Both halves are required. `config_found` is COLLECTOR state, so it is False on a
    # hand-built `Context` that was handed a real config dict directly -- reading it alone
    # made 28 tests answer UNKNOWN about configs they had explicitly supplied. And
    # `not ctx.config` alone is not enough either: a home with a literal `{}` on disk was
    # genuinely read, and must keep its verdict.
    if not ctx.config and not getattr(ctx, "config_found", True):
        return _finding(
            "B175",
            UNKNOWN,
            "No openclaw.json was found for this home, so which Skill Workshop settings "
            "are in force cannot be read. On OpenClaw 2026.8.1 and later the defaults are "
            "autonomous.mode=\"auto\" and approvalPolicy=\"auto\" -- the agent authors AND "
            "installs new skill code unattended; on 2026.7.x they are disabled and "
            "review-gated.",
            "Point --home at the OpenClaw home you mean to audit, then re-run. If this IS "
            "the right home and OpenClaw has never written a config here, it is running on "
            "those defaults. (On OpenClaw 2026.10.5 and later only the mode remains, \"auto\" "
            "by default: Skill Workshop proposals and approvalPolicy were removed, so the "
            "agent saves and updates skills with no approval step.)",
        )
    if (f := _config_unreadable("B175", ctx)) is not None:
        return f

    cfg = ctx.config
    # B-700 / B-702: this check's two inputs both changed shape AND default in OpenClaw
    # 2026.8.1, and the second half is the dangerous one.
    #
    # SHAPE. The boolean `skills.workshop.autonomous.enabled` became the enum `.mode`
    # ("off" | "propose" | "auto"). Both are read; the enum wins where present.
    #
    #   "off"      keeps only the suggestion nudge          -> not enabled
    #   "propose"  creates pending proposals                -> enabled
    #   "auto"     APPLIES captured proposals and runs a daily cleanup that "can rewrite
    #              or drop eligible writable skills"        -> enabled
    #
    # DEFAULT. Measured in each build's own runtime bundle (`src/skills/workshop/config.ts`,
    # DEFAULT_CONFIG) - not read off a description, because this is what the verdict rests on:
    #
    #     2026.7.1-2   autonomous {enabled: false}   approvalPolicy "pending"
    #     2026.8.1     autonomous {mode: "auto"}     approvalPolicy "auto"
    #
    # BOTH flipped to the dangerous value, and this check's FAIL condition is exactly their
    # conjunction. So on 2026.8.1 a config with no `skills.workshop` block at all is running
    # unattended authoring AND unattended install - and this check used to answer PASS
    # "autonomous authoring is disabled" about it. That is a positive assertion about a
    # state the runtime is not in.
    #
    # An ABSENT setting therefore means different things on the two builds, which is why the
    # generation has to be consulted for that case and only that case. An EXPLICIT value
    # settles itself: `.mode` does not parse on 2026.7.x and `.enabled` does not parse on
    # 2026.8.1, so the spelling the user wrote already names their build.
    _node = cfg
    for _key in ("skills", "workshop", "autonomous", "mode"):
        _node = _node.get(_key) if isinstance(_node, dict) else None
    workshop_mode = _node
    legacy_enabled = dig(cfg, "skills.workshop.autonomous.enabled")
    approval = dig(cfg, "skills.workshop.approvalPolicy")
    generation = _openclaw_generation(ctx)

    # WHICH SPELLING IS IN EFFECT. The INSTALLED build decides, whenever we can see it: a
    # key belonging to the other generation is rejected by that build's schema, so it is on
    # disk but not in effect, and the build's DEFAULT applies instead.
    #
    # That is not a technicality - it is the sharpest case this check has. A user who set
    # `autonomous.enabled: false` on 2026.7.x and then upgraded has silently LOST that
    # protection: 2026.8.1 does not read the key, and its default is "auto". Reading the
    # stale key as if it still worked would report exactly the safety they no longer have.
    #
    # The spelling only decides when the installed version is undeterminable, where it is
    # the single piece of evidence available: `.mode` does not parse on 2026.7.x and
    # `.enabled` does not parse on 2026.8.1.
    if generation == "unknown":
        if isinstance(workshop_mode, str):
            generation = "modern"
        elif isinstance(legacy_enabled, bool):
            generation = "legacy"

    # `readAutonomousMode(value, fallback)` keeps ONLY the three enum members and falls back
    # otherwise, exactly as `readApprovalPolicy` does. So `mode: "zzz"` resolves to the
    # build default, not to "off" - reading an unrecognised string as "not enabled" was a
    # false negative in the first version of this fix, caught by the type-confusion pass.
    # C-744: 2026.10.5 REMOVED Skill Workshop proposals. The runtime reads only
    # `autonomous.mode`, and only `"off"` stays off: `"auto"`, the retired `"propose"` and any
    # other value all resolve to `"auto"`. There is no approval step to fall back on, and
    # `approvalPolicy` is not read at all (Doctor deletes it). `proposals_gone` is True only
    # when the build (installed first, `meta.lastTouchedVersion` second) is KNOWN to be that
    # generation; `"unknown"` keeps the pre-10.5 reading and wording below.
    proposals_gone = (generation == "modern"
                      and _workshop_proposals_state(ctx) == "retired")
    in_effect_mode = (workshop_mode
                      if generation == "modern"
                      and workshop_mode in (("off", "auto") if proposals_gone
                                            else ("off", "propose", "auto"))
                      else None)
    in_effect_enabled = legacy_enabled if generation == "legacy" else None
    stale_key = None
    if generation == "modern" and isinstance(legacy_enabled, bool):
        stale_key = "skills.workshop.autonomous.enabled"
    elif generation == "legacy" and isinstance(workshop_mode, str):
        stale_key = "skills.workshop.autonomous.mode"

    autonomy_default = False
    # `mode: "propose"` (or a typo) on a proposals-gone build: written, not honoured.
    mapped_mode = (workshop_mode if proposals_gone and isinstance(workshop_mode, str)
                   and workshop_mode not in ("off", "auto") else None)
    if isinstance(in_effect_mode, str):
        enabled = in_effect_mode in ("propose", "auto")
        autonomy_key = "skills.workshop.autonomous.mode"
        autonomy_value = in_effect_mode
    elif isinstance(in_effect_enabled, bool):
        enabled = in_effect_enabled is True
        autonomy_key = "skills.workshop.autonomous.enabled"
        autonomy_value = None
    elif generation == "modern":
        enabled = True                       # DEFAULT_CONFIG.autonomous.mode == "auto"
        autonomy_key = "skills.workshop.autonomous.mode"
        autonomy_value = "auto"
        autonomy_default = True
    else:
        # legacy default is false; on an undeterminable build we assert nothing here and
        # let the `undecidable` branch below speak instead.
        enabled = False
        autonomy_key = ("skills.workshop.autonomous.enabled" if generation == "legacy"
                        else _key_advice(ctx, "skills.workshop.autonomous.enabled",
                                         "skills.workshop.autonomous.mode"))
        autonomy_value = None

    # `readApprovalPolicy(value, fallback)` keeps only "pending"/"auto" and falls back
    # otherwise, so an invalid value resolves to the build's default exactly like an absent
    # one - mirrored here rather than treated as its own state.
    if proposals_gone:
        # No approval gate exists on this build: enabled learning IS unreviewed install.
        is_auto = enabled
        approval_default = False
    elif approval in ("pending", "auto"):
        is_auto = approval == "auto"
        approval_default = False
    else:
        approval_default = True
        is_auto = generation == "modern"     # 8.1 default "auto"; 7.x default "pending"

    # The honest third answer: the config sets NOTHING this check reads, and we cannot see
    # which build's default applies. PASS would assert a state we did not read; FAIL would
    # assert a build we did not identify.
    #
    # NOT gated on _workshop_symlink_knob(ctx) == "retired": that state IMPLIES
    # generation == "modern" (both read installed_dist_version first and
    # meta.lastTouchedVersion second, and 2026.9.3 >= _SCHEMA_MODERN_MIN), so this
    # conjunct's generation == "unknown" already rules retired out. A control on an
    # unreachable branch would be a guard that cannot fail; the invariant is pinned
    # instead, in tests/test_b783_symlink_knob_retired.py.
    undecidable = (
        generation == "unknown"
        and workshop_mode is None
        and legacy_enabled is None
        and approval is None
        and dig(cfg, "skills.workshop.allowSymlinkTargetWrites") is None
    )

    # A key the installed build ignores is worth saying out loud wherever this check
    # speaks, because its whole point is that the user believes it is working.
    stale_note = ("" if stale_key is None else
                  f" NOTE: {stale_key} is present in the config but this OpenClaw build "
                  "does not read it, so its value is NOT in effect \u2014 the build default "
                  "applies instead.")
    if proposals_gone:
        # C-744: the keys 2026.10.5 stopped reading. Said wherever this check speaks, because
        # a leftover `approvalPolicy: "pending"` is exactly the setting a user relied on.
        if approval is not None:
            stale_note += (
                " NOTE: skills.workshop.approvalPolicy is still in the config, but OpenClaw "
                "2026.10.5 removed Skill Workshop proposals and no longer reads it "
                "\u2014 a leftover approvalPolicy of \"pending\" protects nothing; only "
                'skills.workshop.autonomous.mode "off" turns background learning off.')
        if mapped_mode is not None:
            stale_note += (
                f" NOTE: skills.workshop.autonomous.mode={mapped_mode!r} is not a value this "
                "build accepts (\"off\" and \"auto\" only; 2026.10.5 removed \"propose\"), "
                "and it runs as \"auto\".")

    # B-783: OpenClaw 2026.9.3 REMOVED skills.workshop.allowSymlinkTargetWrites from the
    # schema outright (not merely defaulted it off) - vendor hardening, not a widening.
    # dig() reads raw JSON regardless of schema validity, so a line `openclaw doctor
    # --fix` has not yet deleted still arrives here; on a build that retired the key it
    # is never live, and reporting it as an active risk would describe a state the
    # runtime cannot be in. `!= "retired"`, not `== "honoured"`: a build we could not
    # identify keeps the finding rather than losing it.
    symlink_state = _workshop_symlink_knob(ctx)
    symlink_present = dig(cfg, "skills.workshop.allowSymlinkTargetWrites") is True
    symlink_writes = symlink_present and symlink_state != "retired"
    retired_note = ("" if not (symlink_present and symlink_state == "retired") else
                    " NOTE: skills.workshop.allowSymlinkTargetWrites is still on disk, "
                    "but OpenClaw 2026.9.3 removed the setting \u2014 Skill Workshop now "
                    "writes only inside its own directory, so the line grants nothing. "
                    "`openclaw doctor --fix` deletes it.")

    if not (enabled or is_auto or symlink_writes):
        if undecidable:
            # B-702: nothing explicit, and the two builds disagree about what that means.
            # PASS here would assert a state we did not read; FAIL would assert a build we
            # did not identify. Golden Rule #4 - say so, and say what would settle it.
            return _finding(
                "B175",
                UNKNOWN,
                "No Skill Workshop settings are configured, and the installed OpenClaw "
                "version could not be determined \u2014 so which default applies cannot be "
                "read. On 2026.8.1 and later the defaults are autonomous.mode=\"auto\" "
                "and approvalPolicy=\"auto\", i.e. the agent authors AND installs new "
                "skill code unattended; on earlier releases they are off and \"pending\".",
                "Set the values explicitly rather than inheriting them: on OpenClaw "
                "2026.8.1 and later, skills.workshop.autonomous.mode=\"off\" and "
                "skills.workshop.approvalPolicy=\"pending\"; before it, "
                "skills.workshop.autonomous.enabled=false and the same approvalPolicy. "
                "On OpenClaw 2026.10.5 and later approvalPolicy is gone (proposals were "
                'removed): only skills.workshop.autonomous.mode="off" turns learning off.',
            )
        if stale_key is not None and retired_note:
            pass_fix = (f"Remove {stale_key} and set the key this build actually reads; "
                        "`openclaw doctor --fix` also deletes the retired "
                        "skills.workshop.allowSymlinkTargetWrites line.")
        elif stale_key is not None:
            pass_fix = f"Remove {stale_key} and set the key this build actually reads."
        elif retired_note:
            pass_fix = ("Delete the retired skills.workshop.allowSymlinkTargetWrites "
                        "line (`openclaw doctor --fix` removes it). Nothing else to "
                        "change.")
        else:
            pass_fix = "\u2014"
        if retired_note and _doctor_refuses_retired_formats(ctx):
            # C-686: fix only (the note is in `detail`, which a fingerprint hashes).
            pass_fix += f" {_doctor_whole_config_hedge(ctx)}"
        if proposals_gone:
            return _finding(
                "B175",
                PASS,
                'Skill Workshop background learning is off (skills.workshop.autonomous.mode '
                '= "off"), so the agent does not save or update skills on its own.'
                + stale_note + retired_note,
                pass_fix,
            )
        return _finding(
            "B175",
            PASS,
            "Skill Workshop autonomous authoring is disabled and lifecycle actions "
            "(propose/apply/reject/quarantine) require review \u2014 approvalPolicy is not "
            '"auto".' + stale_note + retired_note,
            pass_fix,
        )

    reasons = []
    if enabled and proposals_gone:
        # C-744: one reason, in the build's own terms (no proposals, no approval policy).
        if mapped_mode is not None:
            origin = (f"skills.workshop.autonomous.mode={mapped_mode!r}, which this build "
                      "runs as \"auto\"")
        elif autonomy_default:
            origin = ('skills.workshop.autonomous.mode="auto" \u2014 the OpenClaw default, '
                      "not something set here")
        else:
            origin = 'skills.workshop.autonomous.mode="auto"'
        reasons.append(
            origin + " (the agent saves and updates skills on its own after substantial work "
            "or after using a learned skill; OpenClaw 2026.10.5 removed Skill Workshop "
            "proposals, so there is no approval step \u2014 each change is announced and "
            "can be undone afterwards)")
    elif enabled:
        reasons.append(
            (f"skills.workshop.autonomous.mode={autonomy_value!r}"
             if autonomy_value is not None
             else "skills.workshop.autonomous.enabled=true")
            + (" \u2014 the OpenClaw 2026.8.1 DEFAULT, not something set here"
               if autonomy_default else "")
            + " (agent auto-authors skill proposals from conversation signals with no "
            "user request"
            + (" AND applies them" if autonomy_value == "auto" else "")
            + ")"
        )
    if is_auto and not proposals_gone:
        reasons.append(
            'skills.workshop.approvalPolicy="auto"'
            + (" \u2014 the OpenClaw 2026.8.1 DEFAULT, not something set here"
               if approval_default else "")
            + " (no human confirmation before a skill_workshop proposal is "
            "applied/installed)"
        )
    if symlink_writes:
        reasons.append(
            "skills.workshop.allowSymlinkTargetWrites=true (apply can write through "
            "symlinked workspace skill paths into shared/trusted skill roots)"
        )

    if enabled and is_auto:
        if _skill_workshop_reachable(cfg):
            return _finding(
                "B175",
                FAIL,
                "Skill Workshop can autonomously AUTHOR new executable skill code from "
                "conversation signals AND install it with no human review step: "
                + "; ".join(reasons)
                + "." + stale_note + retired_note,
                (f'Set {autonomy_key} to "off" unless unattended skill learning is '
                 "genuinely intended. OpenClaw 2026.10.5 removed Skill Workshop proposals, "
                 "so there is no approval setting to fall back on (approvalPolicy is no "
                 'longer read): "off" is the only switch, and the mode is "auto" by '
                 "default, so leaving it unset is not the safe choice on this build."
                 if proposals_gone else
                 'Set skills.workshop.approvalPolicy to "pending" so every generated '
                 "proposal needs an explicit `openclaw skills workshop apply` decision "
                 f"before it installs, and set {autonomy_key} to "
                 + ('"off"' if generation == "modern" else "false")
                 + " unless unattended skill authoring is genuinely intended."
                 + (" Both are OpenClaw 2026.8.1 defaults, so leaving them unset is not "
                    "the safe choice on this build." if generation == "modern" else "")
                 + (" (On OpenClaw 2026.10.5 and later approvalPolicy no longer exists: "
                    'set the mode to "off" instead.)')),
                evidence=reasons,
            )
        # B-239: enabled+auto is set, but a separate tool-policy/sandbox control
        # (agents.defaults.sandbox.mode="all", a tools.deny/tools.allow that omits
        # skill_workshop, or tools.profile="minimal"/"messaging") makes the
        # skill_workshop tool itself unreachable - the full pipeline can't actually
        # run today. That is a dead-but-dangerous config, not a live exploit path, so
        # this is a WARN, not a FAIL on a forbidden capability.
        reasons.append(
            "skill_workshop is currently unreachable (sandboxed session, tools.deny, "
            "a strict tools.allow that omits it, or a read-restricted tools.profile) \u2014 "
            "so this pipeline is dormant, not live"
        )
        return _finding(
            "B175",
            WARN,
            "Skill Workshop autonomy is fully configured for unattended authoring + "
            "install, but the skill_workshop tool is not currently reachable: "
            + stale_note + retired_note + "; ".join(reasons)
            + ". One tool-policy edit (removing the deny/allow restriction, dropping "
            "out of sandbox.mode=all, or widening tools.profile) re-arms the full "
            "unattended pipeline.",
            (f'Turn off {autonomy_key} (set it to "off") unless unattended learning is '
             "genuinely intended \u2014 don't rely on tool-policy/sandboxing alone to "
             "contain it, since either can be loosened independently later. OpenClaw "
             "2026.10.5 has no approval setting any more."
             if proposals_gone else
             'Set skills.workshop.approvalPolicy to "pending" (never "auto") and turn off '
             f"{autonomy_key} unless unattended authoring is genuinely intended \u2014 don't "
             "rely on tool-policy/sandboxing alone to contain it, since either can be "
             "loosened independently later."),
            evidence=reasons,
        )

    # B-783: the advice used to name the bare "allowSymlinkTargetWrites" unconditionally
    # - on every partial-gap WARN, including one that never set it - which is the same
    # shape B-700 exists to catch (advice to write a key a build rejects). The full
    # dotted path makes the advice self-identifying; the three states decide whether it
    # is said at all, and whether it is version-qualified.
    if symlink_state == "retired":
        symlink_advice = ""
    elif symlink_state == "honoured":
        symlink_advice = (", and leave skills.workshop.allowSymlinkTargetWrites at its "
                          "default false unless a shared/trusted skill root genuinely "
                          "needs it")
    else:
        symlink_advice = (", and \u2014 on OpenClaw releases before 2026.9.3 \u2014 leave "
                          "skills.workshop.allowSymlinkTargetWrites at its default "
                          "false unless a shared/trusted skill root genuinely needs it "
                          "(2026.9.3 removed the setting; Skill Workshop writes only "
                          "inside its own directory)")
    return _finding(
        "B175",
        WARN,
        "Skill Workshop autonomy posture has a partial gap: " + "; ".join(reasons)
        + "." + stale_note + retired_note,
        'Set skills.workshop.approvalPolicy to "pending" (never "auto"), turn off '
        f"{autonomy_key} unless unattended authoring is intended"
        + symlink_advice + ".",
        evidence=reasons,
    )


def check_skill_symlink_target_writability(ctx: Context) -> Finding:
    """B367 (C-413) - skills.load.allowSymlinkTargets widens where executable skill code
    may load from via a symlink.

    Grounded against the INSTALLED dist (openclaw@2026.9.3): ``skills.load`` is a
    strictObject with ``extraDirs``/``allowSymlinkTargets``/``watch``
    (zod-schema-Q1KXOooO.mjs:1502-1508) - this is the LOAD side, a live, distinct field
    from ``skills.workshop.allowSymlinkTargetWrites`` (the WRITE side B175 already
    covers, and which OpenClaw 2026.9.3 removed from the schema entirely - see B175's
    own B-783 note). ``allowSymlinkTargets`` is genuinely consumed:
    ``resolveAllowedSkillSymlinkTargetRealPaths`` (symlink-targets-*.mjs) resolves each
    entry to a real path, and ``findContainingAllowedSkillSymlinkTarget`` lets a skill
    directory that is a symlink resolving OUTSIDE its normal source root load anyway,
    as long as the symlink's real target sits inside one of these roots.

    The classifier is NOT "is this path a well-known broad root" (``/``, ``/tmp``,
    ``~``) - that shape was tried for the analogous B186 (bundled-root-override) check
    and explicitly RETRACTED there (see checks/_host.py's B186 comment block, point 3):
    a 0700 directory under ``/tmp`` is as private as one in the user's home, so keying a
    verdict on the path STRING rather than on an actual privilege is unsound, and the
    task that filed C-413 proposed exactly that retracted shape ("FAIL if any entry is a
    broad/writable/non-narrow root"). This check reuses the discriminator B186 replaced
    it with instead: ``_shared._dir_replaceable_by_others`` - sticky-bit-aware,
    singleton-group-aware, POSIX-only - the same helper, so the two checks agree on what
    "someone else could plant code here" means.

    FAIL    - at least one configured target directory exists locally and is
              group/world-writable by another real account (mirrors B186's FAIL bar
              exactly).
    WARN    - allowSymlinkTargets is a non-empty list, but no entry triggers FAIL -
              disclosure only: the symlink-resolution trust boundary is genuinely
              widened beyond the skill source root, which is legitimate for a
              source-checkout/monorepo developer (same framing as B186's own WARN).
              Includes an entry this audit could not resolve locally (a path that does
              not exist on THIS machine, e.g. auditing someone else's exported config,
              or a bare RELATIVE entry - the real resolveHomeRelativePath resolves a
              non-``~`` entry via ``path.resolve()`` against the OpenClaw process's own
              cwd at agent start, a value this offline audit has no way to know; guessing
              a base and statting whatever that guess resolves to would risk a fabricated
              verdict against an unrelated real directory, so a relative entry is treated
              exactly like an unresolvable one rather than resolved against any guessed
              root) - Golden Rule #4 forbids asserting it is safe just because it could
              not be read.
    PASS    - absent or an empty list.
    UNKNOWN - unread config, or the value present but not a list of strings (the schema
              is a ``.strict()`` object; a malformed shape means the config does not
              load as written).
    """
    unreadable = _config_unreadable("B367", ctx)
    if unreadable is not None:
        return unreadable
    # B-661: `_config_unreadable` only covers "present but unparseable" - on a host
    # with no openclaw.json at all, config_parse_error is False and ctx.config is
    # `{}`, so the coercion below would silently treat an UNREAD config the same as
    # one that explicitly leaves allowSymlinkTargets unset and fall through to a
    # PASS about a config nobody read.
    if (not isinstance(ctx.config, dict) or not ctx.config) and not ctx.config_found:
        return _finding(
            "B367", UNKNOWN,
            "No config was read, so whether skills.load.allowSymlinkTargets widens "
            "symlink resolution for skill code could not be determined.",
            "Run the audit on the host where ~/.openclaw lives.",
            not_applicable=_surface_absent(ctx, LIMIT_DOMAIN_CONFIG),
        )
    cfg = ctx.config
    targets = dig(cfg, "skills.load.allowSymlinkTargets")
    if targets is None:
        return _finding(
            "B367", PASS,
            "skills.load.allowSymlinkTargets is not configured \u2014 skill directories that "
            "are symlinks may only resolve inside their normal configured source root.",
            "Nothing to do.",
        )
    if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
        return _finding(
            "B367", UNKNOWN,
            "skills.load.allowSymlinkTargets is present but is not a list of strings, "
            "so which extra symlink-resolution roots (if any) are trusted cannot be "
            "determined. OpenClaw declares skills.load as a strict schema and rejects "
            "the whole config at load time when the shape is wrong.",
            "Set skills.load.allowSymlinkTargets to a list of path strings, or remove "
            "it entirely, then re-run the audit.",
            evidence=[f"skills.load.allowSymlinkTargets={targets!r}"],
        )
    if not targets:
        return _finding(
            "B367", PASS,
            "skills.load.allowSymlinkTargets is an empty list \u2014 no extra symlink-"
            "resolution roots are trusted.",
            "Nothing to do.",
        )

    from ..collector import _expand_user_path  # noqa: PLC0415

    fails: list[str] = []
    warns: list[str] = []
    for raw in targets:
        # _expand_user_path mirrors resolveUserPath -> resolveHomeRelativePath exactly
        # (collector.py, itself grounded against paths-BMBAvkNf.js:68-73): a leading ~
        # expands against ctx.home (the EFFECTIVE OpenClaw home, which OPENCLAW_HOME may
        # itself have moved - never the audit process's own OS home), and a bare
        # relative entry is left AS-IS rather than resolved against any guessed base.
        p = _expand_user_path(raw, ctx.home)
        if not p.is_absolute():
            # The real runtime resolves a relative entry via path.resolve(trimmed) -
            # i.e. against the OpenClaw process's own cwd AT AGENT START, not this
            # audit's cwd, ctx.home, or any other value this offline read can know.
            # Golden Rule #4: do not guess a base and stat whatever that guess happens
            # to resolve to - a wrong guess could land on an unrelated real directory
            # and manufacture a false FAIL/PASS. Treated like "could not be resolved".
            warns.append(
                f"skills.load.allowSymlinkTargets entry {raw!r} is a relative path \u2014 "
                "it resolves against the OpenClaw process's own working directory at "
                "agent start, which this audit cannot know, so its permissions cannot "
                "be verified from here"
            )
            continue
        why = _shared._dir_replaceable_by_others(p)
        if why is not None:
            fails.append(
                f"skills.load.allowSymlinkTargets entry {raw!r} is {why} \u2014 another "
                "local account could plant a symlink target there for the agent to "
                "load as skill code"
            )
        elif not pathprobe.exists(p):
            warns.append(
                f"skills.load.allowSymlinkTargets entry {raw!r} could not be resolved "
                "on this machine \u2014 its permissions cannot be verified from here"
            )
        else:
            warns.append(
                f"skills.load.allowSymlinkTargets trusts {raw!r} as an extra "
                "symlink-resolution root outside the normal skill source root"
            )

    if fails:
        return _finding(
            "B367", FAIL, "; ".join(fails),
            "Remove the writable-by-others target from skills.load.allowSymlinkTargets, "
            "or lock down its permissions (chmod g-w,o-w) so only the agent's own "
            "account can write there \u2014 a symlink resolving into a writable root lets "
            "another local account substitute the skill code the agent runs.",
            evidence=fails + warns,
        )
    return _finding(
        "B367", WARN, "; ".join(warns),
        "This is a real widening of where skill code may load from via a symlink \u2014 "
        "legitimate for a source-checkout/monorepo developer. Keep every trusted root "
        "locked to the agent's own account.",
        evidence=warns,
    )


def check_skill_load_hot_reload(ctx: Context) -> Finding:
    """B368 (C-413) - skills.load.watch hot-reloads skill definitions with no restart.

    Grounded against the INSTALLED dist (openclaw@2026.9.3): ``skills.load.watch`` is a
    plain boolean (zod-schema-Q1KXOooO.mjs:1507), a sibling of ``allowSymlinkTargets``
    checked by B367 above. When true, a planted or mutated skill file is loaded and run
    live - it defeats the restart boundary B158 (extraDirs inventory) and B21/B22
    (install-time review) implicitly assume, but only where there is somewhere for a
    planted file to land: ``skills.load.extraDirs`` names any root outside the normal
    managed install tree.

    WARN    - watch is true AND at least one extraDir is configured - a live-reloadable
              root exists outside the managed skill tree.
    PASS    - watch is false/absent, OR watch is true but no extraDirs are configured
              (hot-reload has nothing unusual to pick up from).
    UNKNOWN - unread config, or watch present but not a boolean.
    """
    unreadable = _config_unreadable("B368", ctx)
    if unreadable is not None:
        return unreadable
    # B-661: `_config_unreadable` only covers "present but unparseable" - on a host
    # with no openclaw.json at all, config_parse_error is False and ctx.config is
    # `{}`, so the coercion below would silently treat an UNREAD config the same as
    # one that explicitly sets watch=false and fall through to a PASS about a config
    # nobody read.
    if (not isinstance(ctx.config, dict) or not ctx.config) and not ctx.config_found:
        return _finding(
            "B368", UNKNOWN,
            "No config was read, so whether skills.load.watch hot-reloads skill "
            "definitions could not be determined.",
            "Run the audit on the host where ~/.openclaw lives.",
            not_applicable=_surface_absent(ctx, LIMIT_DOMAIN_CONFIG),
        )
    cfg = ctx.config
    watch = dig(cfg, "skills.load.watch")
    if watch is not None and not isinstance(watch, bool):
        return _finding(
            "B368", UNKNOWN,
            "skills.load.watch is present but is not a boolean, so whether skill "
            "definitions hot-reload cannot be determined. OpenClaw declares skills.load "
            "as a strict schema and rejects the whole config at load time when the "
            "shape is wrong.",
            "Set skills.load.watch to true or false, or remove it entirely, then "
            "re-run the audit.",
            evidence=[f"skills.load.watch={watch!r}"],
        )
    if watch is not True:
        return _finding(
            "B368", PASS,
            "skills.load.watch is not enabled \u2014 skill definitions only reload on a "
            "gateway restart.",
            "Nothing to do.",
        )
    extra_dirs = dig(cfg, "skills.load.extraDirs")
    if not isinstance(extra_dirs, list) or not extra_dirs:
        return _finding(
            "B368", PASS,
            "skills.load.watch is enabled, but no skills.load.extraDirs are configured "
            "\u2014 there is no root outside the managed skill tree for hot-reload to pick "
            "up a planted or mutated file from.",
            "Nothing to do.",
        )
    return _finding(
        "B368", WARN,
        f"skills.load.watch is enabled with {len(extra_dirs)} skills.load.extraDirs "
        "root(s) configured \u2014 a planted or mutated skill file in one of those roots is "
        "loaded and run live, with no gateway restart to interrupt it.",
        "If skills.load.watch is only needed for local development, disable it in any "
        "environment where skills.load.extraDirs points at a root you do not fully "
        "control.",
        evidence=[str(d) for d in extra_dirs[:8]],
    )


# B-727: appended when a sampled session file exceeded the 1 MB scan budget. Wording is
# deliberately narrower than B77's: this check already says "sampled", so the note names
# the extra bound rather than retracting the verdict.
_B79_WINDOW_NOTE = (
    " Some session files exceeded the scan budget, so only their most recent 1 MB was read."
)


def check_session_approval_policy(ctx: Context) -> Finding:

    no_sessions = _finding(
        "B79",
        UNKNOWN,
        "no Codex session logs found \u2014 cannot determine approval policy.",
        "Run sensitive sessions with a human approval gate (approval_policy other than "
        '"never"), or confirm this agent is intended to run fully autonomous.',
    )
    # Evaluate EACH agent independently (N=5 most-recent files per agent).
    # Worst-case posture wins: a single fully-auto-approving agent triggers WARN
    # regardless of how safe other agents are - safe agents cannot dilute a dangerous one.
    # C-727: an unreadable agents/<id> tree is noted and skipped, never a crash.
    unreadable: list[str] = []
    not_understood: list[tuple[str, str]] = []  # C-731: (home-relative path, why)
    agent_dirs = _shared._agent_dirs_noting(ctx.home, unreadable)

    any_sessions = False  # at least one .jsonl file found anywhere
    any_turns = False  # at least one turn_context event parsed

    # Worst-agent tracking (the most dangerous individual agent posture).
    worst_agent: str | None = None
    worst_total = 0
    worst_never = 0
    worst_files = 0

    # Grand totals used only for the PASS finding message.
    grand_total = 0
    grand_never = 0
    # B-727: `_read_jsonl_tail` is bounded at 1 MB and this loop used to discard the flag
    # it returns. Unlike B77 - whose PASS said "all N recorded config write(s)" and was
    # therefore false on an over-cap file - every verdict below already scopes itself to
    # what it read ("sampled", three times), so truncation costs PRECISION here, not
    # truth. The flag is captured and disclosed rather than left on the floor.
    #
    # Deliberately NOT a verdict change. Turning a truncated read into UNKNOWN would be a
    # real behavioural change to a check that samples by design (last 5 session files by
    # mtime), and it can hide a WARN: if the tail window happens to hold gated turns while
    # the unread head was all approval=never, `a_never == a_total` fails and the finding
    # does not fire. That is a genuine gap, it is the same class as the existing 5-file
    # sampling bound, and it needs its own C-135 rather than riding along with a wording
    # fix. Filed with B-727.
    any_truncated = False
    any_partial = False  # C-680: a line nested past the shallow bound was read in part

    for agent_dir in agent_dirs:
        sessions_dir = agent_dir / "agent" / "codex-home" / "sessions"
        if not _shared._probe_noting(pathprobe.is_dir, sessions_dir, ctx.home, unreadable):
            continue
        # C-727: opt in to the unreadable-entry channel (a re-raise would crash this check).
        walk_gaps: list = []
        try:
            agent_files = [p for p in walk_dir_safely(sessions_dir, unreadable_dirs=walk_gaps)
                           if p.name.endswith(".jsonl")]
        except OSError:
            unreadable.append(_detail_path(sessions_dir, ctx.home))
            continue
        unreadable.extend(_detail_path(Path(g[0]), ctx.home) for g in walk_gaps)
        if not agent_files:
            continue
        any_sessions = True
        # B-109: pick the genuinely most-recent sessions by mtime, not by filename
        # (session filenames are not guaranteed lexicographically time-monotonic).
        recent = sorted(agent_files, key=_safe_mtime)[-5:]

        a_total = 0
        a_never = 0
        for fp in recent:
            # C-731: lstat before any open - a named pipe here would block the read, a
            # device or link is not a session log. Present but not read is never "clean".
            kind = _shared._probe_kind(fp, ctx.home, unreadable)
            if kind not in ("absent", "file"):
                not_understood.append(
                    (_detail_path(fp, ctx.home), _shared._NOT_UNDERSTOOD_REASONS[kind]))
                continue
            if kind == "absent":
                continue
            try:
                raw, fp_truncated = _read_jsonl_tail(fp)
            except OSError:
                unreadable.append(_detail_path(fp, ctx.home))  # C-727: not a clean skip
                continue
            any_truncated = any_truncated or fp_truncated
            for ln in raw.splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    rec, line_elided = _loads_shallow(ln)
                except ValueError:
                    continue
                any_partial = any_partial or bool(line_elided)
                if not isinstance(rec, dict) or rec.get("type") != "turn_context":
                    continue
                payload = rec.get("payload")
                if not isinstance(payload, dict):
                    continue
                a_total += 1
                any_turns = True
                if payload.get("approval_policy") == "never":
                    a_never += 1

        grand_total += a_total
        grand_never += a_never

        # Record this agent if it is fully auto-approving (all recent turns = never).
        # Keep the agent with the highest never count as the representative worst case.
        if a_total > 0 and a_never == a_total:
            if worst_agent is None or a_never > worst_never:
                worst_agent = agent_dir.name
                worst_total = a_total
                worst_never = a_never
                worst_files = len(recent)

    # C-727: part of the session-log tree could not be read. A WARN found in what WAS read
    # stands (worst_agent); anything else cannot be reported as clean or as "no sessions".
    if (unreadable or not_understood) and worst_agent is None:
        return _shared._not_understood_finding(
            "B79", "the Codex session logs", not_understood, unreadable)

    if not any_sessions:
        return no_sessions

    if not any_turns:
        return _finding(
            "B79",
            UNKNOWN,
            "Codex session logs found but no turn_context events recorded \u2014 cannot "
            "determine approval policy.",
            "Confirm whether recent sessions ran with a human approval gate.",
        )

    if worst_agent is not None:
        return _finding(
            "B79",
            WARN,
            f"all {worst_total} recent Codex turn(s) sampled (across {worst_files} session "
            f'file(s)) for agent "{worst_agent}" ran with approval_policy="never" \u2014 '
            "human approval was never required." + (_B79_WINDOW_NOTE if any_truncated else ""),
            "If this agent performs sensitive or destructive actions, run at least some "
            'sessions with a human approval gate (approval_policy other than "never"). '
            "Fully unattended approval=never removes the human checkpoint before tool execution.",
            evidence=[
                f"agent: {worst_agent}",
                f"turns sampled: {worst_total}",
                f"approval_policy=never: {worst_never}",
                f"session files sampled: {worst_files}",
            ],
        )
    if any_partial:
        return _finding(
            "B79",
            UNKNOWN,
            "recent Codex sessions sampled include human-approval gates in the part of "
            "each log line that was read, but at least one log line was nested too deep "
            "to be read in full.",
            _C680_PARTIAL_FIX.replace("file", "log line"),
        )
    return _finding(
        "B79",
        PASS,
        f"recent Codex sessions include human-approval gates "
        f"({grand_never}/{grand_total} sampled turns were approval=never)."
        + (_B79_WINDOW_NOTE if any_truncated else ""),
        "Keep requiring human approval for sensitive actions; avoid defaulting all sessions "
        'to approval_policy="never".',
    )


# ---------- B136: Codex CLI project trust_level="trusted" (codex-home/config.toml) ----------
# Real shape (docs/research/openclaw-schema-recon.md §14.6, live install):
#   [projects."<absolute-workspace-path>"]
#   trust_level = "trusted"
# trust_level="trusted" disables Codex's own approval/sandbox gating for everything run
# under that project path. Same on-disk neighborhood as B79's codex-home/sessions read
# (agents/<id>/agent/codex-home/), different sub-path (config.toml, not sessions/).
#
# No TOML library is used anywhere else in this codebase (stdlib-only; `tomllib` exists only
# from 3.11 and a verdict must not depend on the interpreter), so this is a line scan, not a
# parser. C-731: it used to know exactly one spelling - `[projects."<path>"]` followed by a
# bare `trust_level = "trusted"` line - and answered PASS for every other VALID way to write
# the same thing: a trailing comment, a single-quoted value or key, a dotted key
# (`projects."/p".trust_level = "trusted"`), an inline table. It now reads those, and a
# `trust_level` it still cannot read (a multi-line string, an escape that spells the key or
# the value) is counted so the caller answers UNKNOWN instead of PASS.
_TOML_QUOTED = r'"(?:[^"\\]|\\.)*"|\'[^\']*\''
_TOML_PROJECT_SECTION_RE = re.compile(
    r'^\[\s*projects\s*\.\s*(?P<path>' + _TOML_QUOTED + r'|[A-Za-z0-9_-]+)\s*\]$')
_TOML_TRUST_ASSIGN_RE = re.compile(
    r'(?<![A-Za-z0-9_-])(?:trust_level|"trust_level"|\'trust_level\')\s*=\s*'
    r'(?P<val>' + _TOML_QUOTED + r')')
# the quoted key a dotted or inline `trust_level` belongs to: `"/p".` or `"/p" = {`
_TOML_KEY_BEFORE_RE = re.compile(r'(?P<key>' + _TOML_QUOTED + r')\s*(?:\.\s*|=\s*\{[^{}"\']*)$')
# an unescaped \uXXXX / \UXXXXXXXX (an even number of backslashes before it is an escaped
# backslash, as in a Windows path "C:\\Users")
_TOML_UNICODE_ESCAPE_RE = re.compile(
    r'(?<!\\)((?:\\\\)*)\\(?:u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8}))')


def _toml_strip_comment(line: str) -> str:
    """*line* without a trailing `# comment` (a "#" inside a quoted string is not one)."""
    quote = ""
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if quote == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = ""
        elif quote == "'":
            if ch == "'":
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "#":
            return line[:i]
        i += 1
    return line


def _toml_spells(line: str) -> str:
    """*line* with its unicode escapes decoded, for the one question "does this line spell
    `trust_level` or `projects` through an escape?"."""
    def _decode(m):
        try:
            return m.group(1) + chr(int(m.group(2) or m.group(3), 16))
        except (ValueError, OverflowError):
            return m.group(0)
    return _TOML_UNICODE_ESCAPE_RE.sub(_decode, line)


def _codex_trust_scan(text: str) -> "tuple[list, int]":
    """``(trusted, unread)`` for codex-home config.toml text.

    *trusted*: one entry per `trust_level = "trusted"` found - the project path as written
    (quotes stripped), or None when the setting is there but its project path was not read.
    *unread*: lines that set or mention `trust_level` in a form this scan does not read.
    """
    trusted: list = []
    unread = 0
    section: "str | None" = None        # the project path of the [projects."..."] we are in
    in_projects = False                 # inside a bare [projects] table
    for raw_line in text.splitlines():
        line = _toml_strip_comment(raw_line).strip()
        if not line:
            continue
        m = _TOML_PROJECT_SECTION_RE.match(line)
        if m:
            section = m.group("path").strip("\"'")
            in_projects = False
            continue
        if line.startswith("[") and line.endswith("]"):
            # Any other table header ([projects] alone, an unrelated table) ends the section.
            section = None
            in_projects = line.strip("[] \t") == "projects"
            continue
        assigns = list(_TOML_TRUST_ASSIGN_RE.finditer(line))
        if not assigns:
            if "trust_level" in line or (section is not None and "=" in line and "trust" in line):
                unread += 1             # a multi-line string, an unquoted value, ...
            elif _toml_spells(line) != line and (
                    "trust_level" in _toml_spells(line) or "projects" in _toml_spells(line)):
                unread += 1             # an escape that spells the key or the table
            continue
        for a in assigns:
            val = a.group("val")
            if line[a.end():a.end() + 1] in ("'", '"') and line[a.end():a.end() + 1]:
                unread += 1             # a multi-line string (three quotes): not read
                continue
            if val.startswith('"') and "\\" in val:
                unread += 1             # an escaped value: not interpreted, not guessed
                continue
            if val[1:-1] != "trusted":
                continue
            whole_line = a.start() == 0 and a.end() == len(line)
            if whole_line:
                if section is None:
                    continue            # a top-level `trust_level`: not a project's
                trusted.append(section)
                section = None          # one trust_level line per section is all we track
                continue
            if not in_projects and "projects" not in line[:a.start()]:
                continue                # a dotted / inline `trust_level` of some other table
            before = _TOML_KEY_BEFORE_RE.search(line[:a.start()])
            trusted.append(before.group("key").strip("\"'") if before else None)
    return trusted, unread


def _codex_trusted_projects(text: str) -> list[str]:
    """The project paths codex-home config.toml text marks trusted (see `_codex_trust_scan`);
    a setting whose path was not read is listed as an empty string."""
    return [p or "" for p in _codex_trust_scan(text)[0]]


def check_codex_project_trust(ctx: Context) -> Finding:
    """B136 - Codex CLI project trust_level="trusted" (codex-home/config.toml).

    PASS    - codex-home/config.toml exists but no [projects."..."] section sets
              trust_level="trusted".
    WARN    - at least one project path has trust_level="trusted", which disables
              Codex's own approval/sandbox gating for everything run under that path.
    UNKNOWN - no agents/<id>/agent/codex-home/config.toml found anywhere (Codex CLI
              is not in use).
    """
    # C-727: an unreadable agents/<id> tree is noted and skipped, never a crash.
    unreadable: list[str] = []
    agent_dirs = _shared._agent_dirs_noting(ctx.home, unreadable)

    any_config = False
    trusted_ev: list[str] = []
    not_understood: list[tuple[str, str]] = []  # C-731: (home-relative path, why)

    for agent_dir in agent_dirs:
        config_path = agent_dir / "agent" / "codex-home" / "config.toml"
        shown_path = _detail_path(config_path, ctx.home)
        kind = _shared._probe_kind(config_path, ctx.home, unreadable, resolve=True)
        if kind == "absent":
            continue
        if kind != "file":
            # C-731: a link / directory / pipe is present but not read - never "no trust set".
            not_understood.append((shown_path, _shared._NOT_UNDERSTOOD_REASONS[kind]))
            continue
        any_config = True
        try:
            raw = _shared._read_regular_bytes(config_path)
        except OSError as exc:
            reason = _shared._read_failure_reason(exc)
            if reason:
                not_understood.append((shown_path, reason))
            else:
                unreadable.append(shown_path)  # C-727: not a clean skip
            continue
        text = _shared._toml_text(raw)
        if text is None:
            # C-731: not text at all (not UTF-8, or NUL bytes: UTF-16, a binary file). A
            # trusted project the line scan still finds in a lenient decode stands as a WARN;
            # nothing else may be called clean.
            not_understood.append((shown_path, "is not a text file"))
            text = raw.decode("utf-8", errors="replace")
        trusted_paths, unread_lines = _codex_trust_scan(text)
        for project_path in trusted_paths:
            if project_path is None:
                # C-731: set through a dotted key / inline table whose key was not read.
                trusted_ev.append(
                    f"agent {agent_dir.name}: a project whose path this audit did not read")
                continue
            # B-757: the codex-home config stores the project's absolute path;
            # collapse the OS account home before it reaches rendered evidence.
            trusted_ev.append(
                f"agent {agent_dir.name}: project "
                f"{_shared._username_safe_path(project_path)!r}"
            )
        if unread_lines and not trusted_paths:
            # C-731: a trust_level the scan could not read is not "no project is trusted".
            not_understood.append(
                (shown_path, "sets trust_level in a form this audit does not read"))

    # C-727: a trusted project found in a readable config still WARNs; otherwise an
    # unreadable codex-home cannot be reported as clean or as "Codex not in use".
    if (unreadable or not_understood) and not trusted_ev:
        return _shared._not_understood_finding(
            "B136", "the Codex project trust settings", not_understood, unreadable)

    if not any_config:
        return _finding(
            "B136",
            UNKNOWN,
            "no codex-home/config.toml found \u2014 Codex CLI does not appear to be in use.",
            "No action needed unless Codex CLI is adopted later.",
        )

    if trusted_ev:
        detail = "; ".join(trusted_ev[:6]) + (
            f" (+{len(trusted_ev) - 6} more)" if len(trusted_ev) > 6 else ""
        )
        return _finding(
            "B136",
            WARN,
            f"Codex CLI project trust is set to \"trusted\" for: {detail} \u2014 this disables "
            "Codex's own approval/sandbox gating for everything run under that project path.",
            "Only mark a project trusted if you fully trust everything that can run there; "
            'prefer the default (non-"trusted") level so Codex keeps its own approval/'
            "sandbox gate active.",
            evidence=trusted_ev[:6],
        )

    return _finding(
        "B136",
        PASS,
        "codex-home/config.toml found; no project has trust_level=\"trusted\".",
        "Keep project trust unset/default so Codex's own approval/sandbox gating stays active.",
    )


# ---------- B138: dangling high-scope pending device pairing (devices/pending.json) ----------
# Real shape (docs/research/openclaw-schema-recon.md §14.4): a dict keyed by request UUID;
# each entry: requestId, deviceId, publicKey, platform, clientId, clientMode, role, roles,
# scopes, silent, isRepair, ts. A request with isRepair=true and a high-privilege scope
# (operator.admin / operator.write) is awaiting human approval - if approved, it grants
# admin/write control-plane access.
_HIGH_SCOPE_NAMES = frozenset({"operator.admin", "operator.write"})


_C680_PARTIAL_FIX = (
    f"Part of the file is nested deeper than {_SHALLOW_JSON_DEPTH} levels and was not read, so "
    "this result covers only the part that was read. Review the file manually."
)


def _c680_unread_as_null(value):
    """*value* with every unread-subtree marker replaced by None (iterative; <= 64 levels)."""
    todo = [value]
    while todo:
        node = todo.pop()
        items = enumerate(node) if isinstance(node, list) else (
            list(node.items()) if isinstance(node, dict) else ())
        for key, child in items:
            if child is _ELIDED:
                node[key] = None
            elif isinstance(child, (list, dict)):
                todo.append(child)
    return value


def _c680_has_elided(value) -> bool:
    """Does *value* hold the unread-subtree marker anywhere (iterative; <= 64 levels deep)?"""
    todo = [value]
    while todo:
        node = todo.pop()
        if node is _ELIDED:
            return True
        if isinstance(node, list):
            todo.extend(node)
        elif isinstance(node, dict):
            todo.extend(node.values())
    return False


def _c680_text(value, default="unknown"):
    """*value*, or *default* when it is, or holds, the unread-subtree marker (never str() it)."""
    return default if _c680_has_elided(value) else value


def _b138_judge_legacy_file(pending_path: Path) -> Finding:
    """B138's judgement of ``devices/pending.json`` alone (the file is known to exist).

    Wording of every outcome is unchanged since before C-685 (a fingerprint hashes it).
    """
    try:
        data, elided = _loads_shallow(pending_path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return _finding(
            "B138",
            UNKNOWN,
            "devices/pending.json present but unreadable \u2014 cannot evaluate pending "
            "device pairing requests.",
            "Ensure devices/pending.json is owner-readable, or review it manually.",
        )
    except ValueError:
        return _finding(
            "B138",
            UNKNOWN,
            "devices/pending.json present but not valid JSON \u2014 cannot evaluate pending "
            "device pairing requests.",
            "Review devices/pending.json manually for pending pairing requests.",
        )

    if not isinstance(data, dict):
        return _finding(
            "B138",
            UNKNOWN,
            "devices/pending.json present but not in the expected format \u2014 cannot "
            "evaluate pending device pairing requests.",
            "Review devices/pending.json manually for pending pairing requests.",
        )

    high_scope_ev: list[str] = []
    for entry in data.values():
        if not isinstance(entry, dict):
            continue
        scopes = entry.get("scopes")
        if not isinstance(scopes, (list, tuple)):
            continue
        if not any(s in _HIGH_SCOPE_NAMES for s in scopes if isinstance(s, str)):
            continue
        device_id = _c680_text(entry.get("deviceId", "unknown"))
        platform = _c680_text(entry.get("platform", "unknown"))
        is_repair = bool(_c680_text(entry.get("isRepair", False), False))
        high_scope_ev.append(
            f"deviceId={device_id} platform={platform} isRepair={is_repair}"
        )

    if not data:
        return _finding(
            "B138",
            PASS,
            "devices/pending.json found but empty \u2014 no pending device pairing requests.",
            "No action needed.",
        )

    if high_scope_ev:
        detail = "; ".join(high_scope_ev[:6]) + (
            f" (+{len(high_scope_ev) - 6} more)" if len(high_scope_ev) > 6 else ""
        )
        return _finding(
            "B138",
            WARN,
            f"pending device pairing request(s) awaiting your approval request a "
            f"high-privilege scope (operator.admin/operator.write): {detail}.",
            "Review each pending pairing request before approving it. Only approve "
            "admin/write scope for a device you recognize and expect; reject/ignore "
            "unrecognized requests.",
            evidence=high_scope_ev[:6],
        )

    if elided:
        return _finding(
            "B138",
            UNKNOWN,
            f"{len(data)} pending device pairing request(s) found; none of the part of "
            "devices/pending.json that was read requests a high-privilege scope, but part "
            "of it was not read.",
            _C680_PARTIAL_FIX,
        )

    return _finding(
        "B138",
        PASS,
        f"{len(data)} pending device pairing request(s) found; none request a "
        "high-privilege scope (operator.admin/operator.write).",
        "Continue reviewing pending pairing requests before approving them.",
    )


_B138_FILE = "devices/pending.json"
_B138_TABLE = "device_pairing_pending (state/openclaw.sqlite)"
_B138_REVIEW_FIX = (
    "Review each pending pairing request before approving it. Only approve "
    "admin/write scope for a device you recognize and expect; reject/ignore "
    "unrecognized requests."
)


def _b138_judge_pending_table(ctx: Context):
    """B138's judgement of the ``device_pairing_pending`` table alone (C-685).

    Returns ``(finding, items)``: *items* are the clock-free WARN lines (what a fingerprint
    may hash); the finding's ``evidence`` additionally carries each request's age.
    """
    import time as _time

    from ..logsafe import redact as _redact  # noqa: PLC0415

    if ctx.pending_pairings_sqlite_not_regular:
        return _finding(
            "B138",
            UNKNOWN,
            f"{ctx.pending_pairings_sqlite_not_regular}, so the pending pairing store was not "
            "read \u2014 cannot evaluate pending device pairing requests.",
            "A relocated or replaced state database is not followed. Review the pending "
            "pairing requests with `openclaw devices list`, or point the audit at the real "
            "OpenClaw home.",
        ), []
    if ctx.pending_pairings_sqlite_parse_error:
        if not ctx.pending_pairings_sqlite_state_db:
            why = (
                "the state directory listing was cut short before openclaw.sqlite was "
                "reached, so " + _B138_TABLE + " was not read"
            )
        else:
            why = _B138_TABLE + " is present but could not be reliably read"
        return _finding(
            "B138",
            UNKNOWN,
            f"{why} \u2014 cannot evaluate pending device pairing requests.",
            "Review the pending pairing requests manually with `openclaw devices list`, "
            "or re-run once the state database is not locked.",
        ), []

    now_ms = _time.time() * 1000.0
    data = ctx.pending_pairings_sqlite
    items: list[str] = []
    evidence: list[str] = []
    unread: list[str] = []
    for key, entry in data.items():
        if not isinstance(entry, dict):
            continue
        scopes = entry.get("scopes")
        if isinstance(scopes, (list, tuple)) and any(
            s in _HIGH_SCOPE_NAMES for s in scopes if isinstance(s, str)
        ):
            base = _redact(
                f"requestId={entry.get('requestId') or key} "
                f"deviceId={entry.get('deviceId') or 'unknown'} "
                f"platform={entry.get('platform') or 'unknown'} "
                f"isRepair={bool(entry.get('isRepair'))}"
            )
            ts = entry.get("ts")
            age = (
                f" requestAgeDays={max(0.0, (now_ms - ts) / 86_400_000.0):.1f}"
                if isinstance(ts, (int, float)) and ts > 0 else ""
            )
            items.append(base)
            evidence.append(base + age)
        elif entry.get("scopesUnparsed"):
            unread.append(_redact(str(entry.get("requestId") or key)))

    dropped = ctx.pending_pairings_sqlite_dropped
    gaps = []
    if unread:
        gaps.append(
            f"{len(unread)} request(s) have a scopes value that could not be read "
            f"(not a JSON list, not valid JSON, or nested deeper than {_MAX_JSON_NESTING} levels)"
        )
    if dropped:
        gaps.append(f"at least {dropped} row(s) were not read (past the collector's size/row cap)")
    gap_fix = (
        " Not evaluated: " + "; ".join(gaps) + ". Review them with `openclaw devices list`."
        if gaps else ""
    )

    if items:
        detail = "; ".join(items[:6]) + (f" (+{len(items) - 6} more)" if len(items) > 6 else "")
        return _finding(
            "B138",
            WARN,
            f"pending device pairing request(s) in {_B138_TABLE} awaiting your approval "
            f"request a high-privilege scope (operator.admin/operator.write): {detail}.",
            _B138_REVIEW_FIX + gap_fix,
            evidence=evidence[:6],
        ), items
    if gaps:
        return _finding(
            "B138",
            UNKNOWN,
            f"{len(data)} pending device pairing request(s) read from {_B138_TABLE}; none of "
            "them requests a high-privilege scope, but part of the table was not read "
            "\u2014 a clean bill of health cannot be given.",
            gap_fix.strip(),
        ), []
    if not data:
        return _finding(
            "B138",
            PASS,
            f"{_B138_TABLE} found with no pending device pairing requests.",
            "No action needed.",
        ), []
    return _finding(
        "B138",
        PASS,
        f"{len(data)} pending device pairing request(s) found in {_B138_TABLE}; none request "
        "a high-privilege scope (operator.admin/operator.write).",
        "Continue reviewing pending pairing requests before approving them.",
    ), []


def _b138_merge(legacy: Finding, table: Finding, table_items: list) -> Finding:
    """One B138 verdict from BOTH containers (the legacy file and the table).

    A WARN in either stands. The legacy file's own wording is kept whenever the file alone
    decides the verdict (a fingerprint hashes ``detail``, so a legacy finding must not change
    just because a table also exists); the table's part is appended after it, never before.
    """
    gap = lambda label, f: f" Not fully read: {label}: {f.detail}"  # noqa: E731
    if legacy.status == WARN:
        if table.status == WARN:
            head = legacy.detail[:-1] if legacy.detail.endswith(".") else legacy.detail
            more = f" (+{len(table_items) - 6} more)" if len(table_items) > 6 else ""
            return _finding(
                "B138",
                WARN,
                f"{head}; state database: {'; '.join(table_items[:6])}{more}.",
                legacy.fix,
                evidence=(list(legacy.evidence) + [f"state database: {e}" for e in table.evidence])[:6],
            )
        if table.status == UNKNOWN:
            return _finding(
                "B138", WARN, legacy.detail, legacy.fix + gap(_B138_TABLE, table),
                evidence=legacy.evidence,
            )
        return legacy
    if table.status == WARN:
        fix = table.fix + (gap(_B138_FILE, legacy) if legacy.status == UNKNOWN else "")
        return _finding("B138", WARN, table.detail, fix, evidence=table.evidence)
    if legacy.status == UNKNOWN:
        fix = legacy.fix + (gap(_B138_TABLE, table) if table.status == UNKNOWN else "")
        # C-727: keep the flag of the unreadable-directory finding (False for every earlier
        # legacy UNKNOWN, so nothing else changes).
        return _finding("B138", UNKNOWN, legacy.detail, fix, engine_degraded=legacy.engine_degraded)
    if table.status == UNKNOWN:
        return table
    return _finding(
        "B138",
        PASS,
        f"{_B138_FILE} and {_B138_TABLE} were both read; no pending device pairing request "
        "requests a high-privilege scope (operator.admin/operator.write).",
        "Continue reviewing pending pairing requests before approving them.",
    )


def check_pending_device_pairing_scope(ctx: Context) -> Finding:
    """B138 - dangling high-scope pending device pairing.

    Pending pairing requests live in the ``device_pairing_pending`` table of the state
    database (OpenClaw 2026.8.1 onward; C-685) or, on an older install, in
    ``devices/pending.json``. Both are judged by PRESENCE, not by version, and every
    container that exists is read:

    WARN    - a pending request, in either container, asks for a high-privilege scope
              (operator.admin / operator.write), especially with isRepair=true - a pairing
              awaiting human approval, not proof of compromise. A WARN stands even when the
              other container could not be read.
    PASS    - at least one container was read and none holds such a request; OR (the one
              PASS that rests on absence) openclaw.json was found and there is no state
              database path and no devices/pending.json at all - an install that predates
              the pairing store kept requests only in that file, so no file means none.
    UNKNOWN - a container exists but could not be fully read: an unreadable or invalid file;
              a view, locked or oddly-shaped table; rows past the size/row cap; a scopes
              value that is not valid JSON, not a list, or holds a non-string element;
              ``state/openclaw.sqlite`` (or ``state``) present but a symlink, directory or
              special file, which is not followed (a relocated state directory reads here as
              UNKNOWN, never as "no store"); a state database with no pending-request table
              and no legacy file; or a directory that is not recognisable as an OpenClaw home
              (no openclaw.json, no state database, no file), where nothing was looked at.

    Table scopes are trimmed (the vendor trims) and compared case-sensitively; legacy-file
    outcomes keep their exact wording. The request age is evidence text only (a fingerprint
    hashes ``detail``). ``remote_ip`` and ``public_key`` are not read.

    Known limit: the high-scope set is only ``operator.admin`` and ``operator.write``. The
    vendor defines further operator scopes (``operator.pairing``, ``operator.approvals``,
    ``operator.talk.secrets``, ``operator.sessions.write``) that are NOT treated as high
    here; widening the set is a separate decision.

    B-661: the locus is the pairing store under ``ctx.home``, not ``ctx.config``. With the
    config not found and no store anywhere it is UNKNOWN, not PASS.
    """
    pending_path = ctx.home / "devices" / "pending.json"
    try:
        has_legacy = pathprobe.is_file(pending_path)
        legacy = _b138_judge_legacy_file(pending_path) if has_legacy else None
    except OSError:
        # C-727: devices/ cannot be entered, so the legacy file was not looked for. Judged as
        # an unreadable container: a WARN from the state-database table still stands in
        # _b138_merge below, and nothing else can turn this into "no pending requests".
        legacy = _shared._unreadable_dirs_finding(
            "B138", "pending device pairing requests (devices/pending.json)",
            [_detail_path(pending_path.parent, ctx.home)])
    table, items = None, []
    if ctx.pending_pairings_sqlite_found or ctx.pending_pairings_sqlite_parse_error:
        table, items = _b138_judge_pending_table(ctx)
    if legacy is not None and table is not None:
        return _b138_merge(legacy, table, items)
    if legacy is not None or table is not None:
        return legacy if legacy is not None else table

    if ctx.pending_pairings_sqlite_state_db:
        return _finding(
            "B138",
            UNKNOWN,
            "state/openclaw.sqlite exists but holds no device_pairing_pending table and there "
            "is no devices/pending.json \u2014 the pending pairing store was not found, so "
            "pending device pairing requests were not evaluated.",
            "Review pending pairing requests with `openclaw devices list`.",
        )
    if ctx.config_found:
        return _finding(
            "B138",
            PASS,
            "no devices/pending.json found \u2014 no pending device pairing requests.",
            "No action needed.",
        )
    return _finding(
        "B138",
        UNKNOWN,
        "no devices/pending.json, no state database and no openclaw.json found \u2014 this does "
        "not look like an OpenClaw home, so pending device pairing requests were not evaluated.",
        "Point the audit at the OpenClaw home (default ~/.openclaw).",
    )


# ---------- B176 (B-243): standing operator authority in paired device store (devices/paired.json) ----------
# Real shape (docs/research/openclaw-schema-recon.md §14.3): a dict keyed by device-id
# hash; each entry: deviceId, publicKey, platform, clientId, clientMode, role, roles,
# scopes, approvedScopes, tokens, createdAtMs, approvedAtMs, lastSeenAtMs,
# lastSeenReason. Once a pending pairing (B138) is approved it moves HERE and carries a
# live standing operator token + the granted scopes -- B138 only ever audits the
# *request*; nothing previously read the resulting *grant*. This check never reads the
# `tokens` field's value and never echoes any token/publicKey material -- only
# deviceId/platform/scope-name/age, each routed through logsafe.redact() as defense in
# depth before it reaches a Finding.
#
# C-135 guard: >=1 paired operator-scope device is the EXPECTED state for every normal
# OpenClaw install (the user's own phone/laptop) -- so this is WARN/advisory inventory,
# never FAIL, exactly matching B138's precedent (a pending high-scope request is also
# common/expected and still only WARNs). Verified against the real ~/.openclaw/devices/
# paired.json (2 devices, both operator-scope, both <2 days old) -- WARN, never FAIL.
#
# B-243 FP fix: `openclaw devices revoke --device <id> --role <role>` (device-pairing-
# Dw7KWdQ7.js:783-812) writes ONLY `tokens[role].revokedAtMs` -- it deliberately leaves
# the device entry's `scopes`/`approvedScopes` untouched (they remain the historical
# approval baseline `resolveApprovedDeviceScopeBaseline` still reads for re-pairing, same
# file line 246). OpenClaw's own auth path treats a revoked token as dead
# (server-aux-handlers-BfM3vWwc.js:870: `if (!operatorToken || operatorToken.revokedAtMs)
# return null`; same guard in device-pairing-Dw7KWdQ7.js:615 verifyDeviceToken). So a
# device whose `tokens` dict is present and every entry in it carries `revokedAtMs` holds
# NO live authority, whatever `scopes`/`approvedScopes` still say -- it is skipped below.
# When `tokens` is absent, empty, or has any live (non-revoked) entry, behavior is
# unchanged: still WARN. This only ever reads the `revokedAtMs` timestamp off `tokens` --
# never a token/publicKey value -- so the never-echo-token-material contract still holds.
def check_paired_device_operator_authority(ctx: Context) -> Finding:
    """B176 (B-243) -- standing operator authority in paired device store
    (devices/paired.json).

    PASS    -- neither store has a paired device: devices/paired.json is absent AND
              (the device_pairing_paired state-DB table is absent/unreachable/empty),
              OR a store is present with no device holding a *live* high-privilege
              scope (operator.admin / operator.write) -- a device whose every token
              has been revoked (`tokens[role].revokedAtMs` set for all roles) does
              not count, even if `scopes`/`approvedScopes` still list the historical
              grant.
    WARN    -- one or more paired devices hold standing operator.admin/operator.write
              authority via a live (non-revoked) token -- an inventory advisory (count +
              age), never proof of compromise.
    UNKNOWN -- devices/paired.json exists but is unreadable, not valid JSON, or nested
              deeper than ``configloader.MAX_JSON_NESTING`` levels (C-648), OR (when
              that file is absent) the device_pairing_paired state-DB table exists but
              could not be reliably read, OR (when that file is absent) no device among
              those actually read holds high-privilege authority BUT the collector's own
              size/row cap excluded one or more device_pairing_paired rows -- a verdict
              built only over what WAS read cannot be trusted as a clean bill of health
              when rows were dropped for size (see the C-135 round 2 note below), OR no
              device read holds authority BUT a device's scopes could not be read (C-648).

    B-661: exempt from the "23 checks PASS on an unread config" audit. This check
    never reads ``ctx.config`` -- the locus is ``devices/paired.json`` under
    ``ctx.home`` (or its SQLite successor below), checked by presence/content alone
    regardless of whether openclaw.json was found or parsed.

    B176 follow-up (2026-09-25): OpenClaw 2026.9.6 migrates the legacy
    ``devices/paired.json`` store into a dedicated ``device_pairing_paired`` table in
    ``state/openclaw.sqlite``, leaving only an inert ``devices/paired.json.migrated``
    behind -- ``paired_path.is_file()`` alone used to read that as "nothing paired"
    even on a machine with real, live paired devices. The legacy JSON file still wins
    outright when present (same "legacy wins when both exist" precedent
    ``collector._collect_cron`` already established for its own JSON-vs-SQLite pair,
    since an unmigrated install's live data is there); the SQLite-sourced
    ``ctx.paired_devices_sqlite`` (populated by
    ``collector._collect_paired_devices_sqlite``, normalised into the SAME per-entry
    shape the legacy JSON envelope uses) is consulted ONLY as a fallback when that
    file is absent, so the scope/revoked-token evaluation loop below runs unmodified
    against either source.

    C-135 round 2 (2026-09-26): the first version of this fallback consulted
    ``ctx.paired_devices_sqlite`` alone -- never ``ctx.limit_hits`` -- so a device
    row the collector excluded for exceeding its size/row cap
    (``collector._collect_paired_devices_sqlite``'s own C-135 round-1 hardening)
    silently read as "this device does not exist" here, downstream of the
    collector's own honest "present but not read" disclosure. Reviewer's concrete
    repro: an attacker who already has write access to state/openclaw.sqlite (the
    same precondition the view-masquerade defense already treats as worth defending
    against) pads their OWN high-scope paired device's ``tokens_json`` just over the
    cap -- turning a correct WARN into a silent PASS, trading the collector's DoS
    bug for a targeted evasion primitive against exactly the attacker class this
    check exists to catch. Both verdict-by-absence branches below now consult
    ``limit_hits_for(ctx, LIMIT_DOMAIN_PAIRED)`` (only when the SQLite fallback is
    in play -- the legacy JSON path, when present, is unaffected by a SQLite-side
    cap and must never be second-guessed by it) and downgrade to UNKNOWN when a row
    was dropped, the same ``LIMIT_DOMAIN_APPROVALS``/B172 precedent this codebase
    already uses for its own collector-cap case: "a WARN found in what WAS scanned
    stands regardless; only a verdict built on ABSENCE degrades."

    C-648 (nesting limit): the unit that is lost to a too-deep value is the WHOLE document,
    or for the SQLite store the whole scopes value of one row - never part of it. A legacy
    ``devices/paired.json`` nested deeper than ``MAX_JSON_NESTING`` is UNKNOWN as a
    whole: an ``operator.admin`` inside that same unreadable document cannot be salvaged
    (that would take an iterative parser), so no WARN is claimed for it. Likewise a
    scopes list that contains one too-deep element is unreadable as a whole, and so is its
    ``operator.admin`` sitting next to that element. What stands is a WARN found in OTHER,
    readable SQLite rows; a device whose scopes were not read is disclosed (``fix`` only)
    and is never counted as "no authority".
    """
    import time as _time

    using_sqlite_fallback = False
    paired_path = ctx.home / "devices" / "paired.json"
    paired_unreadable: list[str] = []
    try:
        paired_kind = _shared._file_kind_resolved(paired_path)
    except OSError:
        # C-727: devices/ cannot be entered, so the legacy file was not looked for. The state
        # database is still read below (a WARN from it stands); no PASS may rest on the file
        # being "absent".
        paired_unreadable.append(_detail_path(paired_path.parent, ctx.home))
        paired_kind = "absent"
    if paired_kind in ("symlink-unusable", "directory", "special"):
        # C-731: present but no regular file is there - not opened, never "absent". (A link
        # to a regular file is read as it always was.)
        return _shared._not_understood_finding(
            "B176", "paired device operator authority",
            [(_detail_path(paired_path, ctx.home), _shared._NOT_UNDERSTOOD_REASONS[paired_kind])],
            engine_degraded=False)
    paired_file = paired_kind == "file"
    if paired_file:
        try:
            # C-648: nesting deeper than MAX_JSON_NESTING raises JSONNestingError here, before
            # the parser runs, so every interpreter answers alike. Before, a document past the
            # interpreter's own limit raised RecursionError out of this check (an `ERR:`
            # degrade), and one inside it parsed - a different answer per machine.
            data = _loads_bounded(_shared._read_regular_text(paired_path))
        except OSError as exc:
            reason = _shared._read_failure_reason(exc)
            if reason:  # C-731: swapped for a pipe / directory, or past the size bound, since the probe
                return _shared._not_understood_finding(
                    "B176", "paired device operator authority",
                    [(_detail_path(paired_path, ctx.home), reason)], engine_degraded=False)
            return _finding(
                "B176",
                UNKNOWN,
                "devices/paired.json present but unreadable \u2014 cannot evaluate paired "
                "device operator authority.",
                "Ensure devices/paired.json is owner-readable, or review it manually.",
            )
        except _JSONNestingError:
            # UNKNOWN as a whole: one document, and a too-deep value leaves every device in
            # it unread. A WARN inside that same unreadable document cannot be salvaged
            # (that needs an iterative parser), so none is claimed. It is VALID JSON, so it
            # must not be called invalid.
            return _finding(
                "B176",
                UNKNOWN,
                "devices/paired.json present but nested deeper than the "
                f"{_MAX_JSON_NESTING} levels this audit reads \u2014 its paired devices could "
                "not be read, so paired device operator authority was not evaluated.",
                "A real devices/paired.json nests only a few levels. Review the file manually "
                "and run `openclaw devices list` to see the paired devices and their scopes.",
            )
        except ValueError:
            return _finding(
                "B176",
                UNKNOWN,
                "devices/paired.json present but not valid JSON \u2014 cannot evaluate paired "
                "device operator authority.",
                "Review devices/paired.json manually for paired devices holding standing "
                "operator authority.",
            )

        if not isinstance(data, dict):
            return _finding(
                "B176",
                UNKNOWN,
                "devices/paired.json present but not in the expected format \u2014 cannot "
                "evaluate paired device operator authority.",
                "Review devices/paired.json manually for paired devices holding standing "
                "operator authority.",
            )

        if not data:
            return _finding(
                "B176",
                PASS,
                "devices/paired.json found but empty \u2014 no paired devices to evaluate.",
                "No action needed.",
            )
    else:
        # Legacy file absent -- fall back to the migrated SQLite store (see the
        # docstring above). A present-but-unreadable table (a schema this collector
        # does not recognise, a locked file, or a masquerading view) is UNKNOWN, not
        # a fake PASS (GR#4); a genuinely absent/empty table (pre-migration install,
        # or a migrated install with nothing paired yet) reuses the exact same PASS
        # wording the legacy "file absent" case already used, so nothing about this
        # fallback changes behavior on any install that has never used either store.
        using_sqlite_fallback = True
        if ctx.paired_devices_sqlite_parse_error:
            return _finding(
                "B176",
                UNKNOWN,
                "device_pairing_paired (state/openclaw.sqlite) present but unreadable "
                "\u2014 cannot evaluate paired device operator authority.",
                "Review ~/.openclaw/state/openclaw.sqlite's device_pairing_paired "
                "table manually, or re-run once the state database is not locked.",
            )
        data = ctx.paired_devices_sqlite
        if not data:
            if limit_hits_for(ctx, LIMIT_DOMAIN_PAIRED):
                # C-135 round 2: some rows exist but were excluded for size/count --
                # "no paired devices to evaluate" would be a verdict built entirely
                # on absence, over data an attacker with state-DB write access could
                # have engineered to look empty on purpose. See this function's own
                # docstring for the concrete evasion this closes.
                return _finding(
                    "B176",
                    UNKNOWN,
                    "device_pairing_paired exceeded the collector's size/row cap and "
                    "no paired device could be read \u2014 cannot determine whether any "
                    "paired device holds standing operator.admin/operator.write "
                    "authority.",
                    "Investigate why device_pairing_paired holds an oversized row "
                    "(scopes/approvedScopes/tokens/role/roles/nodeSurface past the size cap) or "
                    "more rows than the collector's cap, then re-run the audit.",
                    engine_degraded=True,
                )
            if paired_unreadable:
                return _shared._unreadable_dirs_finding(
                    "B176", "paired device operator authority (devices/paired.json)",
                    paired_unreadable)
            return _finding(
                "B176",
                PASS,
                "no devices/paired.json found \u2014 no paired devices to evaluate.",
                "No action needed.",
            )

    from ..logsafe import redact as _redact  # noqa: PLC0415

    now_ms = _time.time() * 1000.0
    # B-348: two parallel lists on purpose. `high_scope` is what the WARN detail quotes and
    # is therefore what `baseline.fingerprint()` hashes, so nothing derived from the wall
    # clock may enter it: `lastSeenAgeDays` is recomputed on every run, so embedding it made
    # a user's `.clawseccheckignore` fingerprint suppression for this exact finding
    # self-orphan roughly every 2.4 hours on a completely unchanged config - the finding
    # silently reappeared as if newly discovered. `high_scope_ev` keeps the age and goes to
    # `evidence=`, which is not hashed and IS rendered under the finding (report.py prints
    # up to 12 evidence lines for a WARN), so the reader still sees how stale each device is.
    high_scope: list[str] = []
    high_scope_ev: list[str] = []
    # C-648: SQLite-store devices whose scopes could not be read (malformed / too deep): they
    # never hide a WARN found in another row, are disclosed in `fix` (never `detail`, which a
    # fingerprint hashes), and degrade a no-finding result to UNKNOWN.
    unread: list[str] = []
    for key, entry in data.items():
        if not isinstance(entry, dict):
            continue
        scopes: set = set()
        for scope_key in ("approvedScopes", "scopes"):
            values = entry.get(scope_key)
            if isinstance(values, (list, tuple)):
                scopes.update(s for s in values if isinstance(s, str))
        granted = sorted(s for s in scopes if s in _HIGH_SCOPE_NAMES)
        if not granted:
            if entry.get("scopesUnparsed"):
                unread.append(_redact(str(entry.get("deviceId") or key)))
            continue

        tokens = entry.get("tokens")
        if (
            isinstance(tokens, dict)
            and tokens
            and all(
                isinstance(t, dict) and t.get("revokedAtMs") for t in tokens.values()
            )
        ):
            # Every token this device holds has been revoked -- no live standing
            # authority remains (see the B-243 grounding note above). Skip it.
            continue

        device_id = entry.get("deviceId") or key
        platform = entry.get("platform", "unknown")
        last_seen = entry.get("lastSeenAtMs") or entry.get("approvedAtMs") or entry.get("createdAtMs")
        age_desc = "unknown"
        if isinstance(last_seen, (int, float)) and last_seen > 0:
            age_days = max(0.0, (now_ms - last_seen) / 86_400_000.0)
            age_desc = f"{age_days:.1f}d"
        base = f"deviceId={device_id} platform={platform} scopes={granted}"
        high_scope.append(_redact(base))
        high_scope_ev.append(_redact(f"{base} lastSeenAgeDays={age_desc}"))

    unread_note = ""
    if unread:
        more = f" (+{len(unread) - 6} more)" if len(unread) > 6 else ""
        unread_note = (
            f" {len(unread)} paired device(s) ({', '.join(unread[:6])}{more}) have a "
            "scopes/approvedScopes value that could not be read (not valid JSON, or nested "
            f"deeper than {_MAX_JSON_NESTING} levels), so their authority was not evaluated "
            "- review them with `openclaw devices list`."
        )

    if not high_scope_ev:
        if using_sqlite_fallback and limit_hits_for(ctx, LIMIT_DOMAIN_PAIRED):
            # C-135 round 2: none of the devices that WERE read hold high-privilege
            # authority, but the collector's own size/row cap excluded at least one
            # device_pairing_paired row -- the same "a WARN found in what WAS
            # scanned stands regardless; only a verdict built on absence degrades"
            # rule this function's docstring cites (LIMIT_DOMAIN_APPROVALS/B172).
            # An attacker who can write to state/openclaw.sqlite could otherwise pad
            # their own high-scope device's tokens_json past the cap to manufacture
            # exactly this "nothing found" shape on purpose.
            return _finding(
                "B176",
                UNKNOWN,
                f"{len(data)} paired device(s) were read and none hold operator.admin/"
                "operator.write authority, but device_pairing_paired exceeded the "
                "collector's size/row cap \u2014 some paired-device rows were never read, "
                "so a clean bill of health cannot be given.",
                "Investigate why device_pairing_paired holds an oversized row "
                "(scopes/approvedScopes/tokens/role/roles/nodeSurface past the size cap) or "
                "more rows than the collector's cap, then re-run the audit." + unread_note,
                engine_degraded=True,
            )
        if paired_unreadable:
            return _shared._unreadable_dirs_finding(
                "B176", "paired device operator authority (devices/paired.json)",
                paired_unreadable)
        if unread:
            return _finding(
                "B176",
                UNKNOWN,
                f"{len(data) - len(unread)} paired device(s) were read and none hold "
                f"operator.admin/operator.write authority, but {len(unread)} paired "
                "device(s) have a scopes/approvedScopes value that could not be read "
                "\u2014 a clean bill of health cannot be given.",
                unread_note.strip(),
            )
        return _finding(
            "B176",
            PASS,
            f"{len(data)} paired device(s) found; none hold operator.admin/"
            "operator.write authority.",
            "Continue reviewing paired devices periodically.",
        )

    detail = "; ".join(high_scope[:6]) + (
        f" (+{len(high_scope) - 6} more)" if len(high_scope) > 6 else ""
    )
    return _finding(
        "B176",
        WARN,
        f"{len(high_scope_ev)} paired device(s) hold standing operator.admin/"
        f"operator.write authority: {detail}.",
        "Confirm every listed device is one you still use and recognize (`openclaw "
        "devices list`); remove any unknown or stale device (`openclaw devices remove "
        "<deviceId>`) and rotate the token of any you keep "
        "(`openclaw devices rotate --device <id> --role <role>`) so an old standing "
        "token cannot be replayed." + unread_note,
        evidence=high_scope_ev[:6],
    )


# B396 helpers -- faithful ports of the vendor's own JS semantics (see the check's own
# comment block above for the dist grounding). Kept as small, independently testable
# functions rather than inlined into the check body, matching this file's own idiom for
# every other multi-branch predicate (e.g. B176's revoked-token loop).
_B396_MODEL_MIN = (2026, 9, 6)                 # build the node-admission model was read on
_B396_MAX_LEGACY_STORE_BYTES = 4 * 1024 * 1024


def _b396_build_modelled(ctx) -> bool:
    """Whether this run's OpenClaw build is the one B396's node-admission chain (canExec,
    the deny-list precedence, the pairing/token admission rule) was actually grounded
    against -- same source order as `_shared._openclaw_generation`: the installed build
    decides outright when known; else `meta.lastTouchedVersion` only when it lands in
    the modelled range (a stale stamp proves nothing about what is installed NOW); else
    unmodelled (unknown build)."""
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    if installed is not None:
        return installed >= _B396_MODEL_MIN
    stamped = _numeric_version(_openclawdist.self_reported_version(getattr(ctx, "config", None)))
    return stamped is not None and stamped >= _B396_MODEL_MIN


def _b396_js_truthy(v) -> bool:
    """JS truthiness -- `{}` and `[]` are truthy (unlike Python's own bool() on them)."""
    if v is None or v is False:
        return False
    if v is True:
        return True
    if isinstance(v, (int, float)):
        return v == v and v != 0  # `v == v` excludes NaN, which JS also treats as falsy
    if isinstance(v, str):
        return v != ""
    return True


def _b396_role_list(v) -> list:
    """`normalizeUniqueSingleOrTrimmedStringList` (string-normalization-CECOqf64.mjs:
    74-82, grounded against 2026.10.1): a list keeps only its non-blank, JS-trimmed string items; a bare non-blank
    string becomes a one-item list; anything else is empty."""
    if isinstance(v, list):
        return [s.strip(_JS_TRIM_CHARS) for s in v if isinstance(s, str) and s.strip(_JS_TRIM_CHARS)]
    if isinstance(v, str) and v.strip(_JS_TRIM_CHARS):
        return [v.strip(_JS_TRIM_CHARS)]
    return []


def _b396_safe_int(v) -> bool:
    """`Number.isSafeInteger` after `JSON.parse` -- a JSON `1.0` parses to an integer-
    valued JS Number, so a Python float that IS integral must count too."""
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return abs(v) <= 2**53 - 1
    return isinstance(v, float) and v.is_integer() and abs(v) <= 2**53 - 1


def _b396_legacy_record_valid(rec) -> bool:
    """`normalizeLegacyPairedDevice` (state-migrations.pairing-DFzHgpP3.mjs:24-41, 2026.9.8): the
    9.6 migration silently DROPS a legacy `devices/paired.json` record missing a non-blank
    `publicKey` or a safe-integer `createdAtMs`/`approvedAtMs` -- so this check, which
    models the post-migration merge (unlike B176's own "legacy wins outright"), must
    drop it too rather than treat it as a live device the runtime would actually admit."""
    return (
        isinstance(rec, dict) and isinstance(rec.get("publicKey"), str)
        and bool(rec["publicKey"].strip(_JS_TRIM_CHARS))
        and _b396_safe_int(rec.get("createdAtMs")) and _b396_safe_int(rec.get("approvedAtMs"))
    )


def _b396_approved_state(rec) -> str:
    """Whether *rec* carries an APPROVED "node" role -- `"node" in roles union role` per
    `mergeDevicePairingRoles`. Returns "undet" (not "no") when the role LIST itself
    could not be parsed, since a device whose real roles are unknown is not provably
    unapproved."""
    if "node" in _b396_role_list(rec.get("role")):
        return "yes"
    if rec.get("rolesUnparsed"):
        return "undet"
    return "yes" if "node" in _b396_role_list(rec.get("roles")) else "no"


def _b396_admission_state(rec) -> str:
    """`hasEffectivePairedDeviceRole(device, "node")` AND a truthy `tokens.node`
    (`resolveNodePairingIdentity`) -- active roles are the `role` of each token entry
    without a truthy `revokedAtMs`; effective = active intersect approved. "no" wins over
    "undet" in either half (a decisive negative -- e.g. an explicitly non-node role
    list, or no live token at all -- settles the record even if the OTHER half is
    unparseable); both halves "yes" is the only "yes"."""
    r = _b396_approved_state(rec)
    if rec.get("tokensUnparsed"):
        t = "undet"
    else:
        tokens = rec.get("tokens")
        if not isinstance(tokens, dict) or not _b396_js_truthy(tokens.get("node")):
            t = "no"
        else:
            active: set = set()
            for tok in tokens.values():
                if isinstance(tok, dict) and not _b396_js_truthy(tok.get("revokedAtMs")):
                    active.update(_b396_role_list(tok.get("role")))
            t = "yes" if "node" in active else "no"
    if "no" in (r, t):
        return "no"
    return "yes" if (r, t) == ("yes", "yes") else "undet"


def _b396_surface_state(rec, folded) -> str:
    """Whether *rec*'s approved surface carries `system.run` -- `approvedSurface
    .commands = nodeSurface?.commands ?? []`. *folded* is the legacy `nodes/paired.json`
    fold result for this same device id (see the check's own merge step), consulted
    ONLY when *rec* itself carries no truthy `nodeSurface` at all. The JS-trimmed
    string match over-approximates the runtime's own exact-string check -- deliberately,
    since that only ever pushes a borderline entry toward WARN, never away from it."""
    if rec.get("nodeSurfaceUnparsed"):
        return "undet"
    surface = rec.get("nodeSurface")
    if not _b396_js_truthy(surface) and folded is not None:
        if folded == "undet":
            return "undet"
        surface = folded
    if not _b396_js_truthy(surface) or not isinstance(surface, dict):
        return "no"
    cmds = surface.get("commands")
    if cmds is None:
        return "no"
    if not isinstance(cmds, list):
        return "undet"  # the runtime's own `.filter()` on a non-array shape is not modelled
    return "yes" if any(
        isinstance(c, str) and c.strip(_JS_TRIM_CHARS) == "system.run" for c in cmds
    ) else "no"


def _b396_node_candidate(rec) -> bool:
    """Version-agnostic "any node indication at all" -- used only when the run's build
    is outside this check's node-admission model (`_b396_build_modelled` is False), as a
    deliberate over-approximation: every record carrying ANY node-role/token/surface
    signal counts, including one whose node token may in fact be revoked."""
    if "node" in _b396_role_list(rec.get("role")) or "node" in _b396_role_list(rec.get("roles")):
        return True
    tokens = rec.get("tokens")
    if isinstance(tokens, dict):
        if "node" in tokens:
            return True
        if any(
            isinstance(t, dict) and "node" in _b396_role_list(t.get("role"))
            for t in tokens.values()
        ):
            return True
    return _b396_js_truthy(rec.get("nodeSurface"))


def _b396_read_legacy_store(ctx, *parts) -> "tuple[dict | None, str | None]":
    """A bounded, defensive read of a legacy pairing JSON file under *ctx.home*.
    Returns (parsed dict, None) on success, (None, None) when the file is simply
    absent, or (None, reason) for every other outcome -- unreadable, over the 4MB cap,
    invalid JSON, or not a JSON object. *parts* are joined with "/" for the reason
    string ONLY -- never an absolute path (fingerprint/privacy discipline)."""
    rel = "/".join(parts)
    p = ctx.home.joinpath(*parts)
    try:
        if not pathprobe.is_file(p):
            return None, None
        with p.open("rb") as fh:
            raw = fh.read(_B396_MAX_LEGACY_STORE_BYTES + 1)
    except OSError:
        return None, f"{rel} is present but could not be read"
    if len(raw) > _B396_MAX_LEGACY_STORE_BYTES:
        return None, f"{rel} is larger than the 4 MB read cap"
    try:
        data, elided = _loads_shallow(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return None, f"{rel} is present but is not valid JSON"
    if not isinstance(data, dict):
        return None, f"{rel} is present but is not a JSON object"
    if elided:
        # C-680: the shallow part is delivered; an unread subtree reads as JSON null (every
        # consumer already handles a missing/null field) and the gap is disclosed.
        return _c680_unread_as_null(data), (
            f"{rel} is nested deeper than {_SHALLOW_JSON_DEPTH} levels and was read only in part"
        )
    return data, None


# ---------- B396: paired-node skills outside the skill content scan (coverage disclosure) ----------
# Every dist claim below was first read on openclaw@2026.9.6 (2026-09-26), re-read on the
# installed openclaw@2026.9.7 (2026-10-05) and again on the installed openclaw@2026.9.8
# (2026-10-09, whose bundle names are the ones cited; 2026.9.9 carries the same code at the
# same lines), under
# ~/.npm-global/lib/node_modules/openclaw/dist/. Citations name the symbol first;
# file:line is only a convenience, since bundle names rotate (CHECK_AUTHORING.md).
#
# The gap: a paired NODE (not an operator device -- B176/B138 already cover operator
# authority) can publish its own machine's ~/.openclaw/skills content into this gateway
# while connected. `scanNodeHostedSkills` (startup-state-readiness-ucrJBHoD.mjs:
# 3622-3677) scans the node's own `resolveConfigDir()/skills`
# (utils-DUAwk2p5.mjs:14-20) and pushes the result via RPC `node.skills.update`
# (`publishInventory`, :363-366). The gateway's handler
# (nodes.read-uaBfLm1n.mjs:201-217) calls `NodeRegistry.updateNodeSkills`
# (node-registry-D-enNN7q.mjs:740-749), which writes `NODE_SESSION_POLICIES.skills`
# (in-memory only) and, via `refreshSessionPolicy` (:353), sets
# `node.nodeSkills = cfg?.gateway?.nodes?.allowSkills === false ? [] : policy.skills`
# before calling `replaceRemoteNodeSkills` (:354-359) into the process-memory
# `remoteSkillNodes` Map (remote-skills-Co_eXsF5.mjs:10, 2026.9.8) -- cleared on disconnect
# (node-registry:477,544). `mergeRemoteNodeSkillEntries` (remote-skills:100-103) is the
# ONLY reader of that content, gated on `options.canExec === true` (agent-side, runtime/
# session-decided -- not modelled here) AND, node-side, `node.canExec` = `node.commands
# ?.includes("system.run")` (remote-skills:49), where `node.commands` is the paired
# device's OWN approved surface (`resolveNodeCommandAllowlist`, node-registry:322) minus
# `gateway.nodes.commands.deny` (node-command-policy-B8V85z2C.mjs:229,247-250).
#
# So the content this gateway would offer an agent from a paired node is NEVER written to
# this machine's disk and never reaches B13/B5/B25/SKILL_CONTENT_RING (all of which read
# `ctx.installed_skills` from `skilldiscovery.py`, a local-disk walk only --
# `grep -rn "node://\|openclaw-node\|nodeSurface" clawseccheck/` returns nothing before
# this change). The content is unauditable by construction (see this task's own §2
# evidence table); this check therefore never reports UNKNOWN merely because it cannot
# see content -- that would fire on every install. It reports the CAPABILITY: whether a
# skill-capable paired node exists at all (WARN - advisory coverage disclosure, never a
# config weakness in itself; B386 already covers the gate default) or not (PASS).
#
# Node admission itself requires a persisted pairing record
# (`captureAuthenticatedNodePairingState`, device-pairing-node-state-DT8PKpkZ.mjs:30-42,
# 2026.9.8):
# `hasEffectivePairedDeviceRole(device, "node")` (active role intersect approved role,
# device-pairing-identity-DEwtmAba.mjs:563-585) AND a truthy `tokens.node`
# (`resolveNodePairingIdentity`, :587-603), with `approvedSurface.commands` sourced from
# `device.nodeSurface?.commands ?? []` (device-pairing-node-state:38; node-registry:440
# reads it back as `opts.approvedSurface?.commands`). That record lives in
# `state/openclaw.sqlite`'s `device_pairing_paired` table (`role`, `roles_json`,
# `tokens_json`, `node_surface_json` -- confirmed in the real 9.6 DDL on this machine
# and re-read in 9.7's `OPENCLAW_STATE_SCHEMA_SQL`, managed-handoff-runtime.mjs:4954),
# or, pre-migration / not yet imported, in the legacy `devices/paired.json` +
# `nodes/paired.json` pair (`listLegacyPairingStoreFiles`,
# pairing-files-DdxuFZBY.mjs:20-35; folded in by `migrateLegacyNodePairingStore`,
# state-migrations.pairing-DFzHgpP3.mjs:125-170, 2026.9.8 -- SQLite wins per device id: a legacy node
# row is folded into the device record with the same id only when that record has an
# approved `node` role and carries no `nodeSurface` yet (:136-140); a row with no such
# device record is dropped as an orphan).
#
# Unlike B176 (which uses "legacy JSON wins outright" -- the RUNTIME's OWN behavior
# before it ever runs `doctor --fix`), this check deliberately models the 9.6 MIGRATION
# MERGE instead: what the runtime sees NOW, or after the `doctor --fix` its own startup
# log demands (`server-startup-plugins-BGnrh3LD.mjs:55-60`, 2026.9.8). The two checks read the same
# store with two different, each individually correct, merge rules -- see
# `_b396_admission_state`'s own docstring below and B176's for the contrast.
#
# Design decisions (fixed, do not revisit without re-reading this comment block):
#   - Unscored (scored=False, block="advisory"), MEDIUM, confidence MEDIUM, surface
#     "skills": this discloses the AUDIT's OWN reach, not a config weakness (B386 already
#     scores/reports the gate default); scoring it would double-count B386's gate.
#   - Never FAILs (B-315 invariant) -- WARN is its ceiling.
#   - Confidence is MEDIUM because of two deliberate over-approximations: the platform
#     filter (on 9.6 `filterApprovedRuntimeCommands`; on 9.7 inlined into
#     `resolveNodeCommandAllowlistInternal` as the `desktop` predicate and the
#     DESKTOP_HOST_COMMANDS filters, node-command-policy-B8V85z2C.mjs:222-223,227) and
#     the agent-side exec policy are NOT modelled, and a node sharing THIS machine's home
#     is not distinguishable from a genuinely remote one (disclosed in the WARN detail).
#   - `engine_degraded` mirrors B176 exactly: True ONLY for a LIMIT_DOMAIN_PAIRED hit (an
#     oversized/truncated row, or a capped state-dir walk that never reached the DB) --
#     never for a plain parse/read failure, which is a plain UNKNOWN.
#   - No new dig() paths: config is read only through the already-grounded
#     `_node_allow_skills`/`_node_commands` accessors B386/B71 already use.
def check_paired_node_skill_coverage(ctx: Context) -> Finding:
    """B396 - paired-node skills outside this audit's skill content scan (coverage
    disclosure).

    See this check's own preceding comment block for the full dist grounding (every
    claim there was first read on openclaw@2026.9.6, 2026-09-26, and re-read on the
    installed openclaw@2026.9.7, 2026-10-05, and openclaw@2026.9.8, 2026-10-09) and for why
    this check reports the CAPABILITY (a skill-capable paired node exists) rather than
    UNKNOWN-for-unreadable-content: the content a paired node would publish is held only
    in gateway memory and on the node's own machine, never on this machine's disk
    (§2 of the design task), so an UNKNOWN-on-every-run would carry no information.

    Verdict matrix (checked in this order):
      1. openclaw.json present but unparseable -> UNKNOWN, engine_degraded=True
         (`_config_unreadable`).
      2. The effective ``gateway.nodes.allowSkills`` (or its pre-2026.8.1 spelling
         ``gateway.nodes.skills.enabled``) is the literal ``False`` -> PASS. This check
         precedes every store read below: OpenClaw's own runtime applies the SAME gate
         before ever consulting a node's approved commands
         (`node.nodeSkills = allowSkills === false ? [] : policy.skills`,
         node-registry:353), so the pairing store's content is irrelevant once the gate
         is shut.
      3. On a build this check's node-admission model was actually read on (2026.9.6 and
         later, judged the same way `_openclaw_generation` judges the config schema
         generation: installed dist version first, else ``meta.lastTouchedVersion`` only
         when it lands in the modelled range) AND the effective node command deny list
         (``gateway.nodes.commands.deny``, pre-2026.8.1 ``denyCommands``) has an entry
         that JS-trims to exactly ``"system.run"`` -> PASS. `node.canExec` requires
         ``system.run`` in the node's OWN approved commands (`remote-skills:49`), and the
         deny list is subtracted from every node's allowlist
         (node-command-policy:229,247-250) -- so no paired node can ever satisfy the
         canExec gate, whatever its own pairing record says. NOT taken on an unmodelled
         build: the canExec/deny-precedence chain above is only grounded on 9.6 and 9.7.
      4/5/6. Otherwise, the paired-device store (SQLite `device_pairing_paired`, folded
         with any legacy `devices/paired.json` + `nodes/paired.json` per the 9.6
         migration merge -- see the preceding comment block) is read for node-capable
         records:
           - >=1 node found capable of publishing skills that would reach an agent
             (modelled: live node token AND system.run in its approved surface;
             unmodelled: any node-role/token/surface indication at all, a deliberate
             over-approximation since the exact admission chain is unverified pre-9.6)
             -> WARN. A WARN found in what WAS read stands regardless of any gap below.
           - No capable node found, but a store gap (unreadable SQLite table, a
             LIMIT_DOMAIN_PAIRED size/row-cap hit, an unreadable/oversized/malformed
             legacy file) or an undeterminable record (unparseable role/roles/node
             surface) exists -> UNKNOWN. `engine_degraded=True` ONLY for the
             LIMIT_DOMAIN_PAIRED case (the same hostile-padding evasion class B176's own
             C-135 round 2 already closes for its own verdict); a plain parse/read
             failure is a plain UNKNOWN.
           - Otherwise (store read cleanly, nothing capable, nothing undeterminable) ->
             PASS.

    Never echoes a token/publicKey value (same contract as B176); every id-bearing
    string is redacted before it reaches a Finding. `detail` carries no volatile data
    (no ages, no timestamps, no absolute paths) so `baseline.fingerprint()` stays stable
    run to run on an unchanged store; ids are sorted and capped at 6 (+N more).
    """
    from ..logsafe import redact as _redact  # noqa: PLC0415

    f = _config_unreadable("B396", ctx)
    if f is not None:
        return f
    cfg = ctx.config if isinstance(ctx.config, dict) else {}

    allow, allow_path = _node_allow_skills(cfg)
    if allow is False:
        return _finding(
            "B396",
            PASS,
            f"{allow_path}=false \u2014 OpenClaw discards every skill a paired node "
            "publishes, so no node-hosted skill can reach an agent outside this "
            "audit's skill content scan.",
            f"Keep {allow_path}=false unless this setup genuinely relies on a paired "
            "node publishing skills.",
            pass_confidence="verified",
        )

    modelled = _b396_build_modelled(ctx)
    deny, deny_path = _node_commands(cfg, "deny")
    if (
        modelled
        and isinstance(deny, list)
        and any(
            isinstance(e, str) and e.strip(_JS_TRIM_CHARS) == "system.run" for e in deny
        )
    ):
        return _finding(
            "B396",
            PASS,
            f"{deny_path} lists system.run \u2014 no paired node can run commands, and "
            "OpenClaw only offers a node's published skills to an agent when that node "
            "can run commands, so no node-hosted skill can reach an agent outside this "
            "audit's skill content scan.",
            f"Keep system.run in {deny_path} unless a paired node genuinely needs to "
            "run commands.",
            pass_confidence="verified",
        )

    # Gate open (or undetermined) and the deny short-cut does not apply -- consult the
    # paired-device store. Deliberately deferred until here: neither read above needed
    # it, and OpenClaw's own gate check (step 2) precedes every store read at runtime too.
    degraded = False
    gaps: list = []
    if ctx.paired_devices_sqlite_parse_error:
        gaps.append(
            "the paired-device table in state/openclaw.sqlite is present but could "
            "not be read"
        )
    if limit_hits_for(ctx, LIMIT_DOMAIN_PAIRED):
        gaps.append(
            "some paired-device rows in state/openclaw.sqlite exceeded the "
            "collector's size or row cap and were not read"
        )
        degraded = True
    s2, g2 = _b396_read_legacy_store(ctx, "devices", "paired.json")
    s3, g3 = _b396_read_legacy_store(ctx, "nodes", "paired.json")
    if g2:
        gaps.append(g2)
    if g3:
        gaps.append(g3)

    # ---- merge (9.6 migration semantics: SQLite wins per device id, legacy node rows
    # folded in only for an id SQLite does not already carry a node surface for) ----
    records: dict = {
        did: (rec, "state database")
        for did, rec in ctx.paired_devices_sqlite.items()
        if isinstance(rec, dict)
    }
    if isinstance(s2, dict):
        for raw_id, rec in s2.items():
            if not isinstance(raw_id, str):
                continue
            did = raw_id.strip(_JS_TRIM_CHARS)
            if not did or did in records:
                continue  # SQLite wins outright when it already has this device
            if modelled and not _b396_legacy_record_valid(rec):
                continue  # the migration itself drops a malformed legacy record
            if not isinstance(rec, dict):
                continue
            records[did] = (rec, "legacy devices/paired.json")

    s3_ids: set = set()
    fold: dict = {}
    orphans: set = set()
    if isinstance(s3, dict):
        for raw_id, row in s3.items():
            if not isinstance(raw_id, str):
                continue
            nid = raw_id.strip(_JS_TRIM_CHARS)
            s3_ids.add(nid)
            entry = records.get(nid)
            if entry is None:
                orphans.add(nid)
                continue
            if _b396_js_truthy(entry[0].get("nodeSurface")):
                continue  # the existing surface wins outright, including a truthy {}
            a = _b396_approved_state(entry[0])
            if a == "no":
                orphans.add(nid)
                continue
            cmds = row.get("commands") if isinstance(row, dict) else None
            fold[nid] = (
                {"commands": cmds if isinstance(cmds, list) else None}
                if a == "yes" else "undet"
            )

    # ---- evaluate ----
    node_record_ids = {
        did for did, (rec, _src) in records.items() if _b396_node_candidate(rec)
    } | s3_ids

    warn_ids: list
    undet: set
    if modelled:
        capable: set = set()
        undet = set()
        for did, (rec, _src) in records.items():
            surface_state = _b396_surface_state(rec, fold.get(did))
            admission_state = _b396_admission_state(rec)
            if "no" in (surface_state, admission_state):
                continue
            if surface_state == admission_state == "yes":
                capable.add(did)
            else:
                undet.add(did)
        warn_ids = sorted(capable)
    else:
        warn_ids = sorted(node_record_ids)
        undet = {
            did for did, (rec, _src) in records.items()
            if did not in warn_ids
            and (
                rec.get("rolesUnparsed")
                or rec.get("tokensUnparsed")
                or rec.get("nodeSurfaceUnparsed")
            )
        }

    platform_by_id: dict = {}
    source_by_id: dict = {}
    for did, (rec, src) in records.items():
        platform_by_id[did] = rec.get("platform") if isinstance(rec, dict) else None
        source_by_id[did] = src
    if isinstance(s3, dict):
        for raw_id, row in s3.items():
            if not isinstance(raw_id, str):
                continue
            nid = raw_id.strip(_JS_TRIM_CHARS)
            if nid not in source_by_id:
                source_by_id[nid] = "legacy nodes/paired.json"
                if isinstance(row, dict):
                    platform_by_id[nid] = row.get("platform")

    def _platform(did: str) -> str:
        p = platform_by_id.get(did)
        return p if isinstance(p, str) and p else "unknown"

    def _node_desc(did: str) -> str:
        return _redact(f"deviceId={did} (platform={_platform(did)})")

    def _node_ev(did: str) -> str:
        return _redact(
            f"deviceId={did} platform={_platform(did)} "
            f"source={source_by_id.get(did, 'legacy nodes/paired.json')}"
        )

    if not ctx.config_found:
        gate_desc = (
            "no openclaw.json was found, so OpenClaw's default (accept "
            "node-published skills) applies"
        )
    elif allow is None:
        gate_desc = (
            f"{allow_path} is not set, so OpenClaw's default (accept node-published "
            "skills) applies"
        )
    elif allow is True:
        gate_desc = f"{allow_path}=true"
    else:
        gate_desc = (
            f"{allow_path} is set to a value other than false, which OpenClaw treats "
            "as on"
        )

    allow_advice = _key_advice(
        ctx, "gateway.nodes.skills.enabled=false", "gateway.nodes.allowSkills=false"
    )
    deny_advice = _key_advice(
        ctx, "gateway.nodes.denyCommands", "gateway.nodes.commands.deny"
    )

    if warn_ids:
        n = len(warn_ids)
        descs = [_node_desc(did) for did in warn_ids]
        shown = "; ".join(descs[:6])
        extra = f" (+{len(descs) - 6} more)" if len(descs) > 6 else ""
        if modelled:
            detail = (
                f"{n} paired node(s) can publish skills that reach this gateway's "
                f"agents ({gate_desc}; each listed node holds a live node token and "
                "has system.run in its approved commands), but OpenClaw keeps "
                "node-published skill content only in gateway memory and on the "
                "node's own machine, never on this machine's disk, so this audit's "
                f"skill content checks never saw it: {shown}{extra}. Unless a listed "
                "node runs on this machine from this same OpenClaw home, the skills "
                "it publishes were not scanned."
            )
        else:
            detail = (
                f"{n} paired node record(s) may be able to publish skills that reach "
                f"this gateway's agents ({gate_desc}), but OpenClaw keeps "
                "node-published skill content only in gateway memory and on the "
                "node's own machine, never on this machine's disk, so this audit's "
                f"skill content checks never saw it: {shown}{extra}. Unless a listed "
                "node runs on this machine from this same OpenClaw home, the skills "
                "it publishes were not scanned."
            )

        evidence_lines = [_node_ev(did) for did in warn_ids]
        evidence_lines.append(f"gate: {gate_desc}")
        if modelled:
            evidence_lines.append(f"{deny_path} does not list system.run")
        else:
            ver = getattr(ctx, "installed_dist_version", None)
            evidence_lines.append(
                f"installed OpenClaw build {ver or 'unknown'} is outside the build "
                "this check's node-admission model was read on (2026.9.6 and later); "
                "every paired node record is counted, including ones whose node token "
                "may be revoked"
            )
        for gap in gaps:
            evidence_lines.append(f"also not read: {gap}")

        fix = (
            "Review what each listed node publishes on that node's own machine: a "
            "node publishes the skills in its own OpenClaw home's skills folder "
            "(~/.openclaw/skills unless OPENCLAW_STATE_DIR or OPENCLAW_CONFIG_PATH "
            f"moves it), so run ClawSecCheck there \u2014 a full audit, or "
            f"{command_prefix()} --vet-skill <path> for each skill. `openclaw skills "
            "list --agent <id>` asks the running gateway and lists node-published "
            "skills next to local ones. If you do not rely on node-published skills, "
            f"set {allow_advice}; to stop a node from running commands at all (which "
            f"also keeps its skills away from every agent), add \"system.run\" to "
            f"{deny_advice}; remove a node you no longer use with `openclaw nodes "
            "remove --node <id>`. Limits of this check: it reads the node side only "
            "\u2014 whether a particular agent may run commands on a node (tools.exec "
            "host, sandbox and per-session overrides) is decided at run time and is "
            "not modelled here."
        )
        return _finding(
            "B396",
            WARN,
            detail,
            fix,
            evidence=evidence_lines[:12],
        )

    if undet or gaps:
        reasons = list(gaps)
        if undet:
            reasons.append(
                f"{len(undet)} paired-device record(s) have a node surface, role list "
                "or token list that could not be parsed or is in an unexpected shape"
            )
        return _finding(
            "B396",
            UNKNOWN,
            "Could not determine whether any paired node can publish skills that "
            f"this audit's skill content checks cannot see: {'; '.join(reasons)}.",
            "Make the affected pairing store readable (fix file/database "
            "permissions, or re-run once state/openclaw.sqlite is not locked by "
            "another process), and until then treat any node-published skill as "
            "unscanned by this audit. `openclaw nodes list` shows currently paired "
            "nodes; `openclaw skills list --agent <id>` asks the running gateway "
            "which skills (including node-published ones) reach a given agent.",
            engine_degraded=degraded,
        )

    if not node_record_ids:
        return _finding(
            "B396",
            PASS,
            "No paired node found in this OpenClaw home's pairing store \u2014 there are "
            "no node-published skills outside this audit's skill content scan.",
            "Re-run this audit after pairing a node \u2014 node-published skills are "
            "never scanned by the skill content checks, whatever this audit finds "
            "today.",
            pass_confidence="no_signal",
        )

    return _finding(
        "B396",
        PASS,
        f"{len(node_record_ids)} paired node record(s) found, but none can publish "
        "skills that reach an agent (none holds a live node token with system.run in "
        "its approved commands).",
        "Re-run this audit if a paired node's token is renewed or its approved "
        "commands change \u2014 node-published skills are never scanned by the skill "
        "content checks.",
        pass_confidence="no_signal",
    )

# ---------- B135: accepted-despite-failed-verification skill install (.clawhub/lock.json) ----------
# Real shape (docs/research/openclaw-schema-recon.md §14.5): {"version": ..., "skills":
# {<slug>: {"version", "installedAt", "registry", "artifact", "skillFile", "verification":
# {"schema", "ok": bool, "decision": "pass"|"fail", "reasons": [...], "card": {...},
# "signature": {"status": ...}}}}}. verification.ok == False or decision == "fail" means
# the registry's OWN check rejected the skill, yet it is installed and present in this lock
# file - that explicit rejection is the trigger. Deliberately NOT triggered by signature
# ("unsigned"), provenance ("unavailable"), or a suspicious staticScan/skillSpector
# sub-signal alone: a live fleet install showed those exact sub-signals flagged while the
# registry's own aggregate decision was "pass" (a disclosed security-audit tool tripping its
# own detection regexes - see reference note on scanner FP against detection signatures) -
# flagging on the sub-signals would reproduce that false positive.
#
# B-258: "the registry rejected this" and "the registry has not answered yet" are different
# facts, and the check used to collapse them - it WARNed on ok=False/decision="fail" without
# looking at WHY. A live lock entry was recorded while ClawHub's security audit was still
# running, so the install carried decision="fail" with reasons
# ["card.missing", "security.status_not_clean", "security.pending"] and
# verification.security = {"status": "pending", "passed": false, "rawStatus": null,
# "verdict": null, "checkedAt": null} - an unfinished audit, not a security verdict. It
# cleared on its own once the audit completed. Reporting that as "the registry rejected
# this skill" is simply untrue, so a rejection whose reasons are ALL inconclusive now
# reports UNKNOWN instead.
#
# The classification is fail-closed on purpose (Golden Rule #5, both directions): the
# reason codes are server-generated and NOT enumerable client-side - the CLI's own schema
# types them as a bare `reasons: "string[]"` (clawhub@0.22.0
# dist/schema/schemas.js:681-699, ApiV1SkillVerifyResponseSchema, where `security` is
# likewise typed "unknown") - so only the specific codes observed on a real lock file are
# treated as inconclusive. Any other code, an unrecognised future code, and an empty
# reasons list all keep the WARN. That means a genuine rejection can never be silenced by
# this narrowing; the worst case is that a future "not answered yet" code still WARNs
# until it is observed and added here.
_B135_NON_VERDICT_REASONS = frozenset(
    {
        # ClawHub's security audit had not finished at install time. Explicitly a
        # not-yet-answered state, corroborated by security.status == "pending".
        "security.pending",
        # The skill-card DOCUMENT (skill-card.md) is not published for this version -
        # `card: {"available": false, "path": "skill-card.md", "sha256": null, ...}` in
        # the real lock. A listing-completeness gate, carrying no security verdict.
        "card.missing",
    }
)

# Inconclusive ONLY while the security audit is unfinished: "not clean" is derived from
# `security.status`, so when that status is itself "pending" this code restates the
# pending fact rather than reporting a verdict. With any other status ("clean" per a later
# live read, or a future value such as a flagged/malicious one) it is a real verdict and
# keeps the WARN.
_B135_STATUS_DERIVED_REASON = "security.status_not_clean"
_B135_PENDING_SECURITY_STATUSES = frozenset({"pending"})
# The one status that positively records "audited, nothing found". Anything else that is
# neither clean nor pending is a verdict against the skill.
_B135_CLEAN_SECURITY_STATUSES = frozenset({"clean"})


def _b135_is_pending_security(verification: dict) -> bool:
    """True only when the lock POSITIVELY records ClawHub's security audit as unfinished.

    Fail-closed on missing data: an absent, malformed, or null `security` block is NOT
    pending. "The registry has not answered yet" is a claim that has to be *recorded* to be
    believed - inferring it from what is simply not there would downgrade a genuine
    rejection to UNKNOWN on the strength of absent data, which is exactly what
    `_b135_reasons_are_inconclusive` refuses to do for `reasons`. The two helpers now agree.
    """
    security = verification.get("security")
    if not isinstance(security, dict):
        return False
    status = security.get("status")
    if not isinstance(status, str):
        return False
    return status.strip().lower() in _B135_PENDING_SECURITY_STATUSES


def _b135_records_adverse_security(verification: dict) -> bool:
    """True when the `security` block itself records a verdict AGAINST the skill.

    Read for its own sake rather than only through `reasons`, so a real verdict outranks an
    otherwise-inconclusive reason list: `reasons: ["card.missing"]` is a listing-completeness
    gate, but the same entry carrying `security.passed: false` with a flagged status is a
    rejection and has to keep its WARN.

    A positively-pending status outranks everything here. Grounded in the real lock on
    disk, which carries `{"status": "pending", "passed": false, "rawStatus": null,
    "verdict": null}` - `passed` is false *because* the audit has not finished, so reading
    it as a verdict would undo the pending split entirely. Only the top-level aggregate is
    consulted; `signals.*` sub-scanner statuses are deliberately ignored, since an
    individual scanner's opinion is not the registry's answer.
    """
    security = verification.get("security")
    if not isinstance(security, dict):
        return False
    if _b135_is_pending_security(verification):
        return False
    if security.get("passed") is False:
        return True
    for key in ("status", "rawStatus", "verdict"):
        value = security.get(key)
        if not isinstance(value, str):
            continue
        token = value.strip().lower()
        if not token:
            continue
        if token not in _B135_CLEAN_SECURITY_STATUSES:
            return True
    return False


def _b135_reasons_are_inconclusive(verification: dict, reasons) -> bool:
    """True when EVERY recorded reason is a not-a-security-verdict one.

    An empty/absent/non-list `reasons` returns False: a rejection with no reason recorded
    is still a rejection, and must not be downgraded on the strength of missing data.
    """
    if not isinstance(reasons, list) or not reasons:
        return False
    # A recorded verdict against the skill settles it, whatever the reason codes say.
    if _b135_records_adverse_security(verification):
        return False
    pending = _b135_is_pending_security(verification)
    for raw in reasons:
        if not isinstance(raw, str):
            return False
        code = raw.strip()
        if code in _B135_NON_VERDICT_REASONS:
            continue
        if code == _B135_STATUS_DERIVED_REASON and pending:
            continue
        return False
    return True

def check_clawhub_lock_verification(ctx: Context) -> Finding:
    """B135 - accepted-despite-failed-verification skill install (.clawhub/lock.json).

    PASS    - no .clawhub/lock.json found in any workspace, OR every locked skill's
              verification.ok is true and decision is not "fail".
    WARN    - at least one locked skill has verification.ok == False or
              decision == "fail" for a reason that is an actual registry verdict -
              the registry's own check rejected it, yet it is installed and present
              in the lock file.
    UNKNOWN - a .clawhub/lock.json was found but is unreadable or not valid JSON; OR
              (B-258) the only failed verifications are ones whose every recorded
              reason is inconclusive (an unfinished security audit / a missing skill
              card), which is "the registry has not answered yet", not a rejection.

    B-661: the PASS above is NOT a config-derived fact and is exempt from the
    "23 checks PASS on an unread config" audit. This check never reads
    ``ctx.config`` at all - the locus is ``.clawhub/lock.json`` on disk under each
    workspace dir, walked unconditionally regardless of whether openclaw.json was
    found or parsed. "No lock file" is a real, directly-observed disk fact on any
    host, config-readable or not.
    """

    from ..collector import WORKSPACE_DIRS

    lock_paths: list[Path] = []
    seen: set = set()
    # B-913: a workspace dir made non-traversable (`chmod 000`) raises PermissionError
    # on the bare `p.is_file()` this used to call directly - routed through
    # `_safe_is_file` so it degrades to a disclosed miss instead of an uncaught crash.
    # `unreadable_ancestor` remembers which lock.json path(s) could not even be
    # checked, so a permission problem is never silently reported as "no lock file".
    unreadable_ancestor: list[str] = []
    for rel in [""] + list(WORKSPACE_DIRS):
        p = ctx.home / rel / ".clawhub" / "lock.json"
        errs_before = len(ctx.errors)
        if not _safe_is_file(p, ctx, what=f"'{p}'"):
            if len(ctx.errors) > errs_before:
                unreadable_ancestor.append(str(p))
            continue
        try:
            real = p.resolve()
        except OSError:
            real = p
        if real in seen:
            continue
        seen.add(real)
        lock_paths.append(p)

    if not lock_paths:
        if unreadable_ancestor:
            joined = "; ".join(unreadable_ancestor[:8])
            extra = (
                f" (+{len(unreadable_ancestor) - 8} more)"
                if len(unreadable_ancestor) > 8
                else ""
            )
            return _finding(
                "B135",
                UNKNOWN,
                f"Could not check for .clawhub/lock.json under: {joined}{extra} \u2014 "
                "whether any ClawHub-installed skill has a failed-verification record "
                "could not be determined.",
                "Fix permissions on the listed path(s) (or their parent workspace "
                "dir) and re-run.",
            )
        return _finding(
            "B135",
            PASS,
            "no .clawhub/lock.json found in any workspace \u2014 no ClawHub-installed skills "
            "to evaluate.",
            "No action needed.",
        )

    rejected_ev: list[str] = []
    inconclusive_ev: list[str] = []
    any_parsed = False
    any_unreadable = False
    partial = False

    for lock_path in lock_paths:
        try:
            data, elided = _loads_shallow(lock_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            any_unreadable = True
            continue
        partial = partial or bool(elided)
        if not isinstance(data, dict):
            any_unreadable = True
            continue
        skills = data.get("skills")
        if not isinstance(skills, dict):
            continue
        any_parsed = True
        for slug, entry in skills.items():
            if not isinstance(entry, dict):
                continue
            verification = entry.get("verification")
            if not isinstance(verification, dict):
                continue
            ok = verification.get("ok")
            decision = verification.get("decision")
            if ok is False or decision == "fail":
                reasons = verification.get("reasons")
                reasons_str = (
                    ", ".join(str(_c680_text(r, "(unread)")) for r in reasons)
                    if isinstance(reasons, list) and reasons
                    else "none listed"
                )
                signature = verification.get("signature")
                sig_status = (
                    _c680_text(signature.get("status"))
                    if isinstance(signature, dict)
                    else "unknown"
                )
                version = _c680_text(entry.get("version", "unknown"))
                line = (
                    f"{slug}@{version}: decision={_c680_text(decision)!r} ok={_c680_text(ok)!r} "
                    f"reasons=[{reasons_str}] signature={sig_status}"
                )
                # B-258: separate "rejected" from "not answered yet" - see the block
                # comment above this function for why and how the split is fail-closed.
                if _b135_reasons_are_inconclusive(verification, reasons):
                    inconclusive_ev.append(line)
                else:
                    rejected_ev.append(line)

    if rejected_ev:
        detail = "; ".join(rejected_ev[:6]) + (
            f" (+{len(rejected_ev) - 6} more)" if len(rejected_ev) > 6 else ""
        )
        return _finding(
            "B135",
            WARN,
            f"skill(s) installed despite failed ClawHub verification: {detail}.",
            "Review the flagged skill(s) manually \u2014 ClawHub's own verification rejected "
            "them but they are installed and running; uninstall or re-verify their "
            "provenance before trusting them." + (" " + _C680_PARTIAL_FIX if partial else ""),
            evidence=rejected_ev[:6],
        )

    if not any_parsed and any_unreadable:
        return _finding(
            "B135",
            UNKNOWN,
            ".clawhub/lock.json found but unreadable or not valid JSON \u2014 cannot evaluate "
            "ClawHub skill-verification state.",
            "Review .clawhub/lock.json manually." + (" " + _C680_PARTIAL_FIX if partial else ""),
        )

    if inconclusive_ev:
        detail = "; ".join(inconclusive_ev[:6]) + (
            f" (+{len(inconclusive_ev) - 6} more)" if len(inconclusive_ev) > 6 else ""
        )
        return _finding(
            "B135",
            UNKNOWN,
            "ClawHub verification did not pass for skill(s), but every recorded reason is "
            "inconclusive \u2014 an unfinished security audit or a missing skill card, not a "
            f"registry verdict, so no rejection can be read from it: {detail}.",
            "Re-check these skills once ClawHub's audit has completed (re-installing or "
            "updating the skill refreshes the recorded verification). A verdict that stays "
            "unresolved, or reasons that change to a real rejection code, is worth a manual "
            "review of the skill's provenance." + (" " + _C680_PARTIAL_FIX if partial else ""),
            evidence=inconclusive_ev[:6],
        )

    if partial:
        return _finding(
            "B135",
            UNKNOWN,
            ".clawhub/lock.json found; no skill in the part that was read failed registry "
            "verification, but part of the file was not read.",
            _C680_PARTIAL_FIX,
        )

    return _finding(
        "B135",
        PASS,
        "all ClawHub-installed skills passed registry verification (or no lock file "
        "was found).",
        "No action needed.",
    )


# ---------- B181 (B-257): post-install tamper detection against recorded install hashes ----------
# ClawHub records SHA-256 digests of a skill's files AT INSTALL TIME, on the user's own
# disk, and nothing ever compared them to the bytes now there. A skill that was verified at
# install and modified afterwards - by the user, by another agent, or by another skill -
# was invisible to us.
#
# This is a STRICTLY STRONGER trust anchor than `--monitor`: monitoring detects change since
# WE first looked, so anything already tampered with before our first scan is baked into the
# baseline as "normal". A recorded install hash detects change since the REGISTRY installed
# it, which covers exactly that blind spot. Purely local - the digests are already on disk;
# no network call is involved or possible (Golden Rule #1).
#
# Grounded against the installed ClawHub CLI (clawhub@0.22.0) and the real files on disk:
#   * `<workdir>/.clawhub/lock.json` - dist/skills.js:118 readLockfile() tries
#     `.clawhub/lock.json` then the `.clawdhub/` legacy path and RETURNS THE FIRST that
#     parses, while writeLockfile() only ever writes `.clawhub`. Both names are therefore
#     recognised (Golden Rule #6) but as a PRECEDENCE ladder, never a union - see
#     `_b181_provenance_records` for why unioning them false-positives. Per skill slug the
#     entry carries `skillFile: {path, sha256}` and, under `verification.artifact.files[]`,
#     a full per-file manifest of `{path, size, sha256}`.
#   * `<skill dir>/.clawhub/origin.json` - dist/skills.js:137-166 readSkillOrigin(), the
#     same first-one-wins `.clawdhub/` fallback; carries the same `skillFile: {path,
#     sha256}` and exists independently of the lock, so a relocated install is covered.
#   * The digest is over RAW FILE BYTES, hex-encoded: dist/skills.js hashes each entry with
#     `sha256Hex(bytes)` over the extracted bytes and records `size: bytes.byteLength`.
#     Verified empirically against the real install - the recorded SKILL.md digest equals
#     `sha256(SKILL.md bytes)`, and all 77 manifest entries matched.
#   * Skill directory: dist/cli.js:94 resolves the skills dir as `resolve(workdir, "skills")`
#     (overridable with `--dir`), so `<lock parent>/skills/<slug>` is tried first and the
#     package's own SKILL_DIRS are used as fallbacks for a relocated install.
#
# Files present on disk but ABSENT from the manifest are deliberately NOT flagged: the real
# install carries 61 of them (`__pycache__/*.pyc`, the installer's own `_meta.json` and
# `.clawhub/origin.json`), so flagging extras would be a guaranteed false positive.
_B181_MAX_BYTES_PER_FILE = 8_000_000
_B181_MAX_FILES_PER_SKILL = 500
_B181_MAX_FILES_TOTAL = 3000
_B181_DOT_DIRS = (".clawhub", ".clawdhub")


def _b181_confined_path(base: Path, rel: str):
    """Resolve *rel* under *base*, or None if it escapes / is not a usable relative path.

    The recorded paths come out of a JSON file on disk, so they are treated as untrusted
    input: absolute paths, NUL bytes, and any traversal that lands outside *base* are
    refused rather than read (the CLI sanitizes the same way when it extracts an archive).
    """
    if not isinstance(rel, str) or not rel.strip() or "\x00" in rel:
        return None
    candidate = Path(rel)
    if candidate.is_absolute() or ".." in candidate.parts:
        return None
    target = base / candidate
    # C-682: `os.path.realpath` never raises on a symlink loop (`Path.resolve` raises
    # RuntimeError on 3.12 and returns on 3.14). A recorded path that loops is judged the same
    # way on every interpreter: it stays inside `base`, and the file is then reported as recorded but gone.
    try:
        resolved_base = Path(os.path.realpath(base))
        resolved = Path(os.path.realpath(target))
    except OSError:
        return None
    if resolved != resolved_base and resolved_base not in resolved.parents:
        return None
    return target


def _b181_sha256(path: Path):
    """('ok', hexdigest) | ('missing', None) | ('unreadable', None) | ('too-large', None)."""
    import hashlib

    try:
        if not pathprobe.is_file(path):
            return "missing", None
        if path.stat().st_size > _B181_MAX_BYTES_PER_FILE:
            return "too-large", None
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                digest.update(block)
    except OSError:
        return "unreadable", None
    return "ok", digest.hexdigest()


def _b181_read_json(path: Path, partial_out: "list | None" = None):
    # C-680: a record nested past the shallow bound is read in part; the caller that passes
    # *partial_out* learns of it (and can refuse a clean answer for the unread part).
    try:
        data, elided = _loads_shallow(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if elided and partial_out is not None:
        partial_out.append(path.name)
    return data if isinstance(data, dict) else None


def _b181_recorded_files(record: dict) -> "tuple[list[tuple[str, str]], list[str]]":
    """((relpath, sha256hex) pairs, paths recorded with CONTRADICTORY digests).

    Both `skillFile: {path, sha256}` and the richer
    `verification.artifact.files[]: [{path, size, sha256}]` manifest are read. Identical
    duplicates collapse (the manifest normally repeats the skillFile entry with the same
    digest - verified against the real install, where all 77 entries agreed).

    A path recorded TWICE WITH DIFFERENT DIGESTS is reported separately instead of being
    silently resolved to whichever was seen first. Both records are written in one pass
    over one artifact, so they cannot legitimately disagree; when they do, the install
    record contradicts itself and no on-disk byte sequence can satisfy both. Keeping only
    the first digest let a tampered manifest entry hide behind a matching `skillFile`.
    """
    out: "dict[str, str]" = {}
    conflicts: "set[str]" = set()

    def _add(path_val, sha_val):
        if not (isinstance(path_val, str) and isinstance(sha_val, str) and sha_val.strip()):
            return
        sha = sha_val.strip().lower()
        previous = out.get(path_val)
        if previous is None:
            out[path_val] = sha
        elif previous != sha:
            conflicts.add(path_val)

    sf = record.get("skillFile")
    if isinstance(sf, dict):
        _add(sf.get("path"), sf.get("sha256"))
    verification = record.get("verification")
    if isinstance(verification, dict):
        artifact = verification.get("artifact")
        if isinstance(artifact, dict):
            files = artifact.get("files")
            if isinstance(files, list):
                for entry in files[:_B181_MAX_FILES_PER_SKILL]:
                    if isinstance(entry, dict):
                        _add(entry.get("path"), entry.get("sha256"))
    return sorted(out.items()), sorted(conflicts)


def _b181_skill_dir(slug: str, lock_parent: Path):
    """Resolve a lock entry's slug -> its installed skill directory, or None.

    ONLY `<lock parent>/skills/<slug>` - the workdir-relative location the CLI itself
    resolves (dist/cli.js:94: `resolve(workdir, "skills")`). Deliberately no fallback
    search across the other SKILL_DIRS: two workspaces can each hold a `skills/<slug>` of
    the same name with different content, and picking "some other workspace's copy of a
    skill with this slug" would compare a lock against bytes it never described - a
    false-positive FAIL on two legitimately different installs (Golden Rule #5).

    Nothing is lost by refusing to guess. A skill installed somewhere this lock does not
    describe carries its OWN `.clawhub/origin.json` next to its files, and that record is
    picked up by the second pass in `_b181_provenance_records` - where the directory is
    known exactly, because the record lives inside it. An unresolvable lock entry reports
    UNKNOWN, which is the honest answer.
    """
    cand = lock_parent / "skills" / slug
    try:
        return cand if pathprobe.is_dir(cand) else None
    except OSError:
        return None


def _b181_provenance_records(home: Path, ctx: "Context | None" = None,
                             partial_out: "list | None" = None):
    """[(slug, skill_dir | None, record, source_label)] from every lock + origin.json found.

    *ctx*, when given, routes an unreadable lock/origin path through `_safe_is_file` so a
    permission-denied entry (e.g. a chmod-000 skill dir) is skipped and recorded rather
    than raising -- B-767, shared by both `check_skill_install_tamper` (B181) and
    `check_clawhub_registry_provenance` (B184), the two callers of this helper.
    """
    from ..collector import SKILL_DIRS, WORKSPACE_DIRS, _safe_is_file

    records = []
    seen_dirs: set = set()

    for rel in [""] + list(WORKSPACE_DIRS):
        # PRECEDENCE, not union. dist/skills.js:118 readLockfile() walks
        # [.clawhub/lock.json, .clawdhub/lock.json] and RETURNS THE FIRST that parses,
        # while writeLockfile() only ever writes .clawhub - so a user carried across the
        # clawdhub->clawhub rename keeps a stale .clawdhub/lock.json holding the OLD
        # version's digests, which the CLI itself never reads again. Unioning the two
        # would compare today's bytes against a superseded record and FAIL a skill that
        # was legitimately updated (Golden Rule #5). Mirror the CLI: first parse wins.
        for dot in _B181_DOT_DIRS:
            lock_path = home / rel / dot / "lock.json"
            if not _safe_is_file(lock_path, ctx, what=f"'{lock_path.name}'"):
                continue
            data = _b181_read_json(lock_path, partial_out)
            skills = data.get("skills") if data else None
            if not isinstance(skills, dict):
                # Unparseable/!schema - the CLI falls through to the legacy path, so do we.
                continue
            for slug, entry in skills.items():
                if not isinstance(entry, dict) or not isinstance(slug, str):
                    continue
                skill_dir = _b181_skill_dir(slug, lock_path.parent.parent)
                if skill_dir is not None:
                    seen_dirs.add(str(skill_dir))
                records.append((slug, skill_dir, entry, f"{dot}/lock.json"))
            break

    # Per-skill origin.json - independent of any lock, so a relocated or lock-less install
    # is still covered. Skipped for a skill already contributed by a lock entry above.
    for rel in SKILL_DIRS:
        root = home / rel
        try:
            children = sorted(root.iterdir()) if pathprobe.is_dir(root) else []
        except OSError:
            continue
        for skill_dir in children:
            try:
                if not pathprobe.is_dir(skill_dir) or skill_dir.name.startswith("."):
                    continue
            except OSError:
                continue
            if str(skill_dir) in seen_dirs:
                continue
            for dot in _B181_DOT_DIRS:
                origin = skill_dir / dot / "origin.json"
                # B-767: unlike lock_path above (stat'd from an already-traversable
                # parent), `origin` is stat'd from INSIDE `skill_dir`, which needs
                # traverse permission on `skill_dir` itself -- the chmod-000 case
                # Path.is_file() does not swallow (EACCES).
                if not _safe_is_file(origin, ctx, what=f"'{dot}/origin.json' in a skill dir"):
                    continue
                data = _b181_read_json(origin, partial_out)
                if data is None:
                    continue
                seen_dirs.add(str(skill_dir))
                records.append(
                    (_c680_text(data.get("slug"), None) or skill_dir.name, skill_dir, data,
                     f"{dot}/origin.json")
                )
                break
    return records


_B181_VERSION_RE = re.compile(r"^version\s*:\s*[\"']?([0-9A-Za-z][0-9A-Za-z.+_-]{0,40})",
                              re.MULTILINE)


def _b181_recorded_version(record: dict):
    """The version ClawHub recorded for this install: a lock entry's `version`, or an
    origin.json's `installedVersion` (its own top-level `version` is a schema number).
    The raw string only - `_b181_version_parts` decides whether it is fit to quote."""
    for key in ("version", "installedVersion"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _b181_installed_version(skill_dir: Path):
    """`version:` from the front matter of the skill's own SKILL.md, or None. Bounded read
    of a regular file only; anything unreadable or absent is simply no answer."""
    path = skill_dir / "SKILL.md"
    try:
        if pathprobe.is_symlink(path) or not pathprobe.is_file(path):
            return None
        with open(path, "rb") as fh:
            head = fh.read(8192).decode("utf-8", errors="replace")
    except OSError:
        return None
    lines = head.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    block = []
    for line in lines[1:]:
        if line.strip() == "---":
            break
        block.append(line)
    else:
        return None
    m = _B181_VERSION_RE.search("\n".join(block))
    return m.group(1) if m else None


# A version fit to be quoted in advice: an optional "v", one to four numbers, and a short
# pre-release/build suffix. Anything else (free text, a sentence, control characters, a
# very long string) is never printed.
_B181_VERSION_OK_RE = re.compile(r"v?(\d+(?:\.\d+){0,3})([-+][0-9A-Za-z.-]{0,20})?")
_B181_SLUG_OK_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")


def _b181_version_parts(value):
    """(numbers, suffix, printable) of a plain version, else None."""
    if not isinstance(value, str):
        return None
    m = _B181_VERSION_OK_RE.fullmatch(value.strip())
    if m is None:
        return None
    numbers = tuple(int(p) for p in m.group(1).split("."))
    return numbers, m.group(2) or "", m.group(0).lstrip("v")


def _b181_version_notes(candidates: "list[tuple[str, Path, dict]]") -> str:
    """Neutral facts about the versions, appended AFTER the remediation sentence.

    A newer local copy that replaced a ClawHub install fails the digest comparison just
    like tampering does, and reinstalling then replaces it with the version the record
    describes. This states that fact - and nothing that argues against reinstalling: the
    SKILL.md `version:` is read from the very files that failed the digest check, so a
    tampered skill can declare any version it likes, and the install record cannot tell a
    deliberate newer copy from tampering. Text only: it reads two version strings and
    never touches a record or a digest. A version that is not a plain version is compared
    as "different" without being printed, and a skill name that is not a plain name is not
    printed either.
    """
    notes = []
    for slug, skill_dir, record in candidates[:3]:
        recorded = _b181_recorded_version(record)
        installed = _b181_installed_version(skill_dir)
        if not recorded or not installed:
            continue
        who = f"'{slug}'" if _B181_SLUG_OK_RE.fullmatch(slug) else "the skill"
        rec, inst = _b181_version_parts(recorded), _b181_version_parts(installed)
        if rec is None or inst is None:
            if recorded.strip() == installed.strip():
                continue
            notes.append(
                f"{who}: the install record's version and the SKILL.md version on disk "
                "could not be compared; reinstalling replaces the files on disk with "
                "the recorded version")
            continue
        width = max(len(rec[0]), len(inst[0]))      # 1.0 and 1.0.0 are the same version
        rec_n = rec[0] + (0,) * (width - len(rec[0]))
        inst_n = inst[0] + (0,) * (width - len(inst[0]))
        if rec_n == inst_n and rec[1] == inst[1]:
            continue
        notes.append(
            f"{who}: the install record is for version {rec[2]}, and the SKILL.md on "
            f"disk declares version {inst[2]}; reinstalling replaces the files on disk "
            f"with the recorded version {rec[2]}")
    if not notes:
        return ""
    return (" Version note: " + "; ".join(notes) + ". The version number on disk comes "
            "from the modified files themselves, so it does not show who changed them, "
            "and the install record cannot tell a deliberate newer local copy from "
            "tampering.")


def check_skill_install_tamper(ctx: Context) -> Finding:
    """B181 (B-257) - an installed skill's bytes no longer match the SHA-256 digests
    ClawHub recorded for it at install time.

    FAIL    - a recorded digest disagrees with the file's current bytes: the skill was
              modified after it was installed and verified.
    WARN    - no digest disagrees, but a recorded file is now missing, or a skill is
              installed as a directory symlink (a working-tree link, whose recorded
              hashes cannot meaningfully apply).
    PASS    - at least one recorded digest was checked and every one of them matched.
    UNKNOWN - no install-time digest is recorded anywhere, or every recorded file was
              unreadable / too large to hash, or a record's skill directory could not be
              located. Never a fake PASS (Golden Rule #4).
    """
    partial: list = []
    records = _b181_provenance_records(ctx.home, ctx, partial)
    if not records:
        return _finding(
            "B181",
            UNKNOWN,
            "No ClawHub install records (.clawhub/lock.json or a skill's "
            ".clawhub/origin.json) were found, so there is no recorded install-time hash "
            "to compare the skills on disk against \u2014 post-install modification cannot be "
            "detected either way.",
            "Skills installed through ClawHub record a SHA-256 of their files at install "
            "time. If you installed skills another way, verify their contents against the "
            "upstream source yourself." + (" " + _C680_PARTIAL_FIX if partial else ""),
        )

    tampered: list[str] = []
    missing: list[str] = []
    linked: list[str] = []
    unverifiable: list[str] = []
    drifted: "dict[str, tuple[str, Path, dict]]" = {}   # C-705: slug -> what to compare
    verified = 0
    budget = _B181_MAX_FILES_TOTAL

    for slug, skill_dir, record, source in records:
        recorded, conflicting = _b181_recorded_files(record)
        # A record that disagrees with itself is a tamper signal in its own right, and is
        # reported whether or not the install directory can be located on disk.
        for rel in conflicting:
            tampered.append(f"{slug}: {source} records two different install-time digests "
                            f"for '{rel}' \u2014 the install record contradicts itself")
        if not recorded:
            unverifiable.append(f"{slug}: {source} records no file hashes")
            continue
        if skill_dir is None:
            unverifiable.append(f"{slug}: recorded in {source} but its install directory "
                                "could not be located on disk")
            continue
        try:
            is_link = pathprobe.is_symlink(skill_dir)
        except OSError:
            is_link = False
        if is_link:
            # A whole-directory symlink is the documented way to point an install at a
            # working tree, where a mismatch against the install-time hash is expected and
            # constant. Reported (never silently skipped) rather than FAILed: an attacker
            # gains nothing by choosing this louder path, since editing the files in place
            # is both easier and still caught below as a FAIL.
            linked.append(f"{slug}: installed as a symlink to another directory \u2014 "
                          f"install-time hashes from {source} cannot apply")
            continue
        for rel, expected in recorded:
            if budget <= 0:
                unverifiable.append(f"{slug}: file budget exhausted before all recorded "
                                    "files were hashed")
                break
            budget -= 1
            target = _b181_confined_path(skill_dir, rel)
            if target is None:
                unverifiable.append(f"{slug}: {source} records an unusable path")
                continue
            state, digest = _b181_sha256(target)
            if state == "ok":
                if digest == expected:
                    verified += 1
                else:
                    tampered.append(f"{slug}: '{rel}' does not match the digest recorded "
                                    f"in {source} at install time")
                    drifted.setdefault(slug, (slug, skill_dir, record))
            elif state == "missing":
                missing.append(f"{slug}: '{rel}' is recorded in {source} but is gone")
                drifted.setdefault(slug, (slug, skill_dir, record))
            else:
                unverifiable.append(f"{slug}: '{rel}' could not be hashed ({state})")

    if tampered:
        extra = f" (+{len(tampered) - 6} more)" if len(tampered) > 6 else ""
        return _finding(
            "B181",
            FAIL,
            "Installed skill file(s) no longer match the SHA-256 digests ClawHub recorded "
            "at install time \u2014 they were modified after the skill was installed and "
            "verified: " + "; ".join(tampered[:6]) + extra,
            "Treat the skill as untrusted until you can explain the change. Reinstall it "
            "from ClawHub to restore the verified bytes, and review the modified file "
            "first \u2014 if you did not edit it yourself, something else on this machine "
            "(another agent, another skill, or an attacker) rewrote a skill the agent "
            "auto-loads." + _b181_version_notes(list(drifted.values())),
            evidence=tampered[:6],
        )

    if missing or linked:
        items = missing + linked
        extra = f" (+{len(items) - 6} more)" if len(items) > 6 else ""
        return _finding(
            "B181",
            WARN,
            "No modified skill file was found, but the install-time record could not be "
            "fully matched to what is on disk: " + "; ".join(items[:6]) + extra,
            "A file recorded at install time that is now gone, or a skill directory linked "
            "to a working tree, both mean the bytes running today are not the bytes "
            "ClawHub verified. Reinstall the skill if the change was not deliberate."
            + _b181_version_notes(list(drifted.values())),
            evidence=items[:6],
        )

    if verified and partial:
        return _finding(
            "B181",
            UNKNOWN,
            f"Every install-time digest that could be checked ({verified} file(s)) matches "
            "the bytes on disk, but part of an install record was not read, so post-install "
            "modification cannot be ruled out for what it describes.",
            _C680_PARTIAL_FIX,
            evidence=unverifiable[:6],
        )

    if verified:
        note = (
            f" ({len(unverifiable)} recorded file(s) could not be checked)"
            if unverifiable
            else ""
        )
        return _finding(
            "B181",
            PASS,
            f"Every install-time digest that could be checked matches the bytes on disk "
            f"({verified} file(s) verified against ClawHub's install records){note}.",
            "No action needed.",
            evidence=unverifiable[:6],
        )

    extra = f" (+{len(unverifiable) - 6} more)" if len(unverifiable) > 6 else ""
    return _finding(
        "B181",
        UNKNOWN,
        "ClawHub install records were found but not one recorded digest could be checked "
        "against disk, so post-install modification cannot be ruled in or out: "
        + "; ".join(unverifiable[:6])
        + extra,
        "Check that the installed skill directories are readable, then re-run the audit."
        + (" " + _C680_PARTIAL_FIX if partial else ""),
        evidence=unverifiable[:6],
    )


# ---------- B184 (B-291, ENV-5): which ClawHub issued the supply-chain verdicts we trust ----------
# Three shipped checks consume a verdict that a REGISTRY issues, and none of them ever asked
# WHICH registry issued it:
#   * B135 reads `verification.decision` out of .clawhub/lock.json
#   * B177 reads `clawhubTrustDisposition` out of the state DB
#   * B181 compares on-disk bytes against hashes recorded from the registry's own manifest
# Repoint the registry and all three still report health - on the redirected host's word.
# B181's manifest leg is the sharpest case: the digests it verifies against were written by
# whoever served the artifact, so they match by construction. The audit does not merely go
# quiet; it affirmatively PASSes supply-chain checks whose evidence the redirect supplied.
#
# **Scope, stated exactly (Golden Rule #4, and the honest-labelling rule).** This check
# CLOSES the detection half only. Detecting the redirect is fully local: the endpoint each
# skill was actually installed from is persisted on disk. Deciding whether the redirected
# host serves malicious skills would require resolving and contacting it, which this tool
# does not and must not do (Golden Rule #1). So a WARN here says "these verdicts came from a
# host that is not the public ClawHub" - never "that host is malicious". It cannot be
# inferred from anything read here, and no output may imply it.
#
# Grounded against the installed OpenClaw dist:
#   * clawhub-DxyvW6TD.js:16 DEFAULT_CLAWHUB_URL = "https://clawhub.ai"
#   * :37 normalizeBaseUrl() - `OPENCLAW_CLAWHUB_URL || CLAWHUB_URL || DEFAULT`, then
#     `.replace(/\/+$/, "")`. :336 resolveClawHubBaseUrl() is a thin alias, so EVERY
#     consumer inherits the override. :339 isDefaultClawHubBaseUrl() is exactly the
#     normalized-string comparison mirrored below.
#   * :17/:41 the sibling GitHub codeload ladder -
#     `OPENCLAW_CLAWHUB_GITHUB_CODELOAD_BASE_URL || CLAWHUB_GITHUB_CODELOAD_BASE_URL ||
#     "https://codeload.github.com"` - is where a github-sourced install's BYTES come from,
#     so covering only the API ladder would leave a trivially equivalent bypass.
#   * status-WbH6V7lU.js:1245 and :1258 write `registry: resolveClawHubBaseUrl(...)` into
#     BOTH the per-skill .clawhub/origin.json AND workspace/.clawhub/lock.json. That is the
#     primary evidence source: an on-disk, agent-written record of where each skill ACTUALLY
#     came from, which survives the environment variable being unset again.
#   * :1235 gates only `verificationVersion` on `installKind === "github"`; `registry` is
#     written unconditionally and GitHub provenance goes to the SEPARATE `sourceUrl` key. So
#     a github-sourced install still records the canonical registry - flagging it would be a
#     false positive, and there is a pinned fixture for exactly that case.
#   * host-env-security-CWC2ZCy4.js:317-322 blockedOverridePrefixes is exactly
#     ["GIT_CONFIG_", "NPM_CONFIG_", "CARGO_REGISTRIES_", "TF_VAR_"] - zero CLAWHUB/OPENCLAW_
#     entries - so the state-dir dotenv loader does NOT filter these vars, even though
#     dotenv-eb21SB3p.js:177-185 blocks the same "CLAWHUB_"/"OPENCLAW_CLAWHUB_" prefixes in a
#     WORKSPACE .env. A redirect written to ~/.openclaw/.env therefore persists across
#     restarts, which is why the dotenv leg is read at all.
#
# WARN, never FAIL. A self-hosted or enterprise ClawHub mirror is a real, intentional,
# disclosed deployment, and a FAIL would punish it - the same reasoning that makes B157 WARN
# on a non-registry source and that backs the private-registry allowlist in _mcp.py. scored
# is False for the same reason: "not the public host" is a fact to confirm, not a proven
# misconfiguration, and it must not move the grade.
_B184_CANONICAL_REGISTRY_HOST = "clawhub.ai"
_B184_CANONICAL_CODELOAD_HOST = "codeload.github.com"

# Both env ladders, in the dist's own precedence order. Omitting the bare fallbacks would
# make the check bypassable by setting the second variable in each pair instead of the first.
_B184_REGISTRY_ENV_VARS = ("OPENCLAW_CLAWHUB_URL", "CLAWHUB_URL")
_B184_CODELOAD_ENV_VARS = (
    "OPENCLAW_CLAWHUB_GITHUB_CODELOAD_BASE_URL",
    "CLAWHUB_GITHUB_CODELOAD_BASE_URL",
)
# The *_TOKEN ladder (OPENCLAW_CLAWHUB_TOKEN / CLAWHUB_TOKEN / CLAWHUB_AUTH_TOKEN,
# clawhub-DxyvW6TD.js:57) is deliberately NOT read here: SECRET_KEY_RE already matches those
# names, and a credential is a different concern from an endpoint. Do not double-count it.


def _b184_is_canonical(raw, canonical_host: str) -> "bool | None":
    """Is *raw* the canonical public endpoint? None when it is not a usable URL string.

    Mirrors ``normalizeBaseUrl`` (clawhub-DxyvW6TD.js:37-38) - trailing slashes are stripped
    before comparison - but is deliberately MORE permissive in two ways, because each extra
    acceptance can only remove a false positive and cannot let a redirect through:

      * scheme and host are compared case-insensitively. ``https://ClawHub.ai`` is the same
        host by DNS; the dist's exact string compare would call it non-default, and WARNing
        on letter case would be a finding about typography, not about where bytes come from.
      * a bare trailing "/" path is equivalent to no path.

    Anything else - a different host, ANY userinfo or port or path, or a downgrade to
    ``http://`` - is not canonical. A scheme downgrade is a real interception vector and a
    userinfo prefix (``https://clawhub.ai@evil.example``) is the classic look-alike, so
    neither may be waived.

    Values carrying whitespace or control characters are refused OUTRIGHT rather than
    parsed. ``urlsplit`` strips ASCII tab/newline before parsing (bpo-43882), and pinning the
    verdict to a stdlib normalization detail that has moved across Python versions is exactly
    the 3.9-vs-3.12 hazard that has flipped a verdict in this project before. Refusing them
    makes the answer identical on every interpreter, and a control character in a registry
    URL is never legitimate anyway.
    """
    from urllib.parse import urlsplit  # noqa: PLC0415

    if not isinstance(raw, str):
        return None
    value = raw.strip()
    if not value:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return False
    try:
        parts = urlsplit(value.rstrip("/"))
    except ValueError:
        return False
    if parts.scheme.lower() != "https":
        return False
    if parts.username or parts.password:
        return False
    try:
        if parts.port is not None:
            return False
    except ValueError:
        return False
    if (parts.hostname or "").lower() != canonical_host:
        return False
    return not (parts.path or parts.query or parts.fragment)


def check_clawhub_registry_provenance(ctx: Context) -> Finding:
    """B184 (B-291, ENV-5) - which ClawHub issued the supply-chain verdicts B135/B177/B181
    report on.

    WARN    - a skill records a non-canonical registry, or a persistent environment override
              repoints the registry/codeload endpoint. Never FAIL: a self-hosted or
              enterprise mirror is legitimate and disclosed.
    PASS    - every endpoint observed is the public ClawHub.
    UNKNOWN - nothing recorded the endpoint and no override was observable, so the issuer of
              those verdicts cannot be determined either way (Golden Rule #4). Also
              UNKNOWN, ``engine_degraded=True`` (B-657), when a global dotenv file WAS
              read but exceeded the collector's byte cap (``ctx.dotenv_truncated``) - a
              registry/codeload override past the cut would not have been seen, so a PASS
              built only from lock.json's settled, past-tense provenance would overclaim
              that the NEXT install/update is safe from repointing too.

    Evidence is taken in the order of how well it describes the AUDITED subject:

    1. The ``registry`` recorded per skill in ``.clawhub/lock.json`` /
       ``.clawhub/origin.json``. This is the strongest source and the only retrospective
       one: it is what the agent itself wrote at install time, it names the host that issued
       the verdicts already on disk, and it survives the environment variable being unset.
    2. ``~/.openclaw/.env`` / ``~/.config/openclaw/gateway.env``, which OpenClaw loads into
       ``process.env`` at startup - a redirect that persists across restarts and applies to
       the NEXT install or update.
    3. This process's own environment, and only when the audited home is this user's own.
       ``dotenv_override`` already applies that gate; it is the weakest evidence, because
       the auditor's process environment is not necessarily the agent's.

    A shell ``export`` in the terminal that launched an already-running agent leaves no
    on-disk trace and is not visible from here. That residual is a false NEGATIVE - it can
    only make this check too quiet, never too loud.
    """
    from ..collector import dotenv_override  # noqa: PLC0415

    recorded_bad: "list[str]" = []
    env_bad: "list[str]" = []
    observed_canonical = 0

    partial: list = []
    for slug, _skill_dir, record, source in _b181_provenance_records(ctx.home, ctx, partial):
        if not isinstance(record, dict):
            continue
        verdict = _b184_is_canonical(record.get("registry"), _B184_CANONICAL_REGISTRY_HOST)
        if verdict is None:
            continue
        if verdict:
            observed_canonical += 1
        else:
            recorded_bad.append(
                f"{slug}: installed from {record.get('registry')!r}, recorded in {source}"
            )

    for names, host, what in (
        (_B184_REGISTRY_ENV_VARS, _B184_CANONICAL_REGISTRY_HOST, "the ClawHub API endpoint"),
        (
            _B184_CODELOAD_ENV_VARS,
            _B184_CANONICAL_CODELOAD_HOST,
            "the GitHub codeload endpoint that serves skill archives",
        ),
    ):
        for name in names:
            raw, origin = dotenv_override(ctx, name)
            verdict = _b184_is_canonical(raw, host)
            if verdict is None:
                continue
            if verdict:
                observed_canonical += 1
            else:
                env_bad.append(
                    f"{name}={raw!r} ({_detail_path(origin, ctx.home)}) repoints {what}"
                )
            # The dist's ladder is first-non-empty-wins, so a set variable makes the rest of
            # its own pair unreachable. Reporting the shadowed one too would be a finding
            # about a value the product never reads.
            break

    if recorded_bad or env_bad:
        items = recorded_bad + env_bad
        extra = f" (+{len(items) - 6} more)" if len(items) > 6 else ""
        return _finding(
            "B184",
            WARN,
            "Skills are installed from, or updates are pointed at, a ClawHub endpoint other "
            "than the public https://clawhub.ai: "
            + "; ".join(items[:6])
            + extra
            + ". This matters beyond the endpoint itself: the supply-chain verdicts this "
            "report relies on are issued BY that host \u2014 the install decision B135 reads, "
            "the plugin trust disposition B177 reads, and the install-time file digests "
            "B181 verifies against all come from whoever served the skill. A PASS on those "
            "three checks is that host's assurance, not an independent one.",
            "If this is your organisation's own ClawHub mirror, nothing is wrong \u2014 record "
            "that it is expected, and read B135/B177/B181 as statements about your mirror. "
            "If you did not configure it, treat it as a supply-chain incident: find what "
            "set it (check ~/.openclaw/.env and any agent or skill able to write there), "
            "restore the default endpoint, and reinstall the affected skills so their "
            "verification records are re-issued by the public registry. This check reports "
            "only WHERE the skills came from \u2014 it does not and cannot judge whether that "
            "host served anything malicious, which would need a network lookup this tool "
            "deliberately never makes.",
            evidence=items[:6],
        )

    if ctx.dotenv_truncated:
        # B-657 (C-135 round 2, adversarial review): `observed_canonical` mixes lock.json
        # records (settled, past-tense provenance for ALREADY-installed skills) with
        # THIS run's env-var check (whether a CURRENT override would repoint the NEXT
        # install/update). A global dotenv file the collector read but truncated at its
        # byte cap can hide a non-canonical OPENCLAW_REGISTRY_URL/_CODELOAD_URL past the
        # cut while lock.json records alone still make `observed_canonical` truthy - so a
        # PASS below would claim the registry question is settled when the env leg was
        # never actually resolved, present-but-unread rather than genuinely clean.
        return _finding(
            "B184",
            UNKNOWN,
            "A persistent endpoint override could not be fully checked: a global dotenv "
            "file OpenClaw loads at startup was read but exceeded the collector's byte "
            "cap, so a ClawHub registry or GitHub codeload override past the cut would "
            "not have been seen. Whether the next skill install/update would be repointed "
            "away from the public registry cannot be determined"
            + (
                f" (recorded provenance for {observed_canonical} existing "
                "record(s)/setting(s) is still the public registry)"
                if observed_canonical else ""
            )
            + ".",
            "Keep OpenClaw's global dotenv files (~/.openclaw/.env, "
            "~/.config/openclaw/gateway.env) under the collector's size cap, then "
            "re-run the audit.",
            engine_degraded=True,
        )

    if partial and observed_canonical:
        return _finding(
            "B184",
            UNKNOWN,
            f"Every recorded ClawHub endpoint that was read ({observed_canonical} "
            "record(s)/setting(s)) is the public https://clawhub.ai, but part of an install "
            "record was not read.",
            _C680_PARTIAL_FIX,
        )

    if observed_canonical:
        return _finding(
            "B184",
            PASS,
            f"Every recorded ClawHub endpoint is the public https://clawhub.ai "
            f"({observed_canonical} record(s)/setting(s) checked), so the supply-chain "
            f"verdicts B135, B177 and B181 report on were issued by the public registry.",
            "No action needed.",
        )

    return _finding(
        "B184",
        UNKNOWN,
        "No ClawHub install record (.clawhub/lock.json or a skill's .clawhub/origin.json) "
        "recorded which registry it came from, and no persistent endpoint override was "
        "readable, so it cannot be determined which host issued the supply-chain verdicts "
        "that B135, B177 and B181 report on.",
        "If skills were installed some other way, confirm for yourself where they came "
        "from. Running the audit on the machine and account the agent runs as, with no "
        "--home argument, also lets the persistent override locations be checked."
        + (" " + _C680_PARTIAL_FIX if partial else ""),
    )


# ---------- B182 (B-259): ClawHub CLI token store - presence + permissions ----------
# The ClawHub CLI stores a long-lived API token in a PLAINTEXT JSON file at documented,
# fixed paths OUTSIDE the OpenClaw home. C015 is rooted at the OpenClaw home and therefore
# never reaches it, and nothing else checked its permissions - so the credential that can
# publish new versions of the user's OWN skills sat entirely unaudited. Any agent or skill
# that can read files gets a supply-chain pivot from it: push a malicious version and it
# lands on every install.
#
# Grounded against the installed CLI (clawhub@0.22.0, dist/config.js getGlobalConfigPath()
# + resolveConfigPath(), and dist/homedir.js resolveHome()):
#   * $CLAWHUB_CONFIG_PATH / $CLAWDHUB_CONFIG_PATH override everything, as an exact path.
#     B-291: OpenClaw's OWN embedded ClawHub client reads the same token store through a
#     THREE-rung ladder whose first rung the standalone CLI does not have -
#     `OPENCLAW_CLAWHUB_CONFIG_PATH || CLAWHUB_CONFIG_PATH || CLAWDHUB_CONFIG_PATH`
#     (dist/clawhub-DxyvW6TD.js:49, resolveClawHubConfigPaths). It has HIGHER precedence
#     than both vars grounded above, so a store relocated with it was invisible to this
#     check - a silent miss, since an unfound store reports UNKNOWN rather than FAIL.
#   * darwin  -> <home>/Library/Application Support/clawhub/config.json
#   * $XDG_CONFIG_HOME set -> $XDG_CONFIG_HOME/clawhub/config.json
#   * win32   -> %APPDATA%/clawhub/config.json
#   * default -> <home>/.config/clawhub/config.json
#   Every one of those has a legacy `clawdhub/` sibling that resolveConfigPath() falls back
#   to, so both names are checked (Golden Rule #6).
# The file's shape is `{registry: string, token?: string}` (dist/schema/schemas.js
# GlobalConfigSchema); the CLI reads the credential as `cfg?.token`
# (dist/cli/authToken.js). The CLI itself writes the file 0600 and re-chmods it on every
# write ("This protects API tokens from being read by other users", dist/config.js
# writeGlobalConfig), so anything looser is a real deviation, not a default.
#
# §8 doctrine: the token VALUE is never read into a reported string, never logged, and
# never placed in evidence. Only its PRESENCE (a non-empty string under the `token` key)
# and the file's mode are used.
_B182_DIR_NAMES = ("clawhub", "clawdhub")
_B182_ENV_OVERRIDES = (
    # Precedence order, highest first (dist/clawhub-DxyvW6TD.js:49). Order is documentary
    # here - every candidate that exists on disk is examined, so a lower rung can never
    # mask a higher one.
    "OPENCLAW_CLAWHUB_CONFIG_PATH",
    "CLAWHUB_CONFIG_PATH",
    "CLAWDHUB_CONFIG_PATH",
)


def _b182_audits_this_users_own_home(ctx: Context) -> bool:
    """True when ctx.home is THIS process's own OpenClaw profile directory.

    The process environment describes where *this* user's ClawHub CLI keeps its token. It
    therefore only describes the audited home when that home is this user's real one. Under
    a fixture scan or an explicit ``--home``, the audited home belongs to someone else, and
    letting $XDG_CONFIG_HOME / $CLAWHUB_CONFIG_PATH steer the scan would attribute the
    auditor's own token store to the audited home - a false-positive FAIL driven purely by
    the environment the tool happens to run in (Golden Rule #5).

    The gate mirrors the collector's `_read_installed_skills` (B-161), which reaches
    ``~/.agents/skills`` on exactly the same condition and for exactly the same reason:
    "fixture/custom --home scans must remain hermetic and never absorb unrelated skills".

    B-281 moved the body to ``collector.audits_this_users_own_home`` so the B-282 dotenv
    reader shares ONE definition of this predicate rather than growing a second copy that
    can drift. Behaviour is unchanged; this remains the name the B182 code path uses.
    """
    from ..collector import audits_this_users_own_home  # noqa: PLC0415

    return audits_this_users_own_home(ctx.home)


def _b182_candidate_stores(ctx: Context) -> "list[Path]":
    """Every plausible ClawHub CLI token-store path, deduplicated, in CLI precedence order.

    The user's home is taken from ``ctx.home.parent`` (ctx.home is the OpenClaw home, so its
    parent is ``~``) - the same idiom B150 uses to reach ``~/.config``.

    The environment-driven locations ($CLAWHUB_CONFIG_PATH / $CLAWDHUB_CONFIG_PATH /
    $XDG_CONFIG_HOME / %APPDATA%) are absolute paths with no relationship to the audited
    home, so they are consulted ONLY when auditing this user's own home
    (`_b182_audits_this_users_own_home`). That keeps a `--home`/fixture scan hermetic and
    reproducible regardless of the environment it runs in, while a real self-audit still
    follows the CLI's full precedence ladder and so cannot miss a genuinely relocated store.

    Unlike the CLI, which resolves exactly ONE location for the platform it is running on,
    every candidate is considered here: a store left behind by another layout is still an
    exposed credential. A path that does not exist contributes nothing, so widening the
    candidate set cannot manufacture a finding.
    """
    home = ctx.home.parent
    roots: "list[Path]" = []

    parents = [
        home / "Library" / "Application Support",  # darwin
        home / ".config",                          # POSIX default
    ]

    if _b182_audits_this_users_own_home(ctx):
        for var in _B182_ENV_OVERRIDES:
            raw = os.environ.get(var)
            if raw and raw.strip():
                roots.append(Path(raw.strip()))  # an exact FILE path, not a directory
        for var in ("XDG_CONFIG_HOME", "APPDATA"):
            raw = os.environ.get(var)
            if raw and raw.strip():
                parents.append(Path(raw.strip()))

    out: "list[Path]" = []
    seen: set = set()
    for path in roots + [p / name / "config.json" for p in parents for name in _B182_DIR_NAMES]:
        key = str(path)
        if key not in seen:
            seen.add(key)
            out.append(path)
    return out


def _b182_readable_by_others(st) -> "bool | None":
    """Is this file readable by someone OTHER than its owner?

    True  - world-readable, or group-readable with a group that has other members.
    False - owner-only in effect (including the user-private-group / umask-002 case,
            where group-read is not actually exploitable by anyone - B-189's precedent).
    None  - not determinable (non-POSIX: Windows uses NTFS ACLs, so st_mode is meaningless
            there and must never produce a mode-based finding).
    """
    if not _shared._is_posix():
        return None
    mode = st.st_mode & 0o777
    if mode & 0o004:
        return True
    if mode & 0o040:
        return _shared._group_has_other_members(st.st_gid, st.st_uid) is not False
    return False


def check_clawhub_token_store(ctx: Context) -> Finding:
    """B182 (B-259) - the ClawHub CLI's plaintext API-token store, and who can read it.

    FAIL    - a store holds a token and is readable by someone other than its owner.
    WARN    - a store holds a token and is owner-only, but its directory is writable by
              others (the file can be swapped or removed out from under the CLI).
    PASS    - a store exists with no token in it, or holds one that only its owner can read.
    UNKNOWN - no store found, or one was found but could not be read/parsed. Never a fake
              PASS (Golden Rule #4).

    The token value itself is never read into a message, logged, or placed in evidence -
    only whether the `token` key holds a non-empty string (§8).
    """

    exposed: list[str] = []
    swappable: list[str] = []
    safe: list[str] = []
    tokenless: list[str] = []
    unreadable: list[str] = []
    found_any = False
    partial = False

    for store in _b182_candidate_stores(ctx):
        try:
            if not pathprobe.is_file(store):
                continue
        except OSError:
            continue
        found_any = True
        try:
            data, elided = _loads_shallow(store.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            unreadable.append(f"{store}: present but could not be read or parsed")
            continue
        if not isinstance(data, dict):
            unreadable.append(f"{store}: present but is not a JSON object")
            continue

        # PRESENCE only - the value is never bound to a reported string (§8).
        raw_token = data.get("token")
        has_token = isinstance(raw_token, str) and bool(raw_token.strip())
        if not has_token:
            if elided:
                unreadable.append(
                    f"{store}: no token in the part that was read, but part of the file "
                    "was not read"
                )
                partial = True
            else:
                tokenless.append(f"{store}: no token stored")
            continue

        try:
            st = store.stat()
        except OSError:
            unreadable.append(f"{store}: holds a token but its permissions are unreadable")
            continue

        others_can_read = _b182_readable_by_others(st)
        if others_can_read is None:
            unreadable.append(
                f"{store}: holds a token; POSIX mode bits are not meaningful on this "
                "platform, so its permissions could not be assessed"
            )
            continue
        mode = oct(st.st_mode & 0o777)[-3:]
        if others_can_read:
            exposed.append(f"{store}: holds a ClawHub API token and is mode {mode}")
            continue

        dir_writable = False
        try:
            dir_writable = _writable_by_others(store.parent.stat())
        except OSError:
            pass
        if dir_writable:
            swappable.append(
                f"{store}: token file is owner-only (mode {mode}) but its directory is "
                "writable by others"
            )
        elif elided:
            unreadable.append(
                f"{store}: holds a token, mode {mode} (owner-only), but part of the file "
                "was not read"
            )
            partial = True
        else:
            safe.append(f"{store}: holds a ClawHub API token, mode {mode} (owner-only)")

    if exposed:
        return _finding(
            "B182",
            FAIL,
            "A ClawHub CLI API token is stored in plaintext in a file other users on this "
            "machine can read: " + "; ".join(exposed[:4]) + ". That token can publish new "
            "versions of your own skills, so anything able to read it \u2014 another agent, "
            "another skill, any local account \u2014 gains a supply-chain pivot onto every "
            "install of them.",
            "Restrict the file to its owner (`chmod 600` on the path above; the ClawHub CLI "
            "writes it 0600 itself, so a looser mode means something changed it). If you "
            "cannot rule out that it was read, revoke the token and log in again to mint a "
            "fresh one.",
            evidence=exposed[:4],
        )

    if swappable:
        return _finding(
            "B182",
            WARN,
            "A ClawHub CLI API token file is owner-only, but the directory holding it is "
            "writable by others, so the file can be replaced or removed: "
            + "; ".join(swappable[:4]),
            "Restrict the containing directory to its owner (`chmod 700`); the ClawHub CLI "
            "creates it 0700 itself.",
            evidence=swappable[:4],
        )

    if safe or tokenless:
        detail = (
            "The ClawHub CLI token store is present and only its owner can read it: "
            + "; ".join(safe[:4])
            if safe
            else "A ClawHub CLI config was found with no API token stored in it: "
            + "; ".join(tokenless[:4])
        )
        return _finding(
            "B182",
            PASS,
            detail + ".",
            "No action needed. This credential lives outside the OpenClaw home, so keep it "
            "owner-only \u2014 it publishes skills, and nothing in OpenClaw's own config "
            "protects it.",
            evidence=(safe + tokenless)[:4],
        )

    if found_any or unreadable:
        return _finding(
            "B182",
            UNKNOWN,
            "A ClawHub CLI config file was found but its token state or permissions could "
            "not be determined: " + "; ".join(unreadable[:4]),
            "Check the file manually \u2014 it holds a token that can publish new versions of "
            "your skills, and it should be readable only by you."
            + (" " + _C680_PARTIAL_FIX if partial else ""),
            evidence=unreadable[:4],
        )

    return _finding(
        "B182",
        UNKNOWN,
        "No ClawHub CLI token store was found at any of its documented locations, so "
        "whether a publish-capable API token is sitting in plaintext on this machine "
        "could not be determined.",
        "If you use the ClawHub CLI, confirm its config file is readable only by you \u2014 it "
        "lives outside the OpenClaw home, so nothing in OpenClaw's own configuration "
        "protects it.",
    )


#: OpenClaw's OWN migration-doctor marker for a legacy per-channel allow-sender store
#: (dist-grounded: state-migrations.doctor's `ALLOW_FROM_SUFFIX`, C-409).
_LEGACY_ALLOWFROM_SUFFIX = "-allowFrom.json"


def check_legacy_state_migration_pending(ctx: Context) -> Finding:
    """B356 (C-409) - unmigrated legacy runtime-state files OpenClaw's own doctor still
    checks the presence of.

    Grounded against the installed dist (openclaw@2026.9.3, not the recon notes, which
    predate both of these moves): `credentials/<channel>-allowFrom.json` and
    `identity/device-auth.json` are BOTH legacy-only presence markers now -
    `state-migrations.doctor` and `device-auth-store` read them only to detect an
    unmigrated install, never as live-authoritative state. The modern allow-sender
    mechanism lives entirely in `openclaw.json` (`channels.<name>.allowFrom` and its
    nested `groupAllowFrom`/per-group/per-topic variants - see `checks/_agents.py`'s
    `groupAllowFrom`-wins-for-groups handling and `checks/_capability.py`'s `dmPolicy`/
    `groupPolicy` reading, which already model that shape); device-auth tokens now live
    in a SQLite DB - the state DB before OpenClaw 2026.11.5, and from 2026.11.5 the client
    credential store `client/credentials.sqlite` (`device_auth_tokens`/
    `gateway_origin_device_tokens`).

    So this is not "an attacker added a sender ID" - it is "this install has not run
    `openclaw doctor --fix`", and for the device-auth file specifically that carries an
    unusually sharp consequence: OpenClaw's own `assertNoLegacyDeviceAuth` makes the
    GATEWAY ITSELF refuse to start while that file is present.

    Filename presence only (§8) - this never opens either file. An allow-sender list or
    a device-auth token is exactly the kind of content this tool must never read, and
    doesn't need to: the file's mere existence is the whole signal.

    WARN    - a legacy file is present.
    PASS    - neither is present.
    UNKNOWN - the credentials/ directory exists but could not be listed.

    B-661: exempt from the "23 checks PASS on an unread config" audit. This check
    never reads ``ctx.config`` - both loci are filenames under ``ctx.home``
    (``credentials/*-allowFrom.json``, ``identity/device-auth.json``), checked by
    presence alone regardless of whether openclaw.json was found or parsed.
    """
    found: list[str] = []
    unreadable: list[str] = []

    cred_dir = ctx.home / "credentials"
    if pathprobe.is_dir(cred_dir):
        try:
            entries = list(cred_dir.iterdir())
        except OSError:
            unreadable.append("credentials/ is present but could not be listed")
            entries = []
        for entry in entries:
            try:
                legacy_entry = entry.name.endswith(_LEGACY_ALLOWFROM_SUFFIX) and pathprobe.is_file(entry)
            except OSError:
                # C-727: credentials/ can be listed but not searched, so an entry cannot be stat'ed.
                note = "credentials/ is present but its entries could not be examined"
                if note not in unreadable:
                    unreadable.append(note)
                continue
            if legacy_entry:
                channel = entry.name[: -len(_LEGACY_ALLOWFROM_SUFFIX)]
                found.append(
                    f"credentials/{channel}{_LEGACY_ALLOWFROM_SUFFIX} "
                    "(legacy per-channel allow-sender store)"
                )

    device_auth = ctx.home / "identity" / "device-auth.json"
    try:
        if pathprobe.is_file(device_auth):
            found.append("identity/device-auth.json (legacy device-auth store)")
    except OSError:
        # C-727: identity/ cannot be entered; a legacy file found elsewhere still WARNs.
        unreadable.append("identity/ is present but could not be read")

    if found:
        found.sort()
        return _finding(
            "B356",
            WARN,
            "Legacy pre-migration runtime-state file(s) present, which OpenClaw's own "
            "migration checks still look for: " + "; ".join(found) + ". Their presence "
            "means `openclaw doctor --fix` has not migrated this install onto "
            "current-generation state \u2014 for the device-auth file specifically, the "
            "gateway refuses to start at all until it is migrated away.",
            "Stop the OpenClaw gateway and run `openclaw doctor --fix` to migrate this "
            "legacy state, then confirm the file(s) above are gone."
            + (
                # C-805: on 2026.11.5 and later a retired state file no longer stops Doctor
                # (see `_DOCTOR_MIGRATES_RETIRED_STATE_MIN`); a retired config key still does.
                " On OpenClaw 2026.11.5 and later Doctor still stops first if the config "
                "holds a retired pre-July-2026 key, and names the release to install first, "
                "so follow that message before retrying. In the usual case retired state files "
                "no longer stop it: for older cron state, OAuth credential sidecars, JSON "
                "delivery queues and a legacy plugin install index, OpenClaw's own message "
                "says to run `openclaw doctor --fix`, which migrates or archives them. It "
                "still stops on the cron files at a custom `cron.store` path while the config "
                "itself does not parse (fix the config first), and on a retired file it "
                "cannot read (restore access to it)."
                if _doctor_migrates_retired_state(ctx) else
                # C-686: EXECUTED on 2026.10.2 -- Doctor's preflight (`prepareDoctorConfigRecovery`)
                # throws before it migrates anything when the config holds a key from the
                # vendor's retired list or the state tree holds a retired file (OAuth
                # sidecars, cron state, JSON delivery queues; from 2026.10.4 only a sidecar a
                # legacy auth-profiles.json still references -- an unreferenced one is kept
                # and blocks nothing, executed in tests/test_c686_doctor_advice_grounding.py).
                # The allowFrom and device-auth
                # files themselves are on none of those lists. The legacy plugin install
                # index is NOT a Doctor stop: Doctor only warns and leaves it unchanged
                # (refusal code `unsupported-plugin-install-index`, message names 2026.9.5),
                # while `openclaw update` refuses it (`assertNoRetiredStateFiles("Plugin
                # install index", ...)`, names 2026.9.7).
                f" On OpenClaw 2026.10.1 and later Doctor stops first, before it migrates "
                "these files, if it finds a retired pre-July-2026 config key or state file "
                "(older OAuth credential sidecars that a legacy auth file still references, cron "
                "state or JSON delivery queues); it "
                f"then names the release to install first (OpenClaw "
                f"{_RETIRED_STATE_BRIDGE_VERSION} for a state file), so follow that message "
                "before retrying. A legacy plugin install index is different: Doctor only "
                "warns and leaves it unchanged (naming OpenClaw 2026.9.5), while `openclaw "
                "update` refuses it (naming OpenClaw "
                f"{_RETIRED_STATE_BRIDGE_VERSION})."
                if _doctor_refuses_retired_formats(ctx) else ""
            ),
            evidence=found,
        )
    if unreadable:
        return _finding(
            "B356",
            UNKNOWN,
            "Could not fully check for legacy pre-migration runtime-state files: "
            + "; ".join(unreadable) + ".",
            "Ensure ~/.openclaw/credentials/ is owner-readable, or check manually for "
            "*-allowFrom.json files there and for identity/device-auth.json.",
        )
    return _finding(
        "B356",
        PASS,
        "No legacy pre-migration runtime-state files found (checked for "
        "credentials/*-allowFrom.json and identity/device-auth.json).",
        "No action needed.",
    )


# C-701: from OpenClaw 2026.10.2 the supervisor restart handoff is a row of the state database
# (`gateway_restart_handoff`) and the dist never touches `gateway-supervisor-restart-
# handoff.json`. 2026.10.2 is the ONE build whose dist was read for this (`restart-handoff-*.mjs`:
# the table is read through `readGatewayRestartHandoffSync`, written and removed through the
# state-DB transaction path, and no code names the JSON file). The table is known to be declared
# by 2026.9.1 (this repo's `tests/vendor_state_tables.txt`), but that its readers had already
# replaced the file then was not read, so no earlier build is claimed. Keyed on the INSTALLED
# build only -- a config stamp survives a downgrade and travels with a copied config. An older,
# pre-release or unseen build keeps today's JSON-file answer.
_RESTART_HANDOFF_IN_STATE_DB_MIN = (2026, 10, 2)
_RESTART_HANDOFF_SERIES_YEAR = 2026
_RESTART_HANDOFF_FILE = "gateway-supervisor-restart-handoff.json"
# OpenClaw writes a handoff that expires within 60 s of creation and rejects a longer one
# (GATEWAY_RESTART_HANDOFF_TTL_MS); a row expiring more than this far ahead of now was not
# written by it, whatever the clock skew.
_RESTART_HANDOFF_MAX_AHEAD_MS = 10 * 60 * 1000


def _restart_handoff_lives_in_state_db(ctx: Context) -> bool:
    """True only for a calendar release (three or more numeric parts) at or after
    ``_RESTART_HANDOFF_IN_STATE_DB_MIN``. No installed version, a pre-release string
    (``_numeric_version`` orders it as None) or a two-part version is False."""
    installed = _numeric_version(getattr(ctx, "installed_dist_version", None))
    return bool(
        installed is not None
        and len(installed) >= 3
        and installed[0] >= _RESTART_HANDOFF_SERIES_YEAR
        and tuple(installed[:3]) >= _RESTART_HANDOFF_IN_STATE_DB_MIN
    )


def _restart_handoff_state_db_finding(ctx: Context, leftover_file: bool) -> "Finding | None":
    """B357 on a build that keeps the handoff in the state DB: answer from the table.

    Returns None when the collector did not find the table (no state DB, a capped listing,
    or a DB that has no ``gateway_restart_handoff``) -- the layout is then not shown to be in
    use under this home, so the caller keeps today's JSON-file answer. A state DB that exists
    but could not be read (corrupt, locked, a symlink, a directory, a view posing as the
    table) is UNKNOWN, never that fallback. The leftover file is never opened here: this
    build does not read it, so its content cannot decide anything.

    What the 2026.10.2 dist proves about an EXPIRED row, and all this text claims: the read
    path (`readGatewayRestartHandoffSync`, used by startup, doctor and status) returns nothing
    once ``now >= expires_at``, so OpenClaw does not act on it; the row is deleted only by
    `consumeGatewayRestartHandoffSync` (the hidden `gateway restart-handoff consume` command)
    and by the one-time legacy state-migration repair. Nothing there clears it on an ordinary
    restart, so a stale row is a leftover that may or may not reflect an interrupted restart.
    """
    import time as _time
    from datetime import datetime

    retired = (
        f"{_RESTART_HANDOFF_FILE} is a retired state file left over from an older OpenClaw "
        "build. This build keeps the handoff in its state database and no longer reads that "
        "file, so it is not a crash marker."
    )
    if getattr(ctx, "restart_handoff_parse_error", False):
        return _finding(
            "B357",
            UNKNOWN,
            "OpenClaw keeps the supervisor restart handoff in its state database, and that "
            "table could not be read \u2014 cannot determine whether a restart is stuck.",
            "Make state/openclaw.sqlite owner-readable and not locked (or a regular file), "
            "then re-run.",
        )
    if not getattr(ctx, "restart_handoff_read", False):
        return None

    expiries = list(getattr(ctx, "restart_handoff_expires_at_ms", None) or [])
    if any(isinstance(e, bool) or not isinstance(e, (int, float)) for e in expiries):
        return _finding(
            "B357",
            UNKNOWN,
            "OpenClaw's state database holds a supervisor restart handoff whose expiry is not "
            "a readable timestamp \u2014 cannot determine whether a restart is stuck.",
            "Review the gateway_restart_handoff table manually.",
        )
    fix_tail = f" Separately, {retired}" if leftover_file else ""
    if not expiries:
        return _finding(
            "B357",
            PASS,
            "No restart handoff is recorded in OpenClaw's state database."
            + (f" {retired}" if leftover_file else ""),
            "No action needed." + (" The leftover file can be deleted." if leftover_file else ""),
        )
    first = min(expiries)
    try:
        label = datetime.fromtimestamp(first / 1000.0).isoformat(timespec="seconds")
    except (ValueError, OSError, OverflowError):
        return _finding(
            "B357",
            UNKNOWN,
            "OpenClaw's state database holds a supervisor restart handoff whose expiry "
            f"({first!r}) is not a parseable timestamp \u2014 cannot determine whether a "
            "restart is stuck.",
            "Review the gateway_restart_handoff table manually.",
        )
    # OpenClaw itself treats a handoff as expired once now >= expires_at and then ignores it;
    # the row stays until the consume command or the migration removes it, so an expired row
    # is a leftover, not proof of a failed restart. `time.time()`, never `datetime.now()`: see
    # the B357 docstring on the clock-frozen fingerprint test.
    now_ms = _time.time() * 1000.0
    if first - now_ms > _RESTART_HANDOFF_MAX_AHEAD_MS:
        return _finding(
            "B357",
            UNKNOWN,
            "OpenClaw's state database holds a supervisor restart handoff record whose expiry "
            f"({label}) is more than 10 minutes ahead \u2014 OpenClaw itself only writes records "
            "that expire within 60 seconds, so this one is not what it writes and cannot be "
            "read as a live handoff.",
            "Review the gateway_restart_handoff table manually.",
        )
    if now_ms >= first:
        return _finding(
            "B357",
            WARN,
            "OpenClaw's state database still stores a supervisor restart handoff record whose "
            f"expiry ({label}) has already passed. OpenClaw ignores a handoff record once it "
            "has expired and does not act on it; it may be left over from an interrupted "
            "restart or simply be a record nothing has removed, and the record alone cannot "
            "tell which.",
            "An expired record is removed only by OpenClaw's own `gateway restart-handoff "
            "consume` command or by a one-time legacy state migration, so on a host that does "
            "not use either it can remain indefinitely - then it is a leftover, not proof of "
            "a crash. If you suspect a restart failed around that time, check the gateway "
            "service's own logs." + fix_tail,
        )
    return _finding(
        "B357",
        PASS,
        "OpenClaw's state database holds a supervisor restart handoff record that has not yet "
        f"expired (expiry {label})." + (f" {retired}" if leftover_file else ""),
        "No action needed." + (" The leftover file can be deleted." if leftover_file else ""),
    )


def check_restart_handoff_stale(ctx: Context) -> Finding:
    """B357 (C-409) - a supervisor restart-handoff blob that outlived its own expiry.

    C-701: on an installed build at or after ``_RESTART_HANDOFF_IN_STATE_DB_MIN`` the
    handoff is a row of ``gateway_restart_handoff`` in the state database, not the JSON file
    described below, and the answer comes from that row (``_restart_handoff_state_db_finding``).
    A leftover JSON file there is reported as a retired file, never as a crashed supervisor.
    Everything below describes the older layout and is unchanged for an older, unknown or
    pre-release build, and for a home whose state DB does not hold the table.

    `~/.openclaw/gateway-supervisor-restart-handoff.json` is a short-lived IPC blob a
    restarting/crashed gateway supervisor writes - confirmed shape on a real install:
    `kind, version, intentId, pid, processInstanceId, createdAt, expiresAt, reason,
    source, restartKind, supervisorMode`. It should be consumed and removed by the
    supervisor well before its own `expiresAt`; one still present past that time means
    the restart it describes either never completed or the supervisor crashed before
    cleaning it up.

    Staleness is judged purely from the blob's own declared `expiresAt` timestamp -
    never a live process check (no subprocess, no /proc read of `pid`), matching this
    tool's read-only-from-state-files-only doctrine. `expiresAt`/`createdAt` are epoch
    MILLISECONDS (ints), not ISO strings - measured by hand-reading a real file, not
    assumed from the field name.

    The "now" side of the comparison is `time.time()`, never `datetime.now()` - the
    same discipline `check_paired_device_operator_authority` (B176) already established
    for this exact reason: `tests/test_finding_fingerprint_manifest.py`'s
    ``test_no_finding_detail_is_clock_dependent`` patches `time.time` (only) and
    re-audits the whole fixture corpus with the clock frozen 45 days ahead, asserting no
    fingerprint drifts - `datetime.now()` would silently evade that patch and could
    still pass today's corpus (no fixture currently ships this file) while remaining
    wrong for the next one that does. `datetime.fromtimestamp()` on the file's own,
    already-read `expiresAt` value is a pure format transform, not a second clock read.

    WARN    - present and its own expiresAt has already passed.
    PASS    - present and not yet expired (a normal, still-open handoff window), or
              absent entirely.
    UNKNOWN - present but unreadable/unparseable, or missing/malformed expiresAt.

    B-661: exempt from the "23 checks PASS on an unread config" audit. This check
    never reads ``ctx.config`` - the locus is
    ``gateway-supervisor-restart-handoff.json`` under ``ctx.home``, checked by
    presence/content alone regardless of whether openclaw.json was found or parsed.
    """
    import time as _time
    from datetime import datetime

    path = ctx.home / "gateway-supervisor-restart-handoff.json"
    if _restart_handoff_lives_in_state_db(ctx):
        in_db = _restart_handoff_state_db_finding(ctx, pathprobe.is_file(path))
        if in_db is not None:
            return in_db
    if not pathprobe.is_file(path):
        return _finding(
            "B357",
            PASS,
            "No gateway-supervisor-restart-handoff.json found.",
            "No action needed.",
        )

    try:
        data, elided = _loads_shallow(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return _finding(
            "B357",
            UNKNOWN,
            "gateway-supervisor-restart-handoff.json present but unreadable \u2014 cannot "
            "determine whether it is stale.",
            "Ensure it is owner-readable, or review it manually.",
        )
    except ValueError:
        return _finding(
            "B357",
            UNKNOWN,
            "gateway-supervisor-restart-handoff.json present but not valid JSON \u2014 "
            "cannot determine whether it is stale.",
            "Review it manually.",
        )

    if not isinstance(data, dict):
        return _finding(
            "B357",
            UNKNOWN,
            "gateway-supervisor-restart-handoff.json present but not in the expected "
            "format \u2014 cannot determine whether it is stale.",
            "Review it manually.",
        )

    # Measured on a real install: expiresAt/createdAt are epoch MILLISECONDS (ints), not
    # ISO strings - confirmed by hand-reading the real file before trusting the dist's
    # field-name-only citation of it.
    expires_raw = data.get("expiresAt")
    if isinstance(expires_raw, bool) or not isinstance(expires_raw, (int, float)):
        return _finding(
            "B357",
            UNKNOWN,
            "gateway-supervisor-restart-handoff.json present but has no readable "
            "expiresAt field \u2014 cannot determine whether it is stale.",
            "Review it manually.",
        )

    try:
        expires_label = datetime.fromtimestamp(expires_raw / 1000.0).isoformat(
            timespec="seconds"
        )
    except (ValueError, OSError, OverflowError):
        return _finding(
            "B357",
            UNKNOWN,
            f"gateway-supervisor-restart-handoff.json present but its expiresAt "
            f"({expires_raw!r}) is not a parseable timestamp \u2014 cannot determine whether "
            "it is stale.",
            "Review it manually.",
        )

    now_ms = _time.time() * 1000.0
    if now_ms > expires_raw:
        return _finding(
            "B357",
            WARN,
            "gateway-supervisor-restart-handoff.json is present and its own expiresAt "
            f"({expires_label}) has already passed \u2014 the restart it describes did not "
            "complete and get cleaned up as expected (a crashed supervisor, most "
            "likely).",
            "Restart the OpenClaw gateway supervisor cleanly; if this file persists "
            "after a clean restart, remove it manually and investigate why the "
            "supervisor did not clean it up.",
        )
    if elided:
        return _finding(
            "B357",
            UNKNOWN,
            "gateway-supervisor-restart-handoff.json present and, in the part that was read, "
            f"still within its own expiresAt window ({expires_label}), but part of the file "
            "was not read.",
            _C680_PARTIAL_FIX,
        )
    return _finding(
        "B357",
        PASS,
        "gateway-supervisor-restart-handoff.json present but still within its own "
        f"expiresAt window ({expires_label}) \u2014 a normal, in-progress restart handoff.",
        "No action needed.",
    )


def check_declared_skill_reconciliation(ctx: Context) -> Finding:
    """B158 (F-119) - a config declares a skill/plugin LOAD SOURCE that resolves to nothing on
    disk right now. The audit can only scan what is present, so a declared-but-absent source is
    an unaudited gap: if it later materializes (auto-update, install) it enters the auto-load
    surface the audit reported clean on. Advisory, WARN-only - declared-but-absent is legitimate
    on a fresh host, never a FAIL. Grounded declared sources (verified against the installed
    dist): skills.load.extraDirs, plugins.load.paths, and .clawhub/lock.json -> skills.<slug>.
    skillFile. (skills.entries/plugins.entries are apiKey/config OVERLAYS keyed by an already-
    installed id - they carry no source/url and are deliberately NOT reconciled here.)
    """

    from ..collector import WORKSPACE_DIRS
    from ..skilldiscovery import config_extra_skill_dirs, config_plugin_load_paths

    if not ctx.config_found:
        return _finding(
            "B158",
            UNKNOWN,
            "No openclaw.json found \u2014 declared skill-load sources can't be reconciled "
            "against disk.",
            "Run the audit against the OpenClaw profile directory (its openclaw.json).",
        )
    # B-228: openclaw.json is present but unparseable/unreadable - same "can't reconcile
    # declared sources against disk" reasoning as the not-found branch above, since
    # skills.load.extraDirs / plugins.load.paths can't be read from a config that never
    # parsed (a broken config isn't distinguishable from "declares nothing").
    unreadable = _config_unreadable("B158", ctx)
    if unreadable is not None:
        return unreadable

    missing: list[str] = []
    unread_files: list[str] = []
    for label, dirs in (
        ("skills.load.extraDirs", config_extra_skill_dirs(ctx.home, ctx.config)),
        ("plugins.load.paths", config_plugin_load_paths(ctx.home, ctx.config)),
    ):
        for d in dirs:
            try:
                present = pathprobe.is_dir(d)
                # C-742: OpenClaw documents plugins.load.paths as "files or directories", and
                # from 2026.10.4 an enabled standalone plugin FILE listed there starts with
                # the Gateway. A present file is not a MISSING source, so it must not get the
                # "not present on disk" sentence; but nothing here reads its code, so it is
                # not "audited" either and keeps a WARN of its own (a PASS would have removed
                # the only signal that an unscanned source loads). skills.load.extraDirs names
                # skill ROOTS, so only a directory counts there.
                if not present and label == "plugins.load.paths" and pathprobe.is_file(d):
                    # Present, but not a directory this audit walks: nothing in it is read.
                    unread_files.append(
                        f"{label}: '{_detail_path(d, ctx.home)}' is a plugin file - present on "
                        "disk, but this audit does not read plugin code"
                    )
                    continue
            except OSError:
                present = False
            if not present:
                missing.append(
                    f"{label}: '{_detail_path(d, ctx.home)}' declared but not present on disk"
                )

    seen: set = set()
    # B-913: a workspace dir made non-traversable (`chmod 000`) raises PermissionError
    # on the bare `lock.is_file()` this used to call directly - routed through
    # `_safe_is_file` so it degrades to a disclosed miss instead of an uncaught crash.
    # `unreadable_lock_paths` remembers which lock.json path(s) could not even be
    # checked, so a permission problem is never silently folded into "nothing to
    # reconcile here".
    unreadable_lock_paths: list[str] = []
    partial_lock_paths: list[str] = []
    for rel in [""] + list(WORKSPACE_DIRS):
        lock = ctx.home / rel / ".clawhub" / "lock.json"
        errs_before = len(ctx.errors)
        if not _safe_is_file(lock, ctx, what=f"'{lock}'"):
            if len(ctx.errors) > errs_before:
                unreadable_lock_paths.append(str(lock))
            continue
        try:
            data, elided = _loads_shallow(lock.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if elided:
            partial_lock_paths.append(str(lock))
        skills = data.get("skills") if isinstance(data, dict) else None
        if not isinstance(skills, dict):
            continue
        for slug, rec in skills.items():
            if not isinstance(rec, dict):
                continue
            sf = rec.get("skillFile")
            if not isinstance(sf, str) or not sf.strip() or "\x00" in sf:
                continue
            p = Path(sf) if Path(sf).is_absolute() else (ctx.home / sf)
            try:
                gone = not pathprobe.is_dir(p.parent)
            except OSError:
                gone = True
            if gone and str(p) not in seen:
                seen.add(str(p))
                missing.append(
                    f".clawhub/lock.json: skill '{slug}' skillFile dir gone "
                    f"({_detail_path(p.parent, ctx.home)})"
                )

    if not missing and unread_files:
        detail = (
            "A plugin file listed in plugins.load.paths is present on disk, but this audit does "
            "not read plugin code, so what it runs when the Gateway starts is unaudited: "
            + "; ".join(unread_files[:6])
            + (f" (+{len(unread_files) - 6} more)" if len(unread_files) > 6 else "")
        )
        if unreadable_lock_paths:
            detail += (
                " Additionally, could not check: " + "; ".join(unreadable_lock_paths[:4]) + "."
            )
        return _finding(
            "B158",
            WARN,
            detail,
            "Read the file yourself before you enable it: ClawSecCheck does not read the code "
            "of a standalone plugin file." + (" " + _C680_PARTIAL_FIX if partial_lock_paths else ""),
            evidence=unread_files,
        )

    if not missing:
        if partial_lock_paths and not unreadable_lock_paths:
            return _finding(
                "B158",
                UNKNOWN,
                "Every declared skill-load source in the part of the ClawHub lock file(s) "
                "that was read resolves to a present directory, but part of "
                f"{len(partial_lock_paths)} lock file(s) was not read.",
                _C680_PARTIAL_FIX,
            )
        if unreadable_lock_paths:
            joined = "; ".join(unreadable_lock_paths[:8])
            extra = (
                f" (+{len(unreadable_lock_paths) - 8} more)"
                if len(unreadable_lock_paths) > 8
                else ""
            )
            return _finding(
                "B158",
                UNKNOWN,
                "Could not check the following ClawHub lock file(s) for declared "
                f"skill-load sources: {joined}{extra} \u2014 reconciliation against disk "
                "is incomplete.",
                "Fix permissions on the listed path(s) (or their parent workspace "
                "dir) and re-run." + (" " + _C680_PARTIAL_FIX if partial_lock_paths else ""),
            )
        return _finding(
            "B158",
            PASS,
            "Every declared skill/plugin load source resolves to a present directory on disk.",
            "Keep declared load sources (skills.load.extraDirs, plugins.load.paths, ClawHub "
            "lock entries) in sync with what is actually installed.",
        )

    extra = f" (+{len(missing) - 6} more)" if len(missing) > 6 else ""
    detail = (
        "Declared skill-load source(s) not present on disk \u2014 unaudited; if one materializes it "
        "enters the auto-load surface unscanned: " + "; ".join(missing[:6]) + extra
    )
    if unreadable_lock_paths:
        detail += (
            " Additionally, could not check: " + "; ".join(unreadable_lock_paths[:4]) + "."
        )
    return _finding(
        "B158",
        WARN,
        detail,
        "Remove the stale declaration, or install the skill/plugin so ClawSecCheck can scan it "
        "before it auto-loads." + (" " + _C680_PARTIAL_FIX if partial_lock_paths else ""),
        evidence=missing + unread_files,
    )


def check_skill_library_reachability(ctx: Context) -> Finding:
    """B354 (B-725) - OpenClaw's shared skill-library / upload surface in the state DB
    (``skill_library_entries``, ``skill_uploads``) is a skill install/enable channel
    this tool's filesystem-based skill discovery never sees at all: confirmed by grep,
    neither ``skill_library`` nor ``skill_uploads`` appears anywhere else in
    ``clawseccheck/``. A skill published there with ``enabled AND NOT removed`` is live
    to OpenClaw and was never on the path ``_read_installed_skills`` walks, so every
    content-security check this tool has (skill-malware, prompt-injection, the whole
    ``SKILL_CONTENT_RING``) is BLIND to it.

    WARN, not FAIL: this check can prove a live, unscanned skill EXISTS, never that its
    content is malicious -- it never reads ``files_json``/``archive_blob`` (CONTENT,
    §8). It also flags a COMMITTED ``skill_uploads`` row whose received-bytes digest
    (``actual_sha256``) disagrees with its declared one (``sha256``) -- a real tamper
    signal sitting in the schema, gated on ``committed`` because an in-progress upload
    legitimately has a partial/absent ``actual_sha256`` while chunks are still arriving.
    Grounded against the installed dist's commit path (``skills-CMrPBg3R.mjs``): the
    server computes ``actualSha256 = sha256Hex(archive)`` and, when the client declared
    one, refuses to commit unless it matches (``"upload sha256 mismatch"``) -- so a
    COMMITTED row where they disagree is not a race or a normal in-flight state, only a
    write to the row after that check already passed.

    UNKNOWN, never a fake PASS, when the surface could not be examined at all -- the
    real machine this was grounded against has ``skill_library_entries`` ABSENT while
    ``skill_uploads`` is present (0 rows), so "the table is not here" is evidence this
    database never created it, never evidence the library is unused (Golden Rule #4).
    The two tables are tracked, and reported as unread, INDEPENDENTLY for exactly that
    reason -- inferring one table's state from the other would silently launder a real
    blind spot into a clean verdict. A run where only ONE of the two was read and found
    nothing stays UNKNOWN too: a PASS here is a claim about the WHOLE surface, and half
    of it was never looked at.
    """
    problems: list = []
    if ctx.skill_library_live_count:
        sample = ", ".join(f"'{s}'" for s in ctx.skill_library_live_sample[:5])
        more = ctx.skill_library_live_count - min(len(ctx.skill_library_live_sample), 5)
        problems.append(
            f"{ctx.skill_library_live_count} skill(s) published to the shared skill "
            f"library are enabled ({sample}{f', +{more} more' if more > 0 else ''}) -- "
            "reachable to OpenClaw but never on the filesystem path this tool's skill "
            "scanners walk, so their content was never checked"
        )
    if ctx.skill_uploads_digest_mismatch_count:
        problems.append(
            f"{ctx.skill_uploads_digest_mismatch_count} committed upload(s) in "
            "skill_uploads have a received-bytes digest that disagrees with their "
            "declared sha256 -- the bytes OpenClaw accepted are not the bytes that "
            "were meant to arrive"
        )

    if problems:
        return _finding(
            "B354",
            WARN,
            "; ".join(problems) + ".",
            "Review the shared skill library (openclaw skills library list, or your "
            "workspace's skill-sharing UI) for entries you did not knowingly publish, "
            "and disable/remove anything unexpected. A digest mismatch on a committed "
            "upload warrants re-uploading from a trusted copy and checking who committed "
            "it.",
            evidence=problems,
        )

    read_any = ctx.skill_library_entries_read or ctx.skill_uploads_read
    if not read_any:
        return _finding(
            "B354",
            UNKNOWN,
            "The state database's shared skill-library tables (skill_library_entries, "
            "skill_uploads) were not found or could not be read, so whether any skill "
            "reaches this OpenClaw install through that channel cannot be determined.",
            "No action needed if you do not use the shared skill library. If you do, "
            "confirm ~/.openclaw/state/openclaw.sqlite is readable and re-run.",
        )

    if ctx.skill_library_entries_read and ctx.skill_uploads_read:
        return _finding(
            "B354",
            PASS,
            "The shared skill-library tables were read: no enabled, non-removed library "
            "entry and no committed upload with a digest mismatch.",
            "No action needed. Re-check after publishing or removing a shared skill.",
        )

    unread = "skill_uploads" if ctx.skill_library_entries_read else "skill_library_entries"
    return _finding(
        "B354",
        UNKNOWN,
        f"One half of the shared skill-library surface was read and found nothing, but "
        f"'{unread}' could not be confirmed -- a PASS here would be a claim about the "
        "whole surface, and half of it was never examined.",
        "No action needed if you do not use the shared skill library. If you do, "
        "confirm ~/.openclaw/state/openclaw.sqlite is readable and re-run.",
    )


def check_supply_chain(ctx: Context) -> Finding:
    """B5 - supply-chain integrity of installed plugins/skills.

    B-362: the first UNKNOWN branch (``cfg.get("plugins")`` and ``cfg.get("skills")``
    both falsy) sets ``not_applicable`` only when BOTH loci were read completely:
    ``plugins.*`` is config-only (``_plugins()``/this check's own ``cfg.get("plugins")``
    read has no disk counterpart), but "skills" here is only the openclaw.json
    ``skills.*`` settings block, NOT the actual installed-skill corpus - that is
    discovered by an independent disk walk into ``ctx.installed_skills``
    (``collector._read_installed_skills``), so a host can have real installed skills
    with zero ``skills`` key in openclaw.json. ``_surface_absent`` alone would wrongly
    mark this not_applicable on exactly that host; requiring ``not ctx.installed_skills``
    AND ``_skill_corpus_complete(ctx)`` (the disk-locus completeness counterpart, see its
    own docstring in ``checks/_shared.py``) closes that gap.

    The second UNKNOWN branch below is deliberately NOT migrated: pinning/integrity
    metadata is per-manifest, not stored in openclaw.json at all (see the comment
    below), so that branch fires when plugins/skills genuinely ARE present but this
    config-only check structurally cannot read their state - a real capability gap of
    this locus, not a "no such surface" case.
    """
    cfg = ctx.config
    # plugins.installs_unpinned_npm_specs / plugins.installs_missing_integrity do NOT exist
    # in the OpenClaw schema - install metadata is per-manifest, not stored in config.
    # Pinning is checked by B25; MCP npx specs by B24.
    # plugins.tools_reachable_policy also does NOT exist in the OpenClaw schema.
    if not (cfg.get("plugins") or cfg.get("skills")):
        return _finding(
            "B5",
            UNKNOWN,
            "No plugins/skills declared in config.",
            "\u2014",
            not_applicable=(
                _surface_absent(ctx, LIMIT_DOMAIN_CONFIG)
                and not ctx.installed_skills
                and _skill_corpus_complete(ctx)
            ),
        )
    # Pinning & integrity are not recorded in openclaw.json (per-manifest metadata), so B5
    # cannot assess supply-chain integrity from config alone - be honest (UNKNOWN) rather than
    # falsely reassure. Real coverage: B13 (content scan), B24 (MCP), B25 (update pinning).
    return _finding(
        "B5",
        UNKNOWN,
        "Plugins/skills are installed, but pinning/integrity is not in openclaw.json \u2014 "
        "cannot assess supply-chain integrity from config alone.",
        "Vet installed skills with --vet; see B13 (malware scan), B24 (MCP pinning), "
        "B25 (update pinning).",
    )


def check_update_pinning(ctx: Context) -> Finding:
    """B25 - Update / pinning hygiene.

    A malicious skill UPDATE is a supply-chain risk (runs with agent permissions).

    WARN  - update.channel is "dev"/"beta" (C-413 - the blind-trust-in-upstream risk
            applied to OpenClaw's own build);
            OR a plugin/skill entry records a floating ref (branch name / 'latest').
    PASS  - at least one entry is present and all have a pinned tag/commit or an
            integrity hash; update.channel is unset, "stable", or "extended-stable".
    UNKNOWN - no plugin/skill config from which pinning can be determined, and
            update.channel is not on a pre-release tier.

    Removed (2026-09-26): this check used to also WARN on `update.auto.enabled` /
    `update.auto` / top-level `autoUpdate` / `auto_update` as if it were skills/plugin
    auto-update. Re-grounded against the installed dist (C-125): `update.auto.enabled`
    (schema-*.mjs: "Enable background auto-update for stable and beta package
    installs"; update-startup*.mjs: gates `runAutoUpdateCommand`) drives OpenClaw's OWN
    `openclaw update` for its core package. That update's finalize step
    (`updatePluginsAfterCoreUpdate`) also refreshes installed plugins that follow a
    floating spec - exactly the installs signal 2 below already reports as unpinned -
    and it never touches skills. The WARN text ("auto-update for skills/plugins") was a
    false claim and directly contradicted C4's advice to keep OpenClaw itself updated.
    `update.auto` (bare),
    top-level `autoUpdate`, and `auto_update` were never real schema paths either - the
    real shape is only `update.auto.enabled` (a boolean nested under a strictObject),
    verified against the installed dist's zod schema before removal.
    """
    cfg = ctx.config

    warn_ev: list[str] = []

    # ---- signal 1 (C-413): update.channel on a pre-release tier ----
    # Grounded against the INSTALLED dist (openclaw@2026.9.3): update.channel is a
    # strictObject sibling of update.auto.enabled (zod-schema-Q1KXOooO.mjs:1299-1308),
    # union(["stable","extended-stable","beta","dev"]).optional() - four literals, not
    # the stub's assumed two ("dev"/"beta"); "extended-stable" is a real, safe tier and
    # must not be swept in as if it were a pre-release channel. dev/beta pull
    # bleeding-edge git+npm installs the same way an unpinned skill/plugin ref does -
    # same signal family as the per-entry pinning signal below, so it is folded into
    # this check rather than a new one, per the stub's own "extend B25" framing.
    channel = dig(cfg, "update.channel")
    if isinstance(channel, str) and channel.strip().lower() in ("dev", "beta"):
        warn_ev.append(
            f"update.channel={channel!r} pulls pre-release builds \u2014 blind trust in "
            "upstream is a supply-chain risk, applied here to OpenClaw's own build"
        )

    # ---- signal 2: per-entry pinning ----
    pinned_count = 0
    floating_count = 0
    total_with_source = 0

    for ns, name, entry in _iter_entries(cfg):
        # An integrity hash is the strongest signal - always counts as pinned.
        if entry.get("integrity") or entry.get("checksum") or entry.get("sha256"):
            pinned_count += 1
            total_with_source += 1
            continue

        source = entry.get("source") or entry.get("url") or entry.get("repo")
        version = (
            entry.get("version") or entry.get("ref") or entry.get("tag") or entry.get("commit")
        )

        if version is None and source is None:
            # Entry exists but carries no source/version info - skip (cannot determine).
            continue

        total_with_source += 1

        if version is not None:
            v = str(version).strip()
            if _FLOATING_REF_RE.match(v):
                floating_count += 1
                warn_ev.append(
                    f"{ns}.entries.{name}: version/ref {v!r} is a floating ref "
                    "(branch/latest) \u2014 not pinned"
                )
            elif _PINNED_REF_RE.match(v):
                pinned_count += 1
            else:
                # Non-empty but unrecognised format - cannot determine; don't flag.
                pass
        elif source is not None:
            # source present but no version - check if the source URL itself embeds
            # a branch name (e.g. github.com/owner/repo/tree/main).
            src_str = str(source).lower()
            if re.search(
                r"/(?:tree|archive|tarball|zipball)/(?:main|master|HEAD|dev|develop|latest)[/.]?",
                src_str,
            ):
                floating_count += 1
                warn_ev.append(
                    f"{ns}.entries.{name}: source URL references a floating branch \u2014 not pinned"
                )
            # No version and no floating branch in URL - cannot determine pinning.

    # ---- verdict ----
    if not warn_ev and total_with_source == 0:
        return _finding(
            "B25",
            UNKNOWN,
            "No plugin/skill source or version info found \u2014 pinning hygiene cannot be determined.",
            "Record a pinned version/tag or integrity hash for every installed skill and plugin.",
        )

    if warn_ev:
        detail = "; ".join(warn_ev[:6]) + (
            f" (+{len(warn_ev) - 6} more)" if len(warn_ev) > 6 else ""
        )
        return _finding(
            "B25",
            WARN,
            detail,
            "Pin every skill/plugin to a specific tag or commit SHA and record an "
            "integrity hash (sha256/checksum), and review updates manually before "
            "applying.",
            evidence=warn_ev[:6],
        )

    if pinned_count > 0:
        return _finding(
            "B25",
            PASS,
            f"{pinned_count} plugin/skill entry(s) are pinned to a specific version/tag or "
            "integrity hash.",
            "Keep all entries pinned and review updates manually.",
        )

    # total_with_source > 0 but nothing was floating and nothing was pinned
    # (unrecognised version strings) - be conservative.
    return _finding(
        "B25",
        UNKNOWN,
        "Plugin/skill entries present but version format could not be classified as pinned or floating.",
        "Use a semver tag (e.g. v1.2.3), a git commit SHA, or an integrity hash for every entry.",
    )


# ---------- C4: version / update hygiene (advisory) ----------
#
# B-502: the previous version of this check printed `meta.lastTouchedVersion` and PASSed
# UNCONDITIONALLY whenever it was present -- so a rollback onto an older, potentially
# vulnerable build (2026.7.1 -> 2026.3.0) stayed PASS. Fixed WITHOUT any cross-run memory:
# `meta.lastTouchedVersion` is which build last WROTE the config, and comparing it against
# which build is INSTALLED NOW, in the SAME run, already reveals a rollback --
# openclawdist.self_reported_version's own docstring: "a downgrade leaves the config
# stamped with the newer version -- and neither one alone can show it, which is the whole
# reason both are recorded." No monitor snapshot / prior audit run is needed.
#
# Deliberately calls `deptree.find_package_root` + the private `openclawdist._read_version`
# rather than `openclawdist.describe_install` -- the latter also digests the installed
# package's whole executable surface (~0.3s on a real install) for an integrity check this
# advisory does not need; the two calls used here cost ~0.005s combined (measured).
#
# C-135: a "down" result here is NOT proof of tampering. Two benign, real-world causes
# produce it and neither is distinguishable from a genuine rollback by a single read-only,
# offline pass: (1) two OpenClaw installs on one machine (e.g. a project-local install
# alongside a global npm one) -- PATH resolves whichever comes first, which need not be the
# one that last wrote this config; (2) a config synced from another machine (dotfiles-style)
# that ran a newer build than this one has installed. The WARN text below states the fact
# and asks for confirmation; it never asserts an attack, and it is LOW/advisory (scored=
# False), same as every other verdict this check has ever produced.
def check_version(ctx: Context) -> Finding:
    """C4 -- OpenClaw version / update hygiene.

    PASS    -- self-reported and installed versions agree, or the installed build is
               newer than the self-reported one (a normal upgrade) -- no rollback signal.
    WARN    -- the installed build is OLDER than the version that last wrote the config --
               a rollback signature (see the C-135 note above this function). Never a
               vulnerability claim -- B33 is the grounded gate against real advisories.
    UNKNOWN -- the self-reported version is absent, the installed package could not be
               located on PATH, or the two version strings cannot be reliably ordered
               (non-numeric / pre-release build) -- never guessed as PASS.

    The installed version comes from ``ctx.installed_dist_version``, which ``audit()``
    populates only under ``include_dist=True`` (the CLI passes it; ``--no-dist`` opts
    out). A test drives every branch by setting that field, so no verdict here depends on
    whatever OpenClaw happens to be installed on the machine running the suite.
    """
    ver = dig(ctx.config, "meta.lastTouchedVersion") or dig(ctx.config, "lastTouchedVersion")
    if not ver:
        return _custom(
            "C4", BY_ID["C4"].severity, UNKNOWN, "OpenClaw version not recorded in config.", "\u2014"
        )
    ver = str(ver)

    # Read the installed version from the Context, never from the host directly. That is
    # what keeps this check hermetic: `audit()` resolves it once behind `include_dist`
    # (default False), exactly as `sockets`/`dep_tree` are gated. A check that walked PATH
    # itself would make C4's detail a function of whatever OpenClaw happens to be on the
    # machine running the scan -- and since the fixture corpus goes through `audit()`, that
    # would move committed finding fingerprints between a dev box and CI.
    installed = getattr(ctx, "installed_dist_version", None) or ""
    if not installed:
        # Hermetic default, and also "the lookup ran but PATH did not resolve openclaw".
        # Both fall back to the ORIGINAL presence-only verdict, byte-identical, so no
        # pre-existing test or manifest entry moves. Deliberately not UNKNOWN: this branch
        # is the normal state for every hermetic caller, and turning the common case into
        # UNKNOWN would be a louder lie than the quiet PASS it replaced.
        return _custom(
            "C4",
            BY_ID["C4"].severity,
            PASS,
            f"OpenClaw config last touched by version {ver}. Known-vulnerable releases "
            "are gated by B33; this is an update-hygiene reminder, not a vulnerability claim.",
            "Keep OpenClaw updated and re-run the checks after upgrading.",
        )

    # Advisory only - do NOT claim a vulnerability here. The grounded known-vulnerable
    # version gate is B33 (check_known_vulns), which compares against real advisories.
    # C4 stays a neutral update-hygiene reminder; it must not name a CVE it can't ground
    # or imply a current/patched version is outdated (it has no offline "latest" to judge).
    if ver == installed:
        return _custom(
            "C4",
            BY_ID["C4"].severity,
            PASS,
            f"OpenClaw config last touched by version {ver}, matching the installed "
            "build. Known-vulnerable releases are gated by B33; this is an "
            "update-hygiene reminder, not a vulnerability claim.",
            "Keep OpenClaw updated and re-run the checks after upgrading.",
        )

    order = _openclawdist.compare_versions(ver, installed)
    if order == "down":
        return _custom(
            "C4",
            BY_ID["C4"].severity,
            WARN,
            f"The installed OpenClaw build ({installed}) is OLDER than the version that "
            f"last wrote this config ({ver}) \u2014 a version-rollback signature. Not "
            "necessarily tampering: a deliberate pin-back after a bad release, a dev "
            "switching branches, two OpenClaw installs on this machine (PATH resolving a "
            "different one than whichever last wrote the config), or a config synced from "
            "another machine that ran a newer build can all produce this. This is not a "
            "vulnerability claim \u2014 B33 checks the installed version against real "
            "advisories.",
            # C-662 (e): the sentence above is in `detail` (hashed by baseline fingerprints), so
            # its nuance goes here: B33 reads the installed build only on this machine's home.
            "Confirm this rollback was intentional; if not, reinstall the OpenClaw "
            "version you expect and re-run the checks. B33 judges the installed build only "
            "when you audit this machine's own OpenClaw home; with --no-dist, or on another "
            "home, it judges the version recorded in the config instead.",
        )
    if order == "up":
        return _custom(
            "C4",
            BY_ID["C4"].severity,
            PASS,
            f"OpenClaw config last touched by version {ver}; the installed build "
            f"({installed}) is newer. Known-vulnerable releases are gated by B33; this "
            "is an update-hygiene reminder, not a vulnerability claim.",
            "Keep OpenClaw updated and re-run the checks after upgrading.",
        )
    # order == "unknown": the two strings differ but cannot be reliably ordered (a
    # non-numeric or pre-release build on either side) - reporting PASS here would be the
    # same fabricated-confidence bug this check existed to fix, just moved one level down.
    return _custom(
        "C4",
        BY_ID["C4"].severity,
        UNKNOWN,
        f"OpenClaw config last touched by version {ver} and the installed build is "
        f"{installed}, but the two could not be reliably ordered (non-numeric or "
        "pre-release version string), so a version rollback cannot be checked.",
        "\u2014",
    )


# ---------- B325 (E-060): marketplaces.feeds points at a non-canonical registry ----------
# marketplaces.feeds.<name>.url (config-schema.d.ts:199-213; zod-schema-O9ml_nmo.js:958-979,
# a strict Record<string, {url: https-only string, verification?: {mode: "unsigned"}}>) is
# OpenClaw's documented, sanctioned self-hosting extension point for its skill/plugin feed
# (schema-DRyO1XBt.js:84-88: "deployments can add or override profiles to point OpenClaw at
# their effective feed endpoint"). The live, grounded mechanism this check targets:
# resolveHostedCatalogFeedSource (official-external-plugin-catalog-ph3rbXr3.js:2817-2836)
# hostname-gates an AD-HOC `--feed-url` CLI override against
# OFFICIAL_EXTERNAL_PLUGIN_CATALOG_FEED_HOSTNAME_ALLOWLIST=["clawhub.ai"], but a NAMED
# CONFIG PROFILE - exactly marketplaces.feeds.<name>.url - has NO such allowlist check: any
# https URL that passes isPlainHttpsUrl is accepted, and the resolver returns
# hostnameAllowlist:[...default, url.hostname] - i.e. configuring a feed profile
# demonstrably EXPANDS the trusted-fetch hostname set to whatever host the operator names.
#
# C-135 REACHABILITY NOTE (added during adversarial review, not in the original grounding
# pass): resolveHostedCatalogFeedSource's *feedProfile* parameter - not just its bare
# presence in config - decides whether a non-default-named profile is ever actually
# fetched. Absent an explicit selection, it defaults to "clawhub-public"
# (DEFAULT_OFFICIAL_EXTERNAL_PLUGIN_CATALOG_FEED_PROFILE,
# official-external-plugin-catalog-ph3rbXr3.js:2752), and that parameter is wired ONLY
# from a CLI flag (`opts.feedProfile`, plugins-cli.runtime-I7nPMOsg.js:427,475 - e.g.
# `openclaw plugins marketplace entries --feed-profile <name>`), never read from config
# itself. So overriding the config key literally named "clawhub-public" is live on every
# default marketplace fetch with no extra step, while adding any OTHER profile name is
# currently DORMANT - it becomes a trusted source only once something (an operator, or an
# agent with exec access) explicitly runs a `--feed-profile <name>` invocation naming it.
# Both shapes are still WARNed on identically below: a dormant declared trust expansion is
# still worth an operator's attention (an agent with shell access could invoke the flag
# itself), but the WARN text distinguishes "live now" from "live once selected" rather than
# asserting the stronger claim for both - see check_marketplace_feed_provenance's own
# WARN-branch comment for the exact wording split.
#
# marketplaces.sources (config-schema.d.ts:199-213; zod-schema-O9ml_nmo.js:966-979) is
# DELIBERATELY not scored here. Its schema carries no url/registry/endpoint field at all -
# it is used only as an allowlist of NAMES a remote feed entry's install.candidates[].
# sourceRef may reference (official-external-plugin-catalog-ph3rbXr3.js:2837-2892), and
# resolveFeedEntryInstallCandidate (:3210-3242) only ever resolves an npm/clawhub sourceType
# to the hardcoded default registries - a declared custom source grants no additional
# install-target capability beyond the always-present "public-npm"/"public-clawhub"
# defaults. type:"git" is accepted by the schema but has zero runtime consumers wiring it
# to any install action anywhere in the dist. This exactly matches the field's own doc text
# (schema-DRyO1XBt.js:88): "registry and host endpoints are added when installer resolution
# can enforce them" - not yet. So marketplaces.sources is surfaced only as supplementary
# evidence on an already-WARNing feeds finding, never as its own verdict.
#
# Severity model mirrors B184 (check_clawhub_registry_provenance) almost exactly - same
# underlying threat (which registry issues supply-chain trust), opposite temporal direction
# (B184 = retrospective "where an install already came from"; B325 = prospective "where the
# next install could come from"). Like B184: WARN, never FAIL - a self-hosted or enterprise
# ClawHub mirror is a real, disclosed deployment reusing exactly the extension point
# OpenClaw's own docs describe, and a FAIL would punish it.
#
# DEVIATION FROM THE ORIGINAL GROUNDING NOTE, FOUND AND FIXED DURING IMPLEMENTATION: the
# epic's grounding pass recommended reusing B184's ``_b184_is_canonical`` verdict function
# "verbatim" for this check too. Reusing it verbatim was tried first and is WRONG: that
# function requires the URL to carry NO path/query/fragment to count as canonical, because
# it was written to compare bare REGISTRY BASE URLs (e.g. "https://clawhub.ai"). A
# marketplace FEED url legitimately carries a path - the shipped built-in default feed
# itself is "https://clawhub.ai/v1/feeds/plugins" (DEFAULT_OFFICIAL_EXTERNAL_PLUGIN_
# CATALOG_FEED_URL, official-external-plugin-catalog-ph3rbXr3.js:2751-2755). Reusing
# ``_b184_is_canonical`` unmodified made this check WARN on OpenClaw's OWN default feed URL
# - a textbook Golden-Rule-#5 false positive, caught by exercising the check against that
# exact value before shipping, not by re-reading the grounding note. ``_b325_feed_host_is_
# canonical`` below is therefore a SEPARATE function: same refusals for a scheme downgrade,
# userinfo, and an explicit port (none of those ever appear on a legitimate clawhub.ai feed
# URL, so refusing them cannot introduce a new false positive - it only closes a look-alike
# gap, B184's own reasoning applied to what actually varies on a feed URL), but it
# deliberately does NOT require an empty path/query/fragment the way B184's registry-base
# check does.
#
# Polarity note - the OPPOSITE of B38/B196's "vendor-permissive-absent -> WARN" pattern:
# here the vendor default when marketplaces.feeds is absent is the SAFE state (only the
# built-in public https://clawhub.ai feed is in effect, DEFAULT_OFFICIAL_EXTERNAL_
# PLUGIN_CATALOG_FEED_URL, official-external-plugin-catalog-ph3rbXr3.js:2751-2767) - not a
# permissive gap - so "absent" is PASS here, not WARN.
#
# verification.mode is deliberately NOT keyed into severity: "unsigned" is CURRENTLY THE
# ONLY VALID LITERAL in the schema (schema-DRyO1XBt.js:86: "signed verification is added
# when envelope enforcement is wired" - not yet), so flagging it would be a 100%-of-the-time
# false positive on every config that sets the field at all.
_B325_CANONICAL_FEED_HOST = "clawhub.ai"

# The one profile name OpenClaw fetches automatically with no CLI flag at all -- see the
# C-135 REACHABILITY NOTE above for the grounding (DEFAULT_OFFICIAL_EXTERNAL_PLUGIN_
# CATALOG_FEED_PROFILE, official-external-plugin-catalog-ph3rbXr3.js:2752).
_B325_DEFAULT_FEED_PROFILE_NAME = "clawhub-public"


def _b325_feed_host_is_canonical(raw, canonical_host: str) -> "bool | None":
    """Does *raw* (a ``marketplaces.feeds.<name>.url`` value) resolve to *canonical_host*?

    None when *raw* is not a usable URL string at all - the caller skips those rather
    than counting them either way (Golden Rule #4: report UNKNOWN, not a guessed
    verdict, when the value can't be assessed).

    Deliberately narrower in scope than B184's ``_b184_is_canonical`` - see the comment
    block above this function for why a feed url's path must NOT be required empty here
    the way a bare registry-base url's is there. Still refuses (returns False for) a
    scheme other than https, any userinfo, or an explicit port: none of those ever
    appear on a legitimate clawhub.ai feed url, so refusing them closes a look-alike gap
    without risking a new false positive. Values carrying whitespace or a control
    character are refused outright rather than parsed, for the same reason
    ``_b184_is_canonical`` does - pinning the verdict to a stdlib URL-normalization
    detail that has moved across Python versions before is a real hazard in this
    project (see that function's own docstring).
    """
    from urllib.parse import urlsplit  # noqa: PLC0415

    if not isinstance(raw, str):
        return None
    value = raw.strip()
    if not value:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    if parts.scheme.lower() != "https":
        return False
    if parts.username or parts.password:
        return False
    try:
        if parts.port is not None:
            return False
    except ValueError:
        return False
    return (parts.hostname or "").lower() == canonical_host


def check_marketplace_feed_provenance(ctx: Context) -> Finding:
    """B325 (E-060) - marketplaces.feeds.<name>.url points at a non-canonical registry.

    WARN    - at least one configured marketplaces.feeds profile's url resolves to a
              hostname other than the public clawhub.ai (including a raw IP literal, a
              non-https scheme, or a URL carrying userinfo/query/fragment). Never FAIL -
              see the B184 precedent discussion in the comment block above this function.
              The message text distinguishes a profile keyed literally "clawhub-public"
              (live on every default marketplace fetch, no extra step) from any other
              profile name (dormant until something explicitly selects it, e.g.
              `--feed-profile <name>`) - see the "C-135 REACHABILITY NOTE" comment above
              this function; both shapes WARN, but the wording no longer overclaims
              immediacy for the dormant case.
    PASS    - marketplaces.feeds is absent/empty (only the built-in public feed is in
              effect - the safe default, not a permissive gap; see the polarity note
              above), or every configured profile resolves to clawhub.ai.
    UNKNOWN - no openclaw.json, config unparseable, or marketplaces.feeds is configured
              but no profile had a url that could be assessed (missing/non-string url).

    marketplaces.sources is never scored on its own (it has no url/endpoint field and no
    runtime consumer that lets it redirect an install today - see the comment block
    above); its configured names are added as supplementary evidence only when this
    check already WARNs on marketplaces.feeds.
    """
    if not ctx.config_found:
        return _finding(
            "B325",
            UNKNOWN,
            "No openclaw.json found -- marketplaces.feeds cannot be assessed.",
            "Run the audit against the OpenClaw profile directory (its openclaw.json).",
        )
    unreadable = _config_unreadable("B325", ctx)
    if unreadable is not None:
        return unreadable

    feeds = dig(ctx.config, "marketplaces.feeds")
    if not isinstance(feeds, dict) or not feeds:
        return _finding(
            "B325",
            PASS,
            # B-714: the FIX below was already version-aware; this DETAIL was not, and
            # "is not configured" reads as "you have not set this yet" about a key the
            # reader's build does not have. The guard missed it for the same reason it
            # missed RISK-15: `_names_key` could not see a key that ends a sentence.
            ("Custom marketplace feed profiles (marketplaces.feeds) do not exist on "
             "OpenClaw 2026.8.1 and later -- only the built-in public https://clawhub.ai "
             "feed profile is in effect."
             if _openclaw_generation(ctx) == "modern" else
             "marketplaces.feeds is not configured -- only the built-in public "
             "https://clawhub.ai feed profile is in effect."),
            # B-700: the PASS branch is the one place this check tells the user to ADD the
            # key, and OpenClaw 2026.8.1 removed `marketplaces` outright -- `doctor --fix`
            # deletes a stale block rather than erroring on it. Whether the CHECK still has
            # a subject on that build is C-471's question; this only stops the advice from
            # recommending a key the reader's build rejects.
            ("No action needed. Custom marketplace feed profiles were removed in "
             "OpenClaw 2026.8.1, so there is nothing to add on this build."
             if _openclaw_generation(ctx) == "modern" else
             "No action needed. If you add a custom marketplaces.feeds profile, keep "
             "its url on https://clawhub.ai unless you deliberately run your own "
             "self-hosted or enterprise feed mirror."),
        )

    canonical = 0
    bad: "list[str]" = []
    bad_default_profile = False
    for name, spec in feeds.items():
        if not isinstance(spec, dict):
            continue
        verdict = _b325_feed_host_is_canonical(spec.get("url"), _B325_CANONICAL_FEED_HOST)
        if verdict is None:
            continue
        if verdict:
            canonical += 1
        else:
            bad.append(f"marketplaces.feeds.{name}.url={spec.get('url')!r}")
            if name == _B325_DEFAULT_FEED_PROFILE_NAME:
                bad_default_profile = True

    if bad and _openclaw_generation(ctx) == "modern":
        # C-471: `marketplaces` was REMOVED in OpenClaw 2026.8.1 - it is entry #2 in the
        # vendor's own `RETIRED_TUNING_PATHS`, and `doctor --fix` deletes a stale block
        # rather than erroring on it. So on a build we can see is newer, a configured feed
        # profile is not a dormant supply-chain source; it is not a source at all. The hole
        # this check was written for - a named config profile whose host joins the
        # trusted-fetch allowlist with no vetting - cannot exist, because config can no
        # longer name a profile. What remains is the `--feed-url` CLI override, which IS
        # gated against OFFICIAL_EXTERNAL_PLUGIN_CATALOG_FEED_HOSTNAME_ALLOWLIST.
        #
        # PASS rather than an inert-worded WARN, deliberately: RISK-25 in `risk.py` is
        # gated on `_finding_status(findings, "B325") == WARN`, so keeping the WARN would
        # keep asserting a chain whose first leg no longer exists. Measured: with this
        # branch the rule stops firing on a modern build and still fires on 2026.7.x, so
        # the leg retires itself with no change needed in `risk.py`.
        return _finding(
            "B325",
            PASS,
            f"{len(bad)} marketplaces.feeds profile(s) are configured, but OpenClaw "
            "2026.8.1 removed the marketplaces block entirely \u2014 the key is not part of "
            "its config schema any more, so these profiles are not a supply-chain source "
            "on this build: " + "; ".join(bad),
            "Delete the marketplaces block (`openclaw doctor --fix` removes it). Custom "
            "feed profiles no longer exist; the remaining override is the --feed-url flag, "
            "which OpenClaw gates against its own clawhub.ai hostname allowlist."
            + (f" {_doctor_whole_config_hedge(ctx)}"
               if _doctor_refuses_retired_formats(ctx) else ""),
            evidence=list(bad),
            # `verified`, not `no_signal`: this PASS is not "we saw nothing". The profiles
            # were read and named, and the build was identified as one whose schema has no
            # `marketplaces` key at all. That is positive evidence that they cannot act.
            pass_confidence="verified",
        )
    if bad:
        sources = dig(ctx.config, "marketplaces.sources")
        evidence = list(bad)
        if isinstance(sources, dict) and sources:
            evidence.append(
                "marketplaces.sources also configured (name-allowlist only, not an "
                "install-target endpoint): " + ", ".join(sorted(str(k) for k in sources)[:6])
            )
        # C-135: reachability differs by profile NAME, not just by presence -- see the
        # "C-135 REACHABILITY NOTE" comment above this function for the full grounding.
        if bad_default_profile:
            reachability = (
                'At least one overrides the "clawhub-public" profile name, which '
                "OpenClaw fetches automatically on every default marketplace call "
                "with no extra flag -- this is a LIVE trusted supply-chain source "
                "right now, not just a future one."
            )
        else:
            reachability = (
                'None of these use the "clawhub-public" profile name OpenClaw '
                "fetches by default, so each is currently DORMANT: OpenClaw expands "
                "its trusted-fetch hostname allowlist to include a named feed "
                "profile's host with no further vetting, but only once something "
                "(an operator, or an agent with shell access) explicitly selects "
                "that profile (e.g. `--feed-profile <name>`). It is still worth "
                "reviewing now, since selecting it later requires no config change."
            )
        return _finding(
            "B325",
            WARN,
            f"{len(bad)} marketplaces.feeds profile(s) point at a registry other than "
            "the public https://clawhub.ai: " + "; ".join(bad) + ". " + reachability,
            "If this is your own self-hosted or enterprise marketplace mirror, "
            "nothing is wrong -- record that it is expected. If you did not "
            "configure it, treat it as a supply-chain concern: find what set it "
            "(check openclaw.json and any agent or skill able to write there) and "
            "restore the canonical https://clawhub.ai feed.",
            evidence=evidence[:6],
        )

    if canonical:
        return _finding(
            "B325",
            PASS,
            f"All {canonical} configured marketplaces.feeds profile(s) point at the "
            "public https://clawhub.ai.",
            "No action needed.",
        )

    return _finding(
        "B325",
        UNKNOWN,
        "marketplaces.feeds is configured but no profile had a url that could be "
        "assessed (missing or non-string url).",
        "Confirm every marketplaces.feeds.<name>.url is set to a valid https URL.",
    )


# ---------- B328 (E-060): tools.exec.safeBinTrustedDirs writable-dir promotion ----------
# tools.exec.safeBinTrustedDirs (config-schema.d.ts:3726, global; a structurally identical
# but separately-consumed per-agent variant exists at agents.list.<id>.tools.exec.
# safeBinTrustedDirs, config-schema.d.ts:1634 -- deliberately NOT checked here, mirroring
# the existing global-only scoping precedent B55/B43/B48 already set for
# tools.elevated.allowFrom) is a plain array of directory-path strings. Configuring it adds
# extra directories on top of OpenClaw's own hardcoded DEFAULT_SAFE_BIN_TRUSTED_DIRS =
# ["/bin", "/usr/bin"] (exec-safe-bin-trust-BiuDT-_9.js:429) into the live trust set used by
# the exec-approval "safe bin" fast path.
#
# The exploit precondition is NOT "operator configured both safeBins and
# safeBinTrustedDirs" -- tools.exec.safeBins ALSO defaults to a non-empty vendor list,
# DEFAULT_SAFE_BINS = ["cut","uniq","head","tail","tr","wc"] (same file:8-14, applied by
# resolveSafeBins whenever safeBins itself is never configured). So configuring
# safeBinTrustedDirs alone, with safeBins left at its vendor default, is already
# exploitable: isSafeBinUsage / resolveSegmentSatisfaction (exec-approvals-allowlist-
# D_bloa3O.js:1018-1035, :1240-1259) treat a matching command as authorized with NO
# allowlist match and NO human-approval prompt, and isExecutableSafeBinFile (exec-safe-bin-
# trust-BiuDT-_9.js:476-485) only checks isFile()+X_OK -- no signature/hash/provenance
# check, and no requirement the binary pre-existed. OpenClaw's own runtime DOES detect a
# writable trusted dir (listWritableExplicitTrustedSafeBinDirs, same file:526-549) but only
# LOGS about it (bash-tools-DHyGpWCr.js:3057-3073, node-cli-DSAz3X0B.js:1388-1403) -- it
# never revokes trust or blocks execution.
#
# Severity model follows B186 (check_bundled_root_override) rather than C5: both are an
# OPERATOR-NAMED, explicit, config-driven directory that gets an unconditional trust grant,
# narrow and deterministic once the directory is known -- unlike C5's broad/speculative
# PATH-ordering scenario nobody actually "declares". No bare "you configured this"
# disclosure WARN for the mere presence of safeBinTrustedDirs (unlike B186's own
# writable-vs-nonwritable split, this check goes further and skips a disclosure WARN
# entirely for a TIGHT directory): OpenClaw's own doctor-tool hint text explicitly
# recommends adding a directory here whenever an operator legitimately installs a custom
# binary elsewhere, so a bare disclosure WARN would fire on ordinary, safe,
# vendor-encouraged configurations and add noise without signal (Golden Rule #5) -- only
# a confirmed-unsafe permission state carries a verdict, exactly like B186's own FAIL/PASS
# split. A DIFFERENT WARN branch was added by C-135 review, though: a confirmed-unsafe
# directory downgrades from FAIL to WARN specifically when the global tools.exec.safeBins
# is explicitly emptied, because that provably disables the fast path this directory would
# otherwise feed (see check_exec_safe_bin_trusted_dirs's own docstring for the full
# grounding) -- that WARN is about a mitigated-but-not-provably-inert permission state,
# not about mere disclosure, so it does not contradict the reasoning above.
#
# Reuses the shared, already-existing stat-based helper verbatim (``_shared.
# _dir_replaceable_by_others``, sticky-aware, POSIX-only, group-membership-aware) rather
# than reimplementing mode-bit logic -- same helper B186 already uses.
#
# _b328_creation_only_bypass_root() is a narrow, additional rule for exactly the three
# well-known world-writable STICKY system temp roots OpenClaw's OWN doctor-tool heuristic
# already hardcodes verbatim (classifyRiskySafeBinTrustedDir, audit-UjVvFwCi.js:803-874,
# flags /tmp, /var/tmp, and homebrew/local-bin-shaped paths). _dir_replaceable_by_others()
# exempts sticky directories on purpose (the sticky bit blocks cross-owner rename/delete of
# an EXISTING file -- the right defense for B186's "replace the code" threat model). But
# isExecutableSafeBinFile does not require the trusted binary to have pre-existed: a
# freshly created, unclaimed safeBins basename (e.g. a not-yet-present /tmp/head) is
# trusted identically to a long-present one, and the sticky bit never blocks file
# CREATION. This is a literal-path match against exactly the three roots the vendor's own
# audit tool names -- deliberately NOT a "/tmp-rooted" heuristic (B186's own comment block
# explicitly tried and retracted that broader shape for a different check, because an
# arbitrarily-deep PRIVATE 0700 subdirectory under /tmp is as safe as one under $HOME; only
# matching the literal well-known root avoids that false positive).
#
# A relative entry cannot be safely stat()'d: OpenClaw resolves it via path.resolve()
# against the AGENT PROCESS's own cwd at invocation time (exec-safe-bin-trust-BiuDT-_9.js:
# 461-464), which this offline, read-only audit has no way to reproduce (OpenClaw's own
# audit tool independently flags this same ambiguity, audit-UjVvFwCi.js:806). Such an
# entry is reported as an explicit "not verified" evidence line -- neither counted toward
# FAIL nor silently assumed safe.
_B328_KNOWN_WORLD_WRITABLE_TEMP_ROOTS = frozenset({"/tmp", "/var/tmp", "/private/tmp"})


def _b328_creation_only_bypass_root(path: Path) -> "str | None":
    """Does *path* refer to the SAME filesystem object as one of the three well-known
    sticky world-writable system temp roots OpenClaw's own doctor-tool heuristic
    hardcodes, and is it stat-confirmed world-writable right now? Returns the reason,
    or None. See the comment block above ``check_exec_safe_bin_trusted_dirs`` for why
    this exists alongside (not instead of) ``_shared._dir_replaceable_by_others``.

    C-135 REGRESSION FIX: the first cut of this helper compared ``str(path)`` against
    the three root strings by literal equality (after only an ``rstrip("/")``). That is
    trivially evadable while still landing on the exact same real directory: a symlink
    elsewhere pointing at ``/tmp``, or a spelling POSIX/the OS treats as identical to
    ``/tmp`` -- ``//tmp`` (POSIX leaves exactly-two-leading-slashes implementation
    defined, but Linux/macOS both fold it to ``/tmp``), ``/tmp/../tmp``, ``/tmp/.``,
    trailing slashes -- all resolved to the SAME inode as ``/tmp`` in testing on this
    host, yet none of those spellings equalled the frozenset member and the check
    silently PASSED. This matters concretely: OpenClaw's own ``normalizeTrustedDir``
    resolves a configured entry with ``path.resolve()`` (lexical only, no symlink
    follow) and trusts binaries found under THAT literal directory string -- so an
    operator (or a compromised config-writer) naming any alias of ``/tmp`` in
    ``safeBinTrustedDirs`` reproduces the exact same plant-an-unclaimed-safeBin exploit
    this rule exists to catch. Comparing by filesystem identity (``st_dev``/``st_ino``)
    instead of by string closes all of the above in one shot, because it asks the same
    question the kernel would: is this the same directory, however it was spelled.
    """
    if not _shared._is_posix():
        return None
    try:
        st = path.stat()
    except OSError:
        return None
    if not (st.st_mode & 0o002):
        return None
    for root in _B328_KNOWN_WORLD_WRITABLE_TEMP_ROOTS:
        try:
            root_st = os.stat(root)
        except OSError:
            continue
        if st.st_dev == root_st.st_dev and st.st_ino == root_st.st_ino:
            return (
                f"the same filesystem object as the well-known world-writable "
                f"sticky system temp root {root} -- the sticky bit blocks "
                "replacing an existing file there but not creating a new, "
                "unclaimed one"
            )
    return None


def check_exec_safe_bin_trusted_dirs(ctx: Context) -> Finding:
    """B328 (E-060) - tools.exec.safeBinTrustedDirs writable-dir promotion.

    FAIL    - ``include_host`` is enabled, the platform is POSIX, at least one
              configured directory is stat-confirmed group- or world-writable by another
              local account (via ``_shared._dir_replaceable_by_others``) or is the same
              filesystem object as one of the three well-known sticky world-writable
              system temp roots (see ``_b328_creation_only_bypass_root``), AND
              ``tools.exec.safeBins`` is not explicitly emptied at the global level
              (see the WARN branch below for when it is).
    WARN    - the same writable-directory condition as FAIL, but the global
              ``tools.exec.safeBins`` is explicitly configured as an empty list. C-135
              finding: ``resolveSafeBins``/``isSafeBinUsage`` (exec-approvals-allowlist-
              D_bloa3O.js:1010-1030) short-circuit to "never a safe-bin match" the moment
              ``safeBins.size === 0`` -- BEFORE ``trustedSafeBinDirs`` is ever consulted
              -- so an explicitly-emptied global safeBins makes safeBinTrustedDirs
              currently inert for the fast path. A hard FAIL here would be a Golden-
              Rule-#5 false positive on that config. Kept at WARN rather than silenced,
              because a PER-AGENT ``agents.list.<id>.tools.exec.safeBins`` override (not
              read by this check -- see the module comment block's global-only scoping
              note) can independently re-enable the fast path for that one agent while
              the writable directory stays configured; ``resolveExecSafeBinRuntimePolicy``
              (exec-safe-bin-runtime-policy-BXwdBwWP.js:71) resolves per-agent safeBins
              with ``params.local?.safeBins ?? params.global?.safeBins``, so a defined
              (even non-empty) per-agent list wins over the emptied global one.
    PASS    - tools.exec.safeBinTrustedDirs is absent/empty (only OpenClaw's own
              hardcoded /bin, /usr/bin are trusted), or every configured absolute-path
              directory is stat-confirmed NOT writable by another local account
              (a nonexistent directory, or one whose stat() fails, is silently not a
              finding -- matching B186's own documented convention).
    UNKNOWN - no openclaw.json / config unparseable; or directories are configured but
              host-filesystem scanning is disabled (--no-host); or directories are
              configured on a non-POSIX platform.
    """
    if not ctx.config_found:
        return _finding(
            "B328",
            UNKNOWN,
            "No openclaw.json found -- tools.exec.safeBinTrustedDirs cannot be "
            "assessed.",
            "Run the audit against the OpenClaw profile directory (its openclaw.json).",
        )
    unreadable = _config_unreadable("B328", ctx)
    if unreadable is not None:
        return unreadable

    raw_dirs = dig(ctx.config, "tools.exec.safeBinTrustedDirs")
    dirs = (
        [d for d in raw_dirs if isinstance(d, str) and d.strip()]
        if isinstance(raw_dirs, list)
        else []
    )
    if not dirs:
        return _finding(
            "B328",
            PASS,
            "tools.exec.safeBinTrustedDirs is not configured -- only OpenClaw's own "
            "hardcoded /bin and /usr/bin are trusted for the exec-approval safe-bin "
            "fast path.",
            "No action needed. If you add a trusted directory here, make sure it is "
            "not group- or world-writable by another local account -- any binary "
            "named in tools.exec.safeBins (cut/uniq/head/tail/tr/wc by default, even "
            "with no explicit safeBins configured) placed there runs on the exec "
            "fast path with no approval prompt.",
        )

    plural = "y" if len(dirs) == 1 else "ies"
    if not getattr(ctx, "include_host", False):
        return _finding(
            "B328",
            UNKNOWN,
            f"tools.exec.safeBinTrustedDirs configures {len(dirs)} director{plural}, "
            "but host-filesystem scanning is disabled (--no-host) so its write "
            "permissions could not be assessed.",
            "Re-run without --no-host to check whether the configured trusted "
            "director(ies) are writable by another local account.",
        )
    if not _shared._is_posix():
        return _finding(
            "B328",
            UNKNOWN,
            f"tools.exec.safeBinTrustedDirs configures {len(dirs)} director{plural}, "
            "but write-permission verification is not implemented on non-POSIX "
            "platforms.",
            "\u2014",
        )

    replaceable: "list[str]" = []
    unverified: "list[str]" = []
    for d in dirs:
        p = Path(d)
        if not p.is_absolute():
            unverified.append(
                f"{d} is a relative path -- OpenClaw resolves it against the agent "
                "process's own working directory at invocation time, which this "
                "offline audit cannot reproduce; not verified"
            )
            continue
        why = _shared._dir_replaceable_by_others(p)
        if why is None:
            why = _b328_creation_only_bypass_root(p)
        if why:
            replaceable.append(f"{d} is {why}")

    if replaceable:
        evidence = replaceable + unverified
        # C-135 finding: an explicitly-emptied global safeBins list disables the
        # ENTIRE safe-bin fast path (isSafeBinUsage short-circuits on
        # safeBins.size===0 before ever consulting trustedSafeBinDirs), so a hard
        # FAIL here would be a false positive on that config -- see the WARN branch
        # in this function's docstring for the full grounding and the residual
        # per-agent-override caveat that keeps this a WARN rather than a silent PASS.
        raw_safe_bins = dig(ctx.config, "tools.exec.safeBins")
        safe_bins_emptied = isinstance(raw_safe_bins, list) and len(raw_safe_bins) == 0
        if safe_bins_emptied:
            return _finding(
                "B328",
                WARN,
                "tools.exec.safeBinTrustedDirs names a directory another local "
                "account can write to: "
                + "; ".join(replaceable)
                + ". This is currently INERT for the safe-bin exec fast path because "
                "the global tools.exec.safeBins is explicitly set to an empty list, "
                "which disables safe-bin authorization outright (no bin name can "
                "ever match). It stays a disclosure, not a silent PASS, because a "
                f"per-agent {_key_advice(ctx, 'agents.list', 'agents.entries')}"
                ".<id>.tools.exec.safeBins override -- not read "
                "by this audit -- can independently re-enable the fast path for that "
                "one agent while this writable directory stays configured.",
                "If tools.exec.safeBins is meant to stay empty everywhere, this "
                "directory is currently harmless for the fast path -- confirm no "
                "agent's tools.exec.safeBins re-enables it, or just tighten this "
                "directory's permissions (0755 or tighter, not group- or "
                "world-writable) to remove the risk regardless.",
                evidence=evidence[:6],
            )
        return _finding(
            "B328",
            FAIL,
            "tools.exec.safeBinTrustedDirs names a directory another local account "
            "can write to: "
            + "; ".join(replaceable)
            + ". Any binary with a basename in tools.exec.safeBins (cut/uniq/head/"
            "tail/tr/wc by default, even with no explicit safeBins configured) "
            "placed or replaced there runs on the exec fast path with NO approval "
            "prompt -- OpenClaw's own runtime detects and logs a warning about this, "
            "but does not revoke trust or block execution.",
            "Move the trusted directory to one only you can write (0755 or tighter, "
            "not group- or world-writable), or remove it from "
            "tools.exec.safeBinTrustedDirs. Then review what is currently in that "
            "directory -- it has been an exec-approval-bypass root for the agent.",
            evidence=evidence[:6],
        )

    verb = "is" if len(dirs) == 1 else "are"
    detail = (
        f"{len(dirs)} tools.exec.safeBinTrustedDirs director{plural} {verb} "
        "configured and none are stat-confirmed writable by another local account."
    )
    if unverified:
        detail += " " + "; ".join(unverified)
    return _finding(
        "B328",
        PASS,
        detail,
        "Keep every tools.exec.safeBinTrustedDirs entry non-writable by other local "
        "accounts, and prefer an absolute path so this audit can verify it.",
        evidence=unverified[:6] if unverified else None,
        pass_confidence="no_signal" if unverified and not replaceable else None,
    )
