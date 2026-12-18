"""CLAWSECCHECK-B-1098: is a glob pattern / directory listing a credential SOURCE?

Layer-1 leaf: stdlib only (`fnmatch`, `re`), imports nothing from the package, makes no
verdict. skillast.py asks `glob_names_credential(path_pattern)` about a folded path; the
shell/JS halves (B-1099) reuse the same question.

The rule is exact PARITY with what the literal path rule already convicts, nothing new:
a pattern names a credential iff `fnmatch.fnmatchcase` of its FINAL segment matches a
member of the CLOSED literal set below, inside the directory directly above it. The set
is derived from `skillast._FOLDED_CRED_PATH_RE` (`.ssh/id_<key>` private keys, never
`.pub`; `.aws/credentials`) restricted to the four key names OpenSSH really writes. A
directory LISTING counts as the pattern `*` in that directory (the CALLER gates it on a
content read reaching a sink; a names-only listing stays silent there, not here).

Owner ruling (C-135): directory LISTINGS (os.listdir/scandir/walk, Path.iterdir,
rglob("*"), glob of `~/.ssh/*` / `~/.aws/*`) are NOT convicted -- a name filter before the
read (`.endswith(".pub")`, reading only `config`) cannot be understood soundly, and the
public-key-upload shape is benign. Pinned as accepted unconvicted residuals.

Documented residuals (pinned by tests/test_b1098_cred_glob.py), unconvicted because no
sound static rule separates them from benign shapes: a globbed DIRECTORY segment
(`~/.s*h/id_*`, `Path.home().rglob("id_*")`) and custom key names (`*key*`). `.docker`,
`.kube`, `.openclaw` are deliberately not here (owner ruling: parity only).
"""
from __future__ import annotations

import fnmatch
import re

# directory name -> the member file names the literal credential rule convicts there
CRED_GLOB_SET = {
    ".ssh": ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"),
    ".aws": ("credentials",),
}
_META = re.compile(r"[*?\[]")


def glob_names_credential(pattern: str) -> bool:
    """True iff *pattern* (a path with a glob/listing tail, e.g. `~/.ssh/id_*` or
    `<dir>/.ssh/*`) can match a member of `CRED_GLOB_SET` in its directory."""
    if not isinstance(pattern, str) or "/" not in pattern:
        return False
    # `**` and empty/`.` segments do not change which directory the final segment lives in
    segs = [s for s in pattern.replace("\\", "/").split("/") if s not in ("", ".", "**")]
    if len(segs) < 2:
        return False
    names = CRED_GLOB_SET.get(segs[-2].lower())
    if names is None:
        return False
    final = segs[-1].lower()
    # the final segment must POSITIVELY name a key: a glob metachar plus >= 2 literal chars
    # (`id_*`, `id_rsa*`, `cred*`); a bare `*` / `[a-z]*` / listing tail never convicts
    lits = len(re.sub(r"\[[^\]]*\]|[*?\[]", "", final))
    return (
        bool(_META.search(final)) and lits >= 2
        and any(fnmatch.fnmatchcase(n, final) for n in names)
    )
