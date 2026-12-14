#!/usr/bin/env python3
"""Fail if a workflow uses a remote GitHub action not pinned to a full SHA.

CI must not silently run code selected by a mutable ref: every remote
``uses: owner/repo[/path]@<40-hex SHA>`` is allowed, and anything else is reported.
This is a dependency-free line scanner so it can run in the CI Structure job
locally as well as in CI.

Supported structural subset (block mappings only; every document is scanned):

* One mapping entry per line: an optional ``- `` list marker, then an unquoted
  or singly/doubly quoted ``uses`` key, a colon, and the ref value on the same
  line. A trailing ``# ...`` comment, conventionally recording the original
  mutable tag (e.g. ``# v7``), is documentation only: no comment, a blank
  comment and any comment text are all accepted.
* Full-line ``#`` comments and blank lines carry no entries.
* Block scalars (``key: |`` / ``key: >`` with optional chomping/indent
  indicators and an optional trailing comment) are tracked by indentation:
  blank lines and lines indented further than the header line are literal text
  and are never treated as mappings, so ``uses:``-looking text inside
  ``run: |`` blocks is ignored. A ``uses:`` header with a block-scalar value
  is rejected.
* Multi-document files are scanned with the same rules in every document:
  ``---`` and ``...`` on their own line are just markers and are ignored.
  (``---`` sharing a line with entry content does not hide that content from
  the fail-closed rules below.)
* Local (``./...``) and docker (``docker://...``) uses entries are ignored.
* Every other meaningful line must positively belong to the subset: a block
  mapping entry (bare key from ``[A-Za-z0-9_.-/]+`` or a quote-wrapped key
  without escapes, then ``:`` and an optional same-line value), a list item
  (``- `` marker plus a mapping entry or a plain scalar), a document marker,
  or a more-indented continuation of the previous entry's plain/quoted/flow
  value. Anything else -- a bare scalar line, tab indentation, a ``key:value``
  pair with no space after the colon outside a list item, directives -- is
  reported as outside the supported subset instead of being silently
  accepted, so a green result proves every line was classified.

Fail-closed rules (anything outside the subset is an error, never silently OK):

* Flow-style ``uses`` mappings, YAML merge keys, explicit mapping keys and
  aliased mapping keys are rejected instead of being guessed at.
* Double-quoted keys containing a backslash escape are rejected: YAML would
  decode the escapes (``"us\\u0065s"`` reads as ``uses``) and a byte scanner
  cannot emulate that decoding. Single-quoted keys need no such rule because a
  backslash is literal inside single quotes (``'us\\x65s'`` can never read as
  ``uses``).
* Quoted action refs are rejected rather than interpreted, since the scanner
  does not emulate YAML escape handling. Quoted local/docker refs are still
  ignored because they cannot select a remote action.
* A ``uses:`` entry with an empty value or a block-scalar value is rejected.
* Any other line that could still smuggle a ``uses`` mapping key is rejected
  as unclassifiable: a pre-colon head that is just ``uses`` (allowing ``-``,
  ``---`` and ``?`` markers, an anchor/alias prefix, and quotes), or a
  ``uses:`` occurrence preceded by ``{``/``[`` flow text on the same line.
  Plain value text such as ``run: echo uses: hi`` stays accepted because the
  ``uses`` word there follows the entry's own colon.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"

COMMENT_RE = re.compile(r"(?:^|\s)#.*$")
USES_KEY_RE = re.compile(r"^(?:-\s+)?['\"]?uses['\"]?\s*:(?P<value>.*)$")
FLOW_USES_RE = re.compile(r"(?:\{|,)\s*(?:&[A-Za-z_][A-Za-z0-9_-]*\s+)?['\"]?uses['\"]?\s*:")
EXPLICIT_USES_RE = re.compile(r"(?:^|[,{])\s*\?\s*['\"]?uses['\"]?\s*(?::|$)")
MERGE_KEY_RE = re.compile(r"(?:^|[\s,{])<<\s*:")
ALIASED_KEY_RE = re.compile(r"(?:^|[\s,{])\*[A-Za-z_][A-Za-z0-9_-]*\s*:")
ANCHORED_USES_KEY_RE = re.compile(
    r"(?:^|[\s,{])&[A-Za-z_][A-Za-z0-9_-]*\s+['\"]?uses['\"]?\s*:"
)
ESCAPED_DQ_KEY_RE = re.compile(r'"[^"\n]*\\[^"\n]*"\s*:')
BLOCK_SCALAR_HEADER_RE = re.compile(r":\s*[|>][+\-0-9]*\s*\Z")
BLOCK_SCALAR_VALUE_RE = re.compile(r"[|>][+\-0-9]*\Z")
UNCLASSIFIED_USES_HEAD_RE = re.compile(
    r"^(?:---\s+)?(?:-\s+)?(?:\?\s*)?(?:[&*][A-Za-z_][A-Za-z0-9_-]*\s+)?['\"]?uses['\"]?\s*$"
)
USES_COLON_RE = re.compile(r"\buses\s*:")
REF_COMPONENT = r"(?!\.{1,2}(?:/|@))[A-Za-z0-9_.-]+"
SUBSET_KEY = (
    r"(?:'[^'\n]*'"
    r"|\"[^\"\\\n]*\""
    r"|[A-Za-z0-9_.\-/]+)"
)
SUBSET_MAP_ENTRY_RE = re.compile(rf"^{SUBSET_KEY}(?:\s*:(?:\s+(.*))?)?\s*$")
REMOTE_RE = re.compile(
    rf"{REF_COMPONENT}/{REF_COMPONENT}(?:/{REF_COMPONENT})*@[0-9a-fA-F]{{40}}\Z"
)


def meaningful(line):
    return bool(line.strip()) and not line.lstrip().startswith("#")


def strip_comment(text):
    return COMMENT_RE.sub("", text).rstrip()


def ref_problem(value):
    """Diagnostic for one ``uses:`` value, or None when it is acceptable."""
    quoted = len(value) >= 2 and value[0] == value[-1] and value[0] in "'\""
    inner = value[1:-1] if quoted else value
    if inner.startswith("./") or inner.startswith("docker://"):
        return None
    if quoted:
        return f"quoted action ref cannot be verified: {value}"
    if not REMOTE_RE.fullmatch(value):
        return f"action ref is not owner/repo[/path]@<40-hex SHA>: {value!r}"
    return None


def check_file(path):
    """Return one diagnostic per unacceptable ``uses:`` entry in ``path``."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        return [f"could not read file ({exc})"]
    problems = []
    block_indent = None
    prev_key_indent = -1
    prev_plain_value = False
    for number, raw in enumerate(lines, 1):
        if block_indent is not None:
            if not raw.strip() or len(raw) - len(raw.lstrip()) > block_indent:
                continue
            block_indent = None
        if not meaningful(raw):
            continue
        text = strip_comment(raw.strip())
        if not text:
            continue
        if MERGE_KEY_RE.search(text):
            problems.append(f"line {number}: YAML merge keys are unsupported in workflow files")
            continue
        if EXPLICIT_USES_RE.search(text) or ALIASED_KEY_RE.search(text) or ANCHORED_USES_KEY_RE.search(text):
            problems.append(f"line {number}: explicit or aliased mapping keys cannot be verified")
            continue
        if ESCAPED_DQ_KEY_RE.search(text):
            problems.append(
                f"line {number}: double-quoted mapping key with backslash escape cannot be verified"
            )
            continue
        match = USES_KEY_RE.fullmatch(text)
        if match:
            value = match.group("value").strip()
            if not value:
                problems.append(f"line {number}: uses: has no readable value")
            elif BLOCK_SCALAR_VALUE_RE.fullmatch(value):
                problems.append(f"line {number}: uses: must not use a block scalar value")
            else:
                problem = ref_problem(value)
                if problem:
                    problems.append(f"line {number}: {problem}")
            prev_key_indent = len(raw) - len(raw.lstrip())
            prev_plain_value = True
            continue
        if FLOW_USES_RE.search(text):
            problems.append(f"line {number}: flow-style uses: cannot be verified: {text}")
            continue
        if BLOCK_SCALAR_HEADER_RE.search(text):
            # Block content must outdent the mapping key holding the scalar.
            # On a list-item line (`- name: |`) that key starts after the
            # marker(s), not at the line's indentation, so sibling keys at
            # the key column end the block instead of being swallowed as
            # scalar content.
            rest = raw.lstrip()
            while rest.startswith("- "):
                rest = rest[2:].lstrip()
            block_indent = len(raw) - len(rest)
            prev_key_indent = block_indent
            prev_plain_value = False
            continue
        head = text.split(":", 1)[0]
        if UNCLASSIFIED_USES_HEAD_RE.match(head):
            problems.append(
                f"line {number}: unclassifiable uses-like mapping key cannot be verified: {text}"
            )
            continue
        colon_match = USES_COLON_RE.search(text)
        if colon_match and ("{" in text[: colon_match.start()] or "[" in text[: colon_match.start()]):
            problems.append(f"line {number}: flow-style uses: cannot be verified: {text}")
            continue
        # Positive subset classification: the line must be a mapping entry,
        # a list item, a document marker, or a continuation of the previous
        # entry's value. Anything else is outside the supported grammar and
        # is reported rather than silently accepted.
        stripped_leading = raw[: len(raw) - len(raw.lstrip())]
        indent = len(raw) - len(raw.lstrip())
        rest = text
        if rest.startswith("--- "):
            rest = rest[4:].lstrip()
        markers = 0
        while rest.startswith("- "):
            markers += 1
            rest = rest[2:].lstrip()
        entry = SUBSET_MAP_ENTRY_RE.match(rest)
        if "\t" in stripped_leading:
            problems.append(f"line {number}: tab indentation is outside the supported workflow subset: {text}")
        elif entry:
            prev_key_indent = indent + 2 * markers
            prev_plain_value = bool(entry.group(1) and entry.group(1).strip())
        elif markers or rest == "-":
            prev_key_indent = indent
            prev_plain_value = True
        elif rest in ("---", "..."):
            prev_plain_value = False
        elif prev_plain_value and indent > prev_key_indent:
            pass
        else:
            problems.append(
                f"line {number}: outside the supported workflow subset cannot be verified: {text}"
            )
    return problems


def main():
    files = sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])
    if not files:
        print(f"ERROR: no workflow files found in {WORKFLOWS}", file=sys.stderr)
        return 1
    problems = []
    for path in files:
        try:
            problems.extend(f"{path.name}: {problem}" for problem in check_file(path))
        except Exception as exc:  # fail closed on anything we cannot scan
            problems.append(f"{path.name}: could not scan uses: entries ({exc})")
    for problem in problems:
        print(f"ERROR: {problem}", file=sys.stderr)
    if problems:
        print(
            "All remote GitHub actions in workflows must be pinned to a full SHA.",
            file=sys.stderr,
        )
        return 1
    print(f"OK: all remote workflow actions are pinned to full SHAs ({len(files)} files checked)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
