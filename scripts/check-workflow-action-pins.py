#!/usr/bin/env python3
"""Fail if a workflow uses a remote GitHub action not pinned to a full SHA.

CI must not silently run code selected by a mutable ref: every remote
``uses: owner/repo[/path]@<40-hex SHA>`` is allowed, and anything else is reported.

This checker parses each workflow file with a small, restricted, fail-closed
block-YAML subset parser (stdlib only) and then walks only the locations
GitHub Actions executes: ``jobs.<job>.uses`` (reusable workflows) and
``jobs.<job>.steps[].uses``. Anything outside the supported subset is an
error, never silently accepted, so a green run proves every executed
``uses`` was classified.

Supported structural subset (parsed into dict/list/str nodes):

* Block mappings by indentation (``key: value`` with the value on the same
  line, or ``key:`` with a nested block on following lines) and block
  sequences (``- item``, ``- key: value`` starting a mapping item, and
  nested blocks under items).
* Plain scalars and single/double-quoted scalars on a single line.
  Single-quoted ``''`` is one literal quote. Double-quoted scalars
  containing a backslash escape are rejected: YAML would decode the escapes
  and this scanner does not emulate that decoding.
* Block scalars (``key: |`` / ``key: >`` with optional chomping/indent
  indicators) consumed structurally by indentation. Their content is opaque
  text: a ``uses:``-looking line inside a ``run: |`` block is never a key.
* Simple single-line flow sequences of plain scalars (``[main]``, possibly
  quoted elements) which parse to a list of strings.
* Full-line ``#`` comments and blank lines carry no entries. A trailing
  ``# ...`` comment, conventionally recording the original mutable tag
  (e.g. ``# v7``), is documentation only: absent, blank or arbitrary text.
* Leading ``---`` document markers (and ``...`` document ends, possibly
  several documents per file) are structural markers.
* Local (``./...``) and docker (``docker://...``) ``uses`` entries are
  ignored: they cannot select a remote action.

Fail-closed: flow mappings (``{...}``), anchors (``&x``), aliases (``*x``),
tags (``!x``), explicit keys (``?``), merge keys (``<<``), YAML directives,
tab indentation, multi-line plain/quoted scalars (continuation lines that
are not valid structure), unterminated flow sequences, document-end markers
with trailing content, content after a document end without a new ``---``
marker, duplicate mapping keys and inconsistent indentation are all
reported instead of being guessed at. ``steps`` must be a list of mappings.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"

REF_COMPONENT = r"(?!\.{1,2}(?:/|@))[A-Za-z0-9_.-]+"
REMOTE_RE = re.compile(
    rf"{REF_COMPONENT}/{REF_COMPONENT}(?:/{REF_COMPONENT})*@[0-9a-fA-F]{{40}}\Z"
)
BLOCK_HEADER_RE = re.compile(r"[|>][+\-0-9]*\Z")
PLAIN_KEY_RE = re.compile(r"[A-Za-z0-9_.\-/][A-Za-z0-9_.\-/ ]*")


class WorkflowError(Exception):
    """Fail-closed parse/walk error; the message already names the line."""


class Scalar(str):
    """A string scalar: ``quoted`` is None/'single'/'double', ``block`` marks
    block-scalar content, ``line`` is the 1-based source line."""

    def __new__(cls, value, line=0, quoted=None, block=False):
        obj = super().__new__(cls, value)
        obj.line = line
        obj.quoted = quoted
        obj.block = block
        return obj


class Seq(list):
    """A block/flow sequence; ``line`` is the 1-based line of its first item."""

    def __init__(self, *args, line=0):
        super().__init__(*args)
        self.line = line


class Map(dict):
    """A block mapping; ``line`` is the line of its first entry and
    ``elines`` maps each key to its entry line."""

    def __init__(self, *args, line=0):
        super().__init__(*args)
        self.line = line
        self.elines = {}


def fail(line_no, message):
    raise WorkflowError(f"line {line_no}: {message}")


def _closing(text, i):
    """Index of the quote closing text[i], or None when unterminated.

    A quote only opens quoting when it closes on the same line: a lone
    apostrophe (e.g. ``don't``) stays literal text. Single quotes escape as
    ``''``; a backslash inside double quotes only skips the next char here
    (double-quoted scalars with backslashes are rejected later).
    """
    quote = text[i]
    j = i + 1
    end = len(text)
    while j < end:
        ch = text[j]
        if quote == "'":
            if ch == "'":
                if j + 1 < end and text[j + 1] == "'":
                    j += 2
                    continue
                return j
            j += 1
            continue
        if ch == "\\":
            j += 2
            continue
        if ch == '"':
            return j
        j += 1
    return None


def strip_comment(text):
    """Remove a trailing ``#`` comment, honouring single-line quotes."""
    i = 0
    end = len(text)
    while i < end:
        ch = text[i]
        if ch in "'\"":
            close = _closing(text, i)
            if close is None:
                i += 1
                continue
            i = close + 1
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip()
        i += 1
    return text.rstrip()


def split_entry(text):
    """Split ``key: value`` at the first colon outside quotes.

    The colon only separates when followed by a space, a tab or the end of
    the line, so ``https://...`` and ``a:b`` stay literal. Returns
    ``(key_text, value_text)`` or None when there is no separator.
    """
    i = 0
    end = len(text)
    while i < end:
        ch = text[i]
        if ch in "'\"":
            close = _closing(text, i)
            if close is None:
                i += 1
                continue
            i = close + 1
            continue
        if ch == ":" and (i + 1 == end or text[i + 1] in " \t"):
            return text[:i], text[i + 1 :].strip()
        i += 1
    return None


def parse_single_quoted(text, line_no):
    if len(text) < 2 or text[-1] != "'" or _closing(text, 0) != len(text) - 1:
        fail(line_no, f"invalid single-quoted scalar (multi-line quoted scalars are unsupported): {text!r}")
    return Scalar(text[1:-1].replace("''", "'"), line=line_no, quoted="single")


def parse_double_quoted(text, line_no):
    if len(text) < 2 or text[-1] != '"' or _closing(text, 0) != len(text) - 1:
        fail(line_no, f"invalid double-quoted scalar (multi-line quoted scalars are unsupported): {text!r}")
    inner = text[1:-1]
    if "\\" in inner:
        fail(line_no, "double-quoted scalar with backslash escape is unsupported (escapes cannot be verified)")
    return Scalar(inner, line=line_no, quoted="double")


def parse_key(key_text, line_no):
    key = key_text.strip()
    if not key:
        fail(line_no, "empty mapping key is unsupported")
    if key == "<<":
        fail(line_no, "YAML merge keys ('<<') are unsupported in workflow files")
    first = key[0]
    if first == "'":
        return parse_single_quoted(key, line_no)
    if first == '"':
        return parse_double_quoted(key, line_no)
    if first == "*":
        fail(line_no, "YAML aliases ('*...') are unsupported in workflow files")
    if first == "&":
        fail(line_no, "YAML anchors ('&...') are unsupported in workflow files")
    if first == "!":
        fail(line_no, "YAML tags ('!...') are unsupported in workflow files")
    if first == "?":
        fail(line_no, "explicit mapping keys ('?...') are unsupported in workflow files")
    if not PLAIN_KEY_RE.fullmatch(key):
        fail(line_no, f"unsupported mapping key {key!r}: only plain, single- or double-quoted keys are supported")
    return key


class _Parser:
    """Recursive-descent parser for the restricted block-YAML subset."""

    def __init__(self, lines):
        self.lines = lines
        self.n = len(lines)

    def next_sig(self, pos):
        """Next non-blank, non-comment line index at or after pos, or None."""
        idx = pos
        while idx < self.n:
            stripped = self.lines[idx].strip()
            if stripped and not stripped.startswith("#"):
                return idx
            idx += 1
        return None

    def indent_of(self, idx):
        raw = self.lines[idx]
        i = 0
        while i < len(raw) and raw[i] in (" ", "\t"):
            i += 1
        if "\t" in raw[:i]:
            fail(idx + 1, "tab indentation is unsupported in workflow files")
        return i

    def analyze(self, idx):
        """(indent, comment-stripped content) for a significant line."""
        indent = self.indent_of(idx)
        return indent, strip_comment(self.lines[idx].strip())

    @staticmethod
    def is_marker(content):
        return (
            content == "---"
            or content.startswith("--- ")
            or content == "..."
            or content.startswith("... ")
        )

    # -- block scalar consumption --------------------------------------

    def consume_block(self, pos, header_indent, _header_line_no):
        """Skip opaque block-scalar content; return the next unconsumed index.

        Blank lines are neutral. Every other line indented further than the
        header key column is content (even ``#`` lines: comments are not
        recognised inside block scalars). A less-indented content line is
        inconsistent; a line at or before the header column ends the scalar.
        """
        content_indent = None
        idx = pos
        while idx < self.n:
            raw = self.lines[idx]
            if not raw.strip():
                idx += 1
                continue
            indent = self.indent_of(idx)
            if indent <= header_indent:
                break
            if content_indent is None:
                content_indent = indent
            elif indent < content_indent:
                fail(idx + 1, "inconsistent indentation in block scalar content")
            idx += 1
        return idx

    # -- scalar values ---------------------------------------------------

    def parse_flow_seq(self, text, line_no):
        if not text.endswith("]"):
            fail(line_no, f"unterminated flow sequence (multi-line flow sequences are unsupported): {text!r}")
        inner = text[1:-1].strip()
        seq = Seq(line=line_no)
        if not inner:
            return seq
        for part in self.split_flow_parts(inner, line_no):
            element = part.strip()
            if not element:
                fail(line_no, f"empty entry in flow sequence: {text!r}")
            seq.append(self.parse_flow_element(element, line_no))
        return seq

    def split_flow_parts(self, inner, line_no):
        parts = []
        current = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch in "'\"":
                close = _closing(inner, i)
                if close is None:
                    fail(line_no, f"unterminated quote in flow sequence: {inner!r}")
                current.append(inner[i : close + 1])
                i = close + 1
                continue
            if ch == ",":
                parts.append("".join(current))
                current = []
                i += 1
                continue
            if ch in "{}[]":
                fail(line_no, "flow mappings and nested flow collections are unsupported in workflow files")
            current.append(ch)
            i += 1
        parts.append("".join(current))
        return parts

    def parse_flow_element(self, text, line_no):
        first = text[0]
        if first == "'":
            return str(parse_single_quoted(text, line_no))
        if first == '"':
            return str(parse_double_quoted(text, line_no))
        if first in "&*!?":
            fail(line_no, f"unsupported flow sequence entry: {text!r}")
        if ":" in text or "{" in text or "}" in text or "[" in text or "]" in text:
            fail(line_no, f"flow mappings are unsupported in workflow files (entry: {text!r})")
        return text

    def parse_value(self, text, line_no):
        """Parse a same-line mapping value: scalar or single-line flow list."""
        first = text[0]
        if first == "{":
            fail(line_no, "flow-style mappings ('{...}') are unsupported in workflow files")
        if first == "&":
            fail(line_no, "YAML anchors ('&...') are unsupported in workflow files")
        if first == "*":
            fail(line_no, "YAML aliases ('*...') are unsupported in workflow files")
        if first == "!":
            fail(line_no, "YAML tags ('!...') are unsupported in workflow files")
        if first == "?":
            fail(line_no, "explicit mapping keys ('?...') are unsupported in workflow files")
        if first == "[":
            return self.parse_flow_seq(text, line_no)
        if first == "|" or first == ">":
            fail(line_no, f"invalid block scalar header: {text!r}")
        if first == "'":
            return parse_single_quoted(text, line_no)
        if first == '"':
            return parse_double_quoted(text, line_no)
        if text == "-" or text.startswith("- "):
            fail(line_no, "block sequences must start on their own lines, not after 'key:'")
        if first in ",:]}`@%#":
            fail(line_no, f"unsupported value: {text!r}")
        return Scalar(text, line=line_no)

    def parse_item_scalar(self, text, line_no):
        first = text[0]
        if first == "'":
            return parse_single_quoted(text, line_no)
        if first == '"':
            return parse_double_quoted(text, line_no)
        if first in ",:]}`@%#":
            fail(line_no, f"unsupported list item: {text!r}")
        return Scalar(text, line=line_no)

    # -- block structure ---------------------------------------------------

    def parse_block(self, idx):
        """Parse the nested block starting at significant line idx."""
        indent, content = self.analyze(idx)
        if content == "-" or content.startswith("- "):
            return self.parse_sequence(idx)
        if content.startswith("-\t"):
            fail(idx + 1, "tab indentation is unsupported in workflow files")
        if content.startswith("%"):
            fail(idx + 1, "YAML directives are unsupported in workflow files")
        if content.startswith("..."):
            fail(idx + 1, "document end marker '...' must not have trailing content" if content != "..." else "unexpected document end marker '...'")
        first = content[:1]
        if first == "{":
            fail(idx + 1, "flow-style mappings ('{...}') are unsupported in workflow files")
        if first == "&":
            fail(idx + 1, "YAML anchors ('&...') are unsupported in workflow files")
        if first == "*":
            fail(idx + 1, "YAML aliases ('*...') are unsupported in workflow files")
        if first == "!":
            fail(idx + 1, "YAML tags ('!...') are unsupported in workflow files")
        if first == "?" and (len(content) == 1 or content[1] in " \t"):
            fail(idx + 1, "explicit mapping keys ('?...') are unsupported in workflow files")
        if first == "[":
            return self.parse_flow_seq(content, idx + 1), idx + 1
        if first in "'\"":
            if first == "'":
                return parse_single_quoted(content, idx + 1), idx + 1
            return parse_double_quoted(content, idx + 1), idx + 1
        if first == "|" or first == ">":
            if not BLOCK_HEADER_RE.fullmatch(content):
                fail(idx + 1, f"invalid block scalar header: {content!r}")
            end = self.consume_block(idx + 1, indent, idx + 1)
            return Scalar("", line=idx + 1, block=True), end
        if split_entry(content) is None:
            fail(idx + 1, f"expected a mapping entry with ':', got {content[:80]!r}")
        return self.parse_mapping(idx)

    def parse_mapping(self, start_idx, first=None):
        if first is None:
            key_indent, content = self.analyze(start_idx)
            first_no = start_idx + 1
            pos = start_idx + 1
        else:
            key_indent, content, first_no, pos = first
        mapping = Map(line=first_no)
        pending = (content, first_no, pos)
        while True:
            if pending is None:
                idx = self.next_sig(pos)
                if idx is None:
                    return mapping, self.n
                indent, content = self.analyze(idx)
                if indent == 0 and (self.is_marker(content) or content.startswith("%")):
                    return mapping, idx
                if indent < key_indent:
                    return mapping, idx
                if indent > key_indent:
                    fail(idx + 1, f"inconsistent indentation: mapping entries sit at column {key_indent}")
                if content == "-" or content.startswith("- ") or content.startswith("-\t"):
                    fail(idx + 1, f"expected a mapping entry with ':', found a list item: {content[:80]!r}")
                first_no = idx + 1
                pos = idx + 1
            else:
                content, first_no, pos = pending
                pending = None
            if content.startswith("%"):
                fail(first_no, "YAML directives are unsupported in workflow files")
            entry = split_entry(content)
            if entry is None:
                if content == "?" or content.startswith("? ") or content.startswith("?\t"):
                    fail(first_no, "explicit mapping keys ('?...') are unsupported in workflow files")
                fail(first_no, f"expected a mapping entry with ':', got {content[:80]!r}")
            key_text, value_text = entry
            key = parse_key(key_text, first_no)
            if key in mapping:
                fail(first_no, f"duplicate mapping key {key!r}")
            mapping.elines[key] = first_no
            if value_text == "":
                nxt = self.next_sig(pos)
                if nxt is None:
                    mapping[key] = None
                    return mapping, self.n
                next_indent, next_content = self.analyze(nxt)
                if next_indent == 0 and (self.is_marker(next_content) or next_content.startswith("%")):
                    mapping[key] = None
                    return mapping, nxt
                if next_indent <= key_indent:
                    mapping[key] = None
                    pos = nxt
                    continue
                sub, pos = self.parse_block(nxt)
                mapping[key] = sub
                continue
            if BLOCK_HEADER_RE.fullmatch(value_text):
                end = self.consume_block(pos, key_indent, first_no)
                mapping[key] = Scalar("", line=first_no, block=True)
                pos = end
                continue
            mapping[key] = self.parse_value(value_text, first_no)

    def parse_sequence(self, start_idx, first=None):
        if first is None:
            seq_indent, content = self.analyze(start_idx)
            first_no = start_idx + 1
            pos = start_idx + 1
        else:
            seq_indent, content, first_no, pos = first
        seq = Seq(line=first_no)
        pending = (content, first_no, pos)
        while True:
            if pending is None:
                idx = self.next_sig(pos)
                if idx is None:
                    return seq, self.n
                indent, content = self.analyze(idx)
                if indent == 0 and (self.is_marker(content) or content.startswith("%")):
                    return seq, idx
                if indent < seq_indent:
                    return seq, idx
                if indent > seq_indent:
                    fail(idx + 1, f"inconsistent indentation: list items sit at column {seq_indent}")
                first_no = idx + 1
                pos = idx + 1
            else:
                content, first_no, pos = pending
                pending = None
            if content.startswith("-\t"):
                fail(first_no, "tab indentation is unsupported in workflow files")
            if content == "-":
                rest = ""
                keycol = seq_indent + 2
            elif content.startswith("- "):
                tail = content[2:]
                rest = tail.lstrip(" ")
                keycol = seq_indent + 2 + (len(tail) - len(rest))
            else:
                # A non-item line at the sequence indent ends the sequence;
                # only reachable for real lines (overrides always start items).
                return seq, idx
            if rest == "":
                nxt = self.next_sig(pos)
                if nxt is None:
                    fail(first_no, "empty list item is unsupported in workflow files")
                next_indent, next_content = self.analyze(nxt)
                if next_indent <= seq_indent or (next_indent == 0 and self.is_marker(next_content)):
                    fail(first_no, "empty list item is unsupported in workflow files")
                sub, pos = self.parse_block(nxt)
                seq.append(sub)
                continue
            first_char = rest[0]
            if first_char == "{":
                fail(first_no, "flow-style mappings ('{...}') are unsupported in workflow files")
            if first_char == "&":
                fail(first_no, "YAML anchors ('&...') are unsupported in workflow files")
            if first_char == "*":
                fail(first_no, "YAML aliases ('*...') are unsupported in workflow files")
            if first_char == "!":
                fail(first_no, "YAML tags ('!...') are unsupported in workflow files")
            if first_char == "?" and (len(rest) == 1 or rest[1] in " \t"):
                fail(first_no, "explicit mapping keys ('?...') are unsupported in workflow files")
            if rest == "-" or rest.startswith("- "):
                sub, pos = self.parse_sequence(pos, first=(keycol, rest, first_no, pos))
                seq.append(sub)
                continue
            if rest.startswith("-\t"):
                fail(first_no, "tab indentation is unsupported in workflow files")
            if first_char == "[":
                seq.append(self.parse_flow_seq(rest, first_no))
                continue
            if first_char == "|" or first_char == ">":
                if not BLOCK_HEADER_RE.fullmatch(rest):
                    fail(first_no, f"invalid block scalar header: {rest!r}")
                end = self.consume_block(pos, seq_indent, first_no)
                seq.append(Scalar("", line=first_no, block=True))
                pos = end
                continue
            if split_entry(rest) is not None:
                sub, pos = self.parse_mapping(pos, first=(keycol, rest, first_no, pos))
                seq.append(sub)
                continue
            seq.append(self.parse_item_scalar(rest, first_no))

    # -- documents -----------------------------------------------------------

    def parse_documents(self):
        docs = []
        pos = 0
        closed = False
        override = None
        while True:
            if override is not None:
                indent, content, line_no, pos = override
                override = None
                if content == "-" or content.startswith("- "):
                    node, pos = self.parse_sequence(pos, first=(indent, content, line_no, pos))
                elif split_entry(content) is None:
                    fail(line_no, f"expected a mapping entry with ':', got {content[:80]!r}")
                else:
                    node, pos = self.parse_mapping(pos, first=(indent, content, line_no, pos))
                docs.append(node)
                closed = False
                continue
            idx = self.next_sig(pos)
            if idx is None:
                return docs
            indent, content = self.analyze(idx)
            if content.startswith("%"):
                fail(idx + 1, "YAML directives are unsupported in workflow files")
            if indent == 0 and (content == "..." or content.startswith("... ")):
                if content != "...":
                    fail(idx + 1, "document end marker '...' must not have trailing content")
                closed = True
                pos = idx + 1
                continue
            if indent == 0 and (content == "---" or content.startswith("--- ")):
                closed = False
                pos = idx + 1
                rest = content[3:].strip()
                if rest:
                    override = (0, rest, idx + 1, pos)
                continue
            if closed:
                fail(idx + 1, "content after document end marker '...' must start a new document with '---'")
            if indent != 0:
                fail(idx + 1, "inconsistent indentation: top-level entries must start at column 0")
            node, pos = self.parse_block(idx)
            docs.append(node)
            closed = False


# -- semantic walk -----------------------------------------------------------


def entry_line(mapping, key, value):
    line = getattr(value, "line", None)
    if line is not None:
        return line
    return mapping.elines.get(key, mapping.line)


def check_uses(value, line_no, context):
    """Diagnostic for one ``uses:`` value, or None when it is acceptable."""
    prefix = f"line {line_no}: {context}: "
    if value is None:
        return prefix + "'uses' has no readable value"
    if isinstance(value, Scalar) and value.block:
        return prefix + "'uses' must not use a block scalar value"
    if isinstance(value, (dict, list)):
        return prefix + "'uses' must be a plain action ref string"
    text = str(value)
    quoted = getattr(value, "quoted", None)
    if quoted is None:
        if text.startswith("./") or text.startswith("docker://"):
            return None
        if not REMOTE_RE.fullmatch(text):
            return prefix + f"action ref is not owner/repo[/path]@<40-hex SHA>: {text!r}"
        return None
    if text.startswith("./") or text.startswith("docker://"):
        return None
    quote = "'" if quoted == "single" else '"'
    return prefix + f"quoted action ref cannot be verified: {quote}{text}{quote}"


def check_step(job_id, number, step, fallback_line):
    context = f"job {job_id!r} step {number}"
    if not isinstance(step, dict):
        return [f"line {getattr(step, 'line', fallback_line)}: {context} must be a mapping"]
    if isinstance(step.get("name"), str) and step["name"]:
        context += f" ({str(step['name'])[:60]!r})"
    if "uses" not in step:
        return []
    return [
        problem
        for problem in [
            check_uses(step["uses"], step.elines.get("uses", step.line), context)
        ]
        if problem is not None
    ]


def check_job(job_id, job, fallback_line):
    if not isinstance(job, dict):
        return [f"line {getattr(job, 'line', fallback_line)}: job {job_id!r} must be a mapping"]
    problems = []
    context = f"job {job_id!r}"
    if "uses" in job:
        problem = check_uses(job["uses"], job.elines.get("uses", job.line), context)
        if problem is not None:
            problems.append(problem)
    if "steps" not in job:
        return problems
    steps = job["steps"]
    steps_line = entry_line(job, "steps", steps)
    if not isinstance(steps, list):
        return problems + [f"line {steps_line}: {context}: 'steps' must be a list"]
    for number, step in enumerate(steps, 1):
        problems.extend(check_step(job_id, number, step, steps_line))
    return problems


def check_docs(docs):
    problems = []
    for doc in docs:
        if doc is None:
            continue
        if not isinstance(doc, dict):
            problems.append(f"line {doc.line}: top-level document must be a mapping")
            continue
        jobs = doc.get("jobs")
        if jobs is None:
            continue
        if not isinstance(jobs, dict):
            problems.append(
                f"line {entry_line(doc, 'jobs', jobs)}: top-level 'jobs' must be a mapping"
            )
            continue
        for job_id, job in jobs.items():
            problems.extend(check_job(job_id, job, jobs.line))
    return problems


def check_file(path):
    """Return one diagnostic per problem in ``path`` (empty when clean)."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return [f"could not read file ({exc})"]
    try:
        docs = _Parser(text.splitlines()).parse_documents()
    except WorkflowError as exc:
        return [str(exc)]
    try:
        return check_docs(docs)
    except WorkflowError as exc:
        return [str(exc)]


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
