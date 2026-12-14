"""Regression tests for the workflow action-pinning guard.

Every case goes through check_file(), so both value classification and the
line-oriented structural layer are covered. The accepted/rejected choices
made by the checker (comments, quoting, local/docker refs) are asserted here.
"""

import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("check-workflow-action-pins.py")
_spec = importlib.util.spec_from_file_location("check_workflow_action_pins", MODULE_PATH)
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"


def file_verdict(workflow_text):
    """Return guard diagnostics for a temp workflow file."""
    with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as handle:
        handle.write(workflow_text)
        path = Path(handle.name)
    try:
        return guard.check_file(path)
    finally:
        path.unlink()


def problem(uses_line):
    """Diagnostics for one ``uses:`` line in a minimal step."""
    return file_verdict("name: demo\njobs:\n  build:\n    steps:\n      - " + uses_line + "\n")


class WorkflowActionPinGuardTests(unittest.TestCase):
    def assert_rejected(self, uses_line):
        self.assertTrue(problem(uses_line), "expected a problem for: " + uses_line)

    def assert_allowed(self, uses_line):
        self.assertEqual([], problem(uses_line), "expected no problem for: " + uses_line)

    # Every ref currently in the repository is accepted, and the sweep is
    # not vacuous: it must actually see pinned remote uses entries.
    def test_all_workflow_files_are_pinned(self):
        files = sorted([*guard.WORKFLOWS.glob("*.yml"), *guard.WORKFLOWS.glob("*.yaml")])
        self.assertTrue(files)
        pinned = 0
        for path in files:
            self.assertEqual([], guard.check_file(path), path.name)
            for line in path.read_text(encoding="utf-8").splitlines():
                if guard.USES_KEY_RE.fullmatch(guard.strip_comment(line.strip())):
                    pinned += 1
        self.assertGreater(pinned, 0)

    # Mutable and malformed refs are rejected.
    def test_mutable_tag_rejected(self):
        self.assert_rejected("uses: actions/checkout@v7")
        self.assert_rejected("uses: actions/checkout@v7 # pinned?")
        self.assert_rejected("uses: actions/cache/restore@v5")

    def test_short_sha_rejected(self):
        self.assert_rejected(f"uses: actions/checkout@{SHA[:-1]}")

    def test_long_sha_rejected(self):
        self.assert_rejected(f"uses: actions/checkout@{SHA}0")

    def test_missing_owner_and_path_traversal_rejected(self):
        self.assert_rejected(f"uses: checkout@{SHA}")
        self.assert_rejected(f"uses: actions/cache/../restore@{SHA}")
        self.assert_rejected(f"uses: actions/cache/./restore@{SHA}")
        self.assert_rejected(f"uses: actions/cache//restore@{SHA}")
        self.assert_rejected(f"uses: actions/cache/restore@{SHA[:-1]}")

    def test_pinned_action_subpaths_allowed(self):
        self.assert_allowed(f"uses: actions/cache/restore@{SHA}")
        self.assert_allowed(f"uses: actions/cache/save@{SHA}")
        self.assert_allowed(f"uses: actions/checkout/.github/actions/setup@{SHA}")

    def test_malformed_values_rejected(self):
        for value in ("", "# v7", "*pinned_ref", "|\n        " + SHA, f"{SHA} {SHA}"):
            with self.subTest(value=value):
                self.assertTrue(file_verdict(f"name: demo\njobs:\n  build:\n    steps:\n      - uses: {value}\n"))

    def test_flow_mapping_rejected_independent_of_key_order(self):
        for uses_entry in (
            "{ uses: actions/checkout@v7, name: checkout }",
            "{ name: checkout, uses: actions/checkout@v7 }",
            "{ name: checkout, 'uses': actions/checkout@v7 }",
            f"{{ name: checkout, uses: actions/checkout@{SHA} }}",
        ):
            with self.subTest(uses_entry=uses_entry):
                text = (
                    "name: demo\njobs:\n  build:\n    steps:\n"
                    f"      - {uses_entry}\n"
                )
                verdict = file_verdict(text)
                self.assertTrue(verdict)
                self.assertIn("flow-style uses", verdict[0])

    def test_explicit_aliased_and_merged_keys_rejected(self):
        unsupported = (
            "      ? uses\n      : actions/checkout@v7\n",
            "      - { &action uses: actions/checkout@v7 }\n",
            "      - { *action: actions/checkout@v7 }\n",
            "      - { <<: *defaults }\n",
        )
        for lines in unsupported:
            with self.subTest(lines=lines):
                verdict = file_verdict(
                    "name: demo\njobs:\n  build:\n    steps:\n" + lines
                )
                self.assertTrue(verdict)

    def test_quoted_key_is_checked(self):
        self.assert_rejected('"uses": actions/checkout@v7')

    # Comments are annotation only: absent, blank or arbitrary text.
    def test_no_comment_accepted(self):
        self.assert_allowed(f"uses: actions/checkout@{SHA}")

    def test_blank_comment_accepted(self):
        self.assert_allowed(f"uses: actions/checkout@{SHA} #")
        self.assert_allowed(f"uses: actions/checkout@{SHA} #   ")

    def test_tag_comment_accepted(self):
        self.assert_allowed(f"uses: actions/checkout@{SHA} # v7")

    def test_uppercase_sha_accepted(self):
        self.assert_allowed(f"uses: actions/checkout@{SHA.upper()} # v7")

    # Local and docker uses entries cannot select a remote action.
    def test_local_action_ignored(self):
        self.assert_allowed("uses: ./ci/actions/local")

    def test_docker_action_ignored(self):
        self.assert_allowed("uses: docker://alpine:3.20")

    # Quoted values: remote refs are rejected explicitly, while quoted
    # local/docker refs are ignored per the checker docstring.
    def test_quoted_pinned_ref_rejected(self):
        verdict = problem(f'uses: "actions/checkout@{SHA}" # v7')
        self.assertTrue(verdict)
        self.assertIn("quoted", verdict[0])

    def test_quoted_mutable_ref_rejected(self):
        self.assert_rejected("uses: 'actions/checkout@v7'")

    def test_quoted_local_and_docker_ignored(self):
        self.assert_allowed("uses: './ci/actions/local'")
        self.assert_allowed("uses: 'docker://alpine:3.20'")

    # One diagnostic per problem, including the offending line.
    # Fail-closed structural subset (auditor finding seq1119): escaped keys,
    # block scalars, multi-document files and the unclassifiable catch-all.
    def test_escaped_double_quoted_key_rejected_even_when_pinned(self):
        for key in ('"us\\u0065s"', '"us\\x65s"', '"\\u0075ses"', '"use\\u0073"'):
            with self.subTest(key=key):
                verdict = file_verdict(
                    "name: demo\njobs:\n  build:\n    steps:\n"
                    f"      - {key}: actions/checkout@{SHA}\n"
                )
                self.assertTrue(verdict, "expected a problem for: " + key)
                self.assertIn("backslash", verdict[0])

    def test_escaped_double_quoted_key_in_flow_rejected(self):
        verdict = file_verdict(
            "name: demo\njobs:\n  build:\n    steps:\n"
            f"      - {{\"us\\u0065s\": actions/checkout@{SHA}}}\n"
        )
        self.assertTrue(verdict)
        self.assertIn("backslash", verdict[0])

    def test_single_quoted_backslash_key_is_literal(self):
        # A backslash is literal inside single quotes, so 'us\\x65s' can never
        # read as `uses`: it is a different, inert key.
        verdict = file_verdict(
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - 'us\\x65s': something\n"
        )
        self.assertEqual([], verdict)

    def test_block_scalar_content_is_not_scanned_as_mappings(self):
        text = (
            "name: demo\njobs:\n  build:\n    steps:\n"
            f"      - uses: actions/checkout@{SHA} # v7\n"
            "      - name: script\n"
            "        run: |\n"
            "          echo uses: actions/checkout@v7\n"
            "          echo uses:\n"
            '          echo "uses": hi\n'
            "      - name: folded\n"
            "        if: >-\n"
            "          github.event_name == 'push'\n"
        )
        self.assertEqual([], file_verdict(text))

    def test_list_item_block_scalar_then_sibling_uses_is_scanned(self):
        # The block scalar sits on the `- name:` line itself: the sibling
        # `uses:` aligns with the `name` key column (past the list marker),
        # so it ends the block and must be scanned like any other entry.
        template = (
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - name: |\n"
            "          checkout\n"
            "        uses: %s\n"
        )
        unpinned = file_verdict(template % "actions/checkout@v7")
        self.assertTrue(unpinned, "sibling uses after list-item block scalar must be scanned")
        pinned = file_verdict(template % f"actions/checkout@{SHA}")
        self.assertEqual([], pinned)

    def test_uses_with_block_scalar_value_rejected(self):
        for header in ("uses: |", "uses: |-", "uses: >-", "uses: |+2"):
            with self.subTest(header=header):
                verdict = file_verdict(
                    "name: demo\njobs:\n  build:\n    steps:\n"
                    f"      - {header}\n"
                    f"        actions/checkout@{SHA}\n"
                )
                self.assertTrue(verdict, "expected a problem for: " + header)
                self.assertIn("block scalar", verdict[0])

    def test_bare_uses_head_rejected(self):
        for lines in (
            "      - uses\n",
            "      uses\n",
            "--- uses: actions/checkout@v7\n",
        ):
            with self.subTest(lines=lines):
                verdict = file_verdict(
                    "name: demo\njobs:\n  build:\n    steps:\n" + lines
                )
                self.assertTrue(verdict, "expected a problem for: " + repr(lines))
                self.assertIn("unclassifiable", verdict[0])

    def test_uses_word_after_entry_colon_is_plain_value(self):
        for line in (
            "run: echo uses: hi",
            "- run: echo uses: hi",
            "reuses: foo",
            "my-uses: foo",
            "custom_uses: foo",
        ):
            with self.subTest(line=line):
                self.assertEqual(
                    [],
                    file_verdict(
                        "name: demo\njobs:\n  build:\n    steps:\n      "
                        + line
                        + "\n"
                    ),
                )

    def test_bracket_flow_uses_rejected(self):
        verdict = file_verdict(
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - data: [uses: actions/checkout@v7]\n"
        )
        self.assertTrue(verdict)
        self.assertIn("flow-style", verdict[0])

    def test_multi_document_files_scanned_with_same_rules(self):
        ok = (
            "name: a\njobs:\n  b:\n    steps:\n"
            f"      - uses: actions/checkout@{SHA} # v7\n"
            "...\n---\n"
            "name: c\njobs:\n  d:\n    steps:\n"
            f"      - uses: actions/checkout@{SHA} # v7\n"
        )
        self.assertEqual([], file_verdict(ok))
        bad = (
            "name: a\njobs:\n  b:\n    steps:\n"
            f"      - uses: actions/checkout@{SHA} # v7\n"
            "---\n"
            "name: c\njobs:\n  d:\n    steps:\n"
            "      - uses: actions/checkout@v7\n"
        )
        verdict = file_verdict(bad)
        self.assertEqual(1, len(verdict))
        self.assertIn("line 11", verdict[0])

    def test_each_bad_entry_gets_its_own_diagnostic(self):
        text = (
            "name: demo\njobs:\n  build:\n    steps:\n"
            f"      - uses: actions/checkout@v7\n"
            f"      - uses: actions/checkout@{SHA[:-1]}\n"
        )
        verdict = file_verdict(text)
        self.assertEqual(2, len(verdict))
        self.assertIn("line 5", verdict[0])
        self.assertIn("line 6", verdict[1])

    def test_workflow_without_uses_entries_allowed(self):
        self.assertEqual([], file_verdict("name: demo\njobs:\n  build:\n    runs-on: ubuntu-latest\n"))

    # The supported subset is positively defined: lines belonging to no
    # recognized production are reported instead of silently accepted, so
    # a green run proves every line was classified.
    def test_bare_scalar_line_outside_subset_rejected(self):
        verdict = file_verdict("name: demo\njobs:\n  build:\n    just some words\n")
        self.assertTrue(
            any("outside the supported workflow subset" in item for item in verdict),
            verdict,
        )

    def test_tab_indentation_outside_subset_rejected(self):
        verdict = file_verdict("name: demo\njobs:\n\tbuild:\n")
        self.assertTrue(
            any("tab indentation" in item for item in verdict),
            verdict,
        )

    def test_no_space_mapping_outside_list_item_rejected(self):
        verdict = file_verdict("name: demo\njobs:\n  build:\n    runs-on:ubuntu-latest\n")
        self.assertTrue(
            any("outside the supported workflow subset" in item for item in verdict),
            verdict,
        )

    def test_continuation_of_plain_value_and_nested_entries_allowed(self):
        text = (
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - run: echo hello\n"
            "          wrapped continuation text\n"
            "      - with:\n"
            "          args: first\n"
        )
        self.assertEqual([], file_verdict(text))

    def test_unpinned_uses_on_flow_continuation_line_rejected(self):
        text = (
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - with:\n"
            "          args: [first,\n"
            "            uses: actions/checkout@v4]\n"
        )
        self.assertTrue(file_verdict(text))


if __name__ == "__main__":
    unittest.main()
