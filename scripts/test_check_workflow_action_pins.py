"""Regression tests for the workflow action-pinning guard.

Every case goes through check_file(), so both pin classification and the
structural block-YAML subset parser are covered. ``uses`` is only consulted
at the locations GitHub Actions executes (``jobs.<job>.uses`` for reusable
workflows and ``jobs.<job>.steps[].uses``); anything outside the supported
subset is an error, never silently accepted.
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


def job_problem(uses_line):
    """Diagnostics for one job-level (reusable workflow) ``uses:`` line."""
    return file_verdict("name: demo\njobs:\n  call:\n    " + uses_line + "\n")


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
                if "uses:" in line:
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
        cases = {
            "uses:": "has no readable value",
            "uses: # v7": "has no readable value",
            "uses: *pinned_ref": "aliases",
            "uses: |": "block scalar",
            f"uses: {SHA} {SHA}": "owner/repo",
        }
        for line, fragment in cases.items():
            with self.subTest(line=line):
                verdict = problem(line)
                self.assertTrue(verdict, "expected a problem for: " + line)
                self.assertIn(fragment, verdict[0])

    def test_block_scalar_uses_with_indicators_rejected(self):
        for header in ("uses: |", "uses: |-", "uses: >-", "uses: |+2"):
            with self.subTest(header=header):
                verdict = file_verdict(
                    "name: demo\njobs:\n  build:\n    steps:\n"
                    f"      - {header}\n"
                    f"          actions/checkout@{SHA}\n"
                )
                self.assertTrue(verdict, "expected a problem for: " + header)
                self.assertIn("block scalar", verdict[0])

    # A step ``uses:`` entry is reported with its job/step context.
    def test_step_context_names_job_and_step(self):
        verdict = problem("uses: actions/checkout@v7")
        self.assertEqual(1, len(verdict))
        self.assertIn("job 'build'", verdict[0])
        self.assertIn("step 1", verdict[0])
        self.assertIn("line 5", verdict[0])

    # Reusable-workflow ``uses:`` at job level is checked like step ``uses:``.
    def test_job_level_uses_unpinned_rejected(self):
        verdict = job_problem("uses: my-org/reusable@v1")
        self.assertTrue(verdict)
        self.assertIn("job 'call'", verdict[0])

    def test_job_level_uses_pinned_allowed(self):
        text = (
            "name: demo\njobs:\n  call:\n"
            f"    uses: my-org/reusable/.github/workflows/x.yml@{SHA}\n"
            "    with:\n"
            "      foo: bar\n"
        )
        self.assertEqual([], file_verdict(text))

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

    def test_quoted_key_is_checked(self):
        self.assert_rejected('"uses": actions/checkout@v7')
        self.assert_rejected("'uses': actions/checkout@v7")
        # A quoted spelling of the key is still the same key: a pinned ref
        # behind it is fine.
        self.assertEqual(
            [], problem(f'"uses": actions/checkout@{SHA} # v7')
        )

    # Fail-closed structural subset: escaped keys, flow mappings, anchors,
    # aliases, tags, merge keys and explicit keys are rejected.
    def test_escaped_double_quoted_key_rejected_even_when_pinned(self):
        for key in ('"us\\u0065s"', '"us\\x65s"', '"\\u0075ses"', '"use\\u0073"'):
            with self.subTest(key=key):
                verdict = file_verdict(
                    "name: demo\njobs:\n  build:\n    steps:\n"
                    f"      - {key}: actions/checkout@{SHA}\n"
                )
                self.assertTrue(verdict, "expected a problem for: " + key)
                self.assertIn("backslash", verdict[0])

    def test_single_quoted_backslash_key_is_literal(self):
        # A backslash is literal inside single quotes, so 'us\\x65s' can never
        # read as `uses`: it is a different, inert key.
        verdict = file_verdict(
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - 'us\\x65s': something\n"
        )
        self.assertEqual([], verdict)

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
                self.assertIn("flow-style", verdict[0])

    def test_flow_mapping_value_rejected(self):
        # A flow mapping can never smuggle a `uses` entry past the walk,
        # pinned or not.
        for ref in ("actions/checkout@v7", f"actions/checkout@{SHA}"):
            with self.subTest(ref=ref):
                verdict = file_verdict(
                    "name: demo\njobs:\n  build:\n    steps:\n"
                    f"      - data: {{ uses: {ref} }}\n"
                )
                self.assertTrue(verdict)
                self.assertIn("flow-style", verdict[0])

    def test_bracket_flow_value_with_colon_rejected(self):
        verdict = file_verdict(
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - data: [uses: actions/checkout@v7]\n"
        )
        self.assertTrue(verdict)
        self.assertIn("flow", verdict[0])

    def test_explicit_aliased_and_merged_keys_rejected(self):
        unsupported = (
            "      ? uses\n",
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

    def test_merge_key_rejected(self):
        verdict = file_verdict(
            "name: demo\njobs:\n  build:\n"
            "    <<: *defaults\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        self.assertTrue(verdict)
        self.assertIn("merge", verdict[0])

    def test_anchored_step_rejected_even_when_pinned(self):
        verdict = problem(f"uses: &pinned actions/checkout@{SHA}")
        self.assertTrue(verdict)
        self.assertIn("anchor", verdict[0])

    def test_aliased_step_value_rejected(self):
        verdict = problem("uses: *pinned")
        self.assertTrue(verdict)
        self.assertIn("alias", verdict[0])

    def test_tagged_step_value_rejected(self):
        verdict = problem("uses: !remote actions/checkout@v7")
        self.assertTrue(verdict)
        self.assertIn("tag", verdict[0])

    # Block scalars are opaque: `uses:`-looking lines inside `run: |` (or a
    # folded `if: >-`) are literal text, never step keys.
    def test_block_scalar_content_is_not_scanned_as_mappings(self):
        text = (
            "name: demo\njobs:\n  build:\n    steps:\n"
            f"      - uses: actions/checkout@{SHA} # v7\n"
            "      - name: script\n"
            "        run: |\n"
            "          echo uses: actions/checkout@v4\n"
            "          echo uses:\n"
            '          echo "uses": hi\n'
            "      - name: folded\n"
            "        if: >-\n"
            "          github.event_name == 'push'\n"
        )
        self.assertEqual([], file_verdict(text))

    def test_block_scalar_alone_never_counts_as_uses(self):
        text = (
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - name: script\n"
            "        run: |\n"
            "          echo uses: actions/checkout@v4\n"
        )
        self.assertEqual([], file_verdict(text))

    def test_uses_inside_comment_is_ignored(self):
        text = (
            "name: demo\njobs:\n  build:\n"
            "    # uses: actions/checkout@v4\n"
            "    steps:\n"
            f"      - uses: actions/checkout@{SHA} # uses: actions/checkout@v4\n"
        )
        self.assertEqual([], file_verdict(text))

    def test_list_item_block_scalar_then_sibling_uses_is_scanned(self):
        # The block scalar sits on the `- name: |` line itself: the sibling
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

    # A bare scalar step is not a mapping; a bare `uses` line is not an entry.
    def test_scalar_step_is_rejected(self):
        for item in ("- justastring", "- uses"):
            with self.subTest(item=item):
                verdict = file_verdict(
                    "name: demo\njobs:\n  build:\n    steps:\n"
                    f"      {item}\n"
                )
                self.assertTrue(verdict)
                self.assertIn("must be a mapping", verdict[0])

    def test_bare_uses_line_is_rejected(self):
        verdict = file_verdict(
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - run: echo hi\n"
            "    uses\n"
        )
        self.assertTrue(verdict)
        self.assertIn("mapping entry", verdict[0])

    # Keys merely containing the word `uses` are plain entries, not the
    # action key.
    def test_uses_substring_keys_are_plain_values(self):
        text = (
            "name: demo\njobs:\n  build:\n"
            "    reuses: foo\n"
            "    my-uses: foo\n"
            "    custom_uses: foo\n"
            "    steps:\n"
            "      - run: echo uses: hi\n"
        )
        self.assertEqual([], file_verdict(text))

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

    def test_document_end_with_trailing_content_rejected(self):
        verdict = file_verdict("name: demo\n...\n... trailing\n")
        self.assertTrue(verdict)
        self.assertIn("trailing content", verdict[0])

    def test_content_after_document_end_rejected(self):
        verdict = file_verdict(
            "name: a\njobs:\n  b:\n    steps:\n"
            "      - run: echo hi\n"
            "...\n"
            "name: c\n"
        )
        self.assertTrue(verdict)
        self.assertIn("document end", verdict[0])

    def test_directive_rejected(self):
        verdict = file_verdict("%YAML 1.2\nname: demo\n")
        self.assertTrue(verdict)
        self.assertIn("directive", verdict[0])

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

    # Shape errors: steps must be lists of mappings, jobs and the top level
    # must be mappings.
    def test_steps_must_be_a_list(self):
        verdict = file_verdict(
            "name: demo\njobs:\n  build:\n    steps: justastring\n"
        )
        self.assertTrue(verdict)
        self.assertIn("must be a list", verdict[0])

    def test_job_must_be_a_mapping(self):
        verdict = file_verdict("name: demo\njobs:\n  build: hello\n")
        self.assertTrue(verdict)
        self.assertIn("job 'build' must be a mapping", verdict[0])

    def test_jobs_must_be_a_mapping(self):
        verdict = file_verdict("name: demo\njobs: [a]\n")
        self.assertTrue(verdict)
        self.assertIn("'jobs' must be a mapping", verdict[0])

    def test_top_level_must_be_a_mapping(self):
        verdict = file_verdict("- just\n- a\n")
        self.assertTrue(verdict)
        self.assertIn("top-level", verdict[0])

    # The supported subset is positively defined: lines belonging to no
    # recognized production are reported instead of being silently accepted,
    # so a green run proves every line was classified.
    def test_bare_scalar_line_outside_subset_rejected(self):
        verdict = file_verdict("name: demo\njobs:\n  build:\n    just some words\n")
        self.assertTrue(
            any("mapping entry" in item for item in verdict),
            verdict,
        )

    def test_more_indented_text_outside_subset_rejected(self):
        text = (
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - run: echo hello\n"
            "          wrapped continuation text\n"
        )
        verdict = file_verdict(text)
        self.assertTrue(
            any("inconsistent indentation" in item for item in verdict),
            verdict,
        )

    def test_tab_indentation_outside_subset_rejected(self):
        verdict = file_verdict("name: demo\njobs:\n\tbuild:\n")
        self.assertTrue(
            any("tab indentation" in item for item in verdict),
            verdict,
        )

    def test_no_space_mapping_outside_subset_rejected(self):
        verdict = file_verdict("name: demo\njobs:\n  build:\n    runs-on:ubuntu-latest\n")
        self.assertTrue(
            any("mapping entry" in item for item in verdict),
            verdict,
        )

    def test_duplicate_mapping_key_rejected(self):
        verdict = file_verdict(
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - run: echo a\n"
            "        run: echo b\n"
        )
        self.assertTrue(verdict)
        self.assertIn("duplicate", verdict[0])

    def test_inconsistent_indentation_rejected(self):
        verdict = file_verdict(
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - run: echo a\n"
            "       badly: indented\n"
        )
        self.assertTrue(verdict)
        self.assertIn("inconsistent", verdict[0])

    def test_multi_line_quoted_value_rejected(self):
        verdict = file_verdict(
            "name: demo\njobs:\n  build:\n    steps:\n"
            '      - run: "echo hello\n'
            '        world"\n'
        )
        self.assertTrue(verdict)
        self.assertIn("multi-line", verdict[0])

    def test_nested_mapping_entries_allowed(self):
        text = (
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - with:\n"
            "          args: first\n"
        )
        self.assertEqual([], file_verdict(text))

    def test_unterminated_flow_sequence_rejected(self):
        text = (
            "name: demo\njobs:\n  build:\n    steps:\n"
            "      - with:\n"
            "          args: [first,\n"
            "            uses: actions/checkout@v4]\n"
        )
        verdict = file_verdict(text)
        self.assertTrue(verdict)
        self.assertIn("flow sequence", verdict[0])


if __name__ == "__main__":
    unittest.main()
