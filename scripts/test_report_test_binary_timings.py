"""Focused stdlib tests for normal Cargo test-binary timing artifacts."""

import contextlib
import csv
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "binary_timings", Path(__file__).with_name("report-test-binary-timings.py")
)
timings = importlib.util.module_from_spec(spec)
spec.loader.exec_module(timings)


OK = ("test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; "
      "0 filtered out; finished in 1.23s\n")
RUN = "     Running unittests src/lib.rs (target/debug/deps/qid_worker-ab12)\n"


class BinaryTimingsTests(unittest.TestCase):
    def test_colored_multiple_binaries_and_doc_tests(self):
        log = (
            "Compiling qid-worker\n"
            "\x1b[1m\x1b[32m     Running\x1b[0m unittests src/lib.rs "
            "(target/debug/deps/qid_worker-ab12)\n"
            "running 3 tests\ntest private_test_name ... ok\n" + OK +
            "     Running unittests src/main.rs (target/debug/deps/qidd-cd34)\n"
            "running 0 tests\n"
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; "
            "0 filtered out; finished in 0.00s\n"
            "   Doc-tests qid_worker\n" + OK + "   Doc-tests qid_core\n" + OK
        )
        self.assertEqual(timings.parse_timings(io.StringIO(log)), [
            ("qid_worker-ab12", "1.23", "ok", "2", "0", "1", "0", "0"),
            ("qidd-cd34", "0.00", "ok", "0", "0", "0", "0", "0"),
        ])

    def test_doc_test_marker_does_not_detach_a_later_binary_summary(self):
        log = (
            "   Doc-tests qid_core\n"
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; "
            "0 filtered out; finished in 0.01s\n"
            + RUN + OK
        )
        self.assertEqual(timings.parse_timings(io.StringIO(log)), [
            ("qid_worker-ab12", "1.23", "ok", "2", "0", "1", "0", "0"),
        ])

    def test_nested_child_output_fails_closed_with_safe_event_context(self):
        log = (
            RUN
            + "running 128 tests\n"
            + "test private_outer_name ... \n"
            + "running 1 test\n"
            + "test private_child_name ... ok\n"
            + "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
              "127 filtered out; finished in 0.00s\n"
            + "ok\n"
            + "test result: ok. 128 passed; 0 failed; 0 ignored; 0 measured; "
              "0 filtered out; finished in 1.00s\n"
        )
        with self.assertRaisesRegex(
            ValueError,
            "libtest summary has no executable at line 8 "
            "\(parser context: Cargo libtest summary at line 6\)",
        ) as caught:
            timings.parse_timings(io.StringIO(log))
        self.assertNotIn("private_outer_name", str(caught.exception))
        self.assertNotIn("private_child_name", str(caught.exception))
        self.assertNotIn("target/debug", str(caught.exception))

    def test_interleaved_doc_test_summary_cannot_be_attributed_to_binary(self):
        log = (
            "   Doc-tests qid_core\n"
            + RUN
            + "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; "
              "0 filtered out; finished in 0.01s\n"
            + "test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; "
              "0 filtered out; finished in 12.34s\n"
        )
        with self.assertRaisesRegex(ValueError, "interleaved doc-test output"):
            timings.parse_timings(io.StringIO(log))

    def test_windows_crlf_failed_binary_csv_has_no_paths_or_test_names(self):
        log = (
            "     Running tests/worker.rs "
            "(D:\\a\\project (copy)\\target\\debug\\deps\\worker-deadbeef.exe)\r\n"
            "test private_test_name ... FAILED\r\n"
            "failures:\r\n    private_test_name\r\n"
            "test result: FAILED. 1 passed; 2 failed; 3 ignored; 4 measured; "
            "5 filtered out; finished in 12.50s\r\n"
            "error: test failed, to rerun pass `-p qid-worker --test worker`\r\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            source, output = Path(directory) / "cargo.log", Path(directory) / "timings.csv"
            source.write_bytes(log.encode("utf-8"))
            self.assertEqual(timings.main(["--input", str(source), "--output", str(output)]), 0)
            with output.open(newline="", encoding="utf-8") as handle:
                self.assertEqual(list(csv.DictReader(handle)), [dict(zip(timings.FIELDS, (
                    "worker-deadbeef.exe", "12.50", "FAILED", "1", "2", "3", "4", "5"
                )))])
            for private in ("D:", "project", "private_test_name", "error:", "tests/worker.rs"):
                self.assertNotIn(private, output.read_text(encoding="utf-8"))

    def test_summary_diagnostics_identify_safe_category_line_and_binary(self):
        with self.assertRaisesRegex(
            ValueError,
            "libtest summary has no executable at line 1 "
            "\(parser context: capture start at line 0\)",
        ):
            timings.parse_timings(io.StringIO(OK))
        malformed = RUN + "test result: ok. private_test_name\n"
        with self.assertRaisesRegex(
            ValueError, "malformed libtest summary for qid_worker-ab12 at line 2"
        ) as caught:
            timings.parse_timings(io.StringIO(malformed))
        self.assertNotIn("private_test_name", str(caught.exception))
        self.assertNotIn("target/debug", str(caught.exception))

    def test_incomplete_unpaired_and_malformed_input_fails_closed(self):
        for log in (
            "", "Compiling only\n", OK, RUN, RUN + RUN + OK,
            RUN + "   Doc-tests qid_worker\n" + OK,
            RUN + OK.replace("1.23s", "unknown"),
            RUN + OK + OK,
            "Running malformed\n" + OK,
            "Running tests/a.rs (target/debug/deps/=formula)\n" + OK,
            RUN + OK + RUN,  # Do not publish a plausible but partial report.
        ):
            with self.subTest(log=log), self.assertRaises(ValueError):
                timings.parse_timings(io.StringIO(log))

    def test_report_failure_is_visible_and_removes_stale_output(self):
        with tempfile.TemporaryDirectory() as directory:
            source, output = Path(directory) / "cargo.log", Path(directory) / "timings.csv"
            for content in (None, RUN + "test sensitive_name ... "):
                if content is not None:
                    source.write_text(content, encoding="utf-8")
                output.write_text("stale evidence", encoding="utf-8")
                errors = io.StringIO()
                with contextlib.redirect_stderr(errors):
                    self.assertEqual(timings.main([
                        "--input", str(source), "--output", str(output)
                    ]), 1)
                self.assertFalse(output.exists())
                self.assertIn("timing report failed", errors.getvalue())
                if content is None:
                    self.assertIn("capture or CSV file could not be accessed", errors.getvalue())
                else:
                    self.assertIn(
                        "missing libtest summary for qid_worker-ab12 at end of capture",
                        errors.getvalue(),
                    )
                self.assertNotIn("sensitive_name", errors.getvalue())
            source.write_text(RUN + OK, encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(timings.main([
                    "--input", str(source), "--output", str(output / "missing" / "timings.csv")
                ]), 1)
            self.assertIn("timing report failed", errors.getvalue())

    def test_workflow_capture_reports_same_run_and_preserves_status(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/test.yml").read_text()
        job = workflow.split("  build-test:\n", 1)[1].split("\n  tls-pok-wolfssl-interop:", 1)[0]

        def step(name):
            return job.split(f"      - name: {name}\n", 1)[1].split("      - name:", 1)[0]

        def run_step(name, env):
            block = step(name).split("        run: |\n", 1)[1]
            script = "\n".join(line[10:] for line in block.splitlines())
            return subprocess.run(
                ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                cwd=root, env=env, capture_output=True, text=True, timeout=10,
            )

        # Put a fake runner's Cargo and tee on PATH; no Rust commands run.
        fake_cargo = """#!/usr/bin/env bash
printf '%s\n' "$*" >> "$RUNNER_TEMP/cargo-calls"
status=$FAKE_CARGO_STATUS
case "$1" in
  build)
    echo '    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1m 02s' >&2
    ;;
  test)
    if [[ " $* " == *" -p qid-storage "* ]]; then status=$FAKE_STORAGE_CARGO_STATUS; fi
    echo '     Running unittests src/lib.rs (target/debug/deps/fixture-ab12)'
    if [[ "$status" -eq 0 ]]; then
      echo 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.23s'
    else
      echo 'test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.23s'
    fi
    ;;
  *) exit 99 ;;
esac
echo standard-output
echo standard-error >&2
exit "$status"
"""
        cases = (
            ("Linux", 0, 0, 0, 0, 0, 0),
            ("macOS", 0, 0, 0, 0, 0, 0),
            ("Other", 0, 0, 0, 0, 0, 0),
            ("Windows", 0, 0, 0, 0, 0, 0),
            ("Windows", 0, 0, 17, 0, 0, 0),
            ("Windows", 0, 0, 0, 23, 0, 0),
            ("Windows", 0, 0, 0, 0, 17, 0),
            ("Windows", 0, 0, 0, 0, 0, 23),
            ("Windows", 19, 24, 0, 0, 0, 0),
            ("Windows", 0, 24, 0, 0, 0, 0),
        )
        for (runner_os, build_cargo, build_tee, test_cargo, test_tee,
             storage_cargo, storage_tee) in cases:
            with self.subTest(runner=runner_os, statuses=(build_cargo, build_tee, test_cargo,
                                                         test_tee, storage_cargo, storage_tee)), \
                    tempfile.TemporaryDirectory(prefix="timing smoke ") as directory:
                temp = Path(directory)
                build_output = temp / "build-output"
                test_output = temp / "test-output"
                cargo, tee = temp / "cargo", temp / "tee"
                # The Windows image exposes its preinstalled Python as `python`.
                (temp / "python").symlink_to(sys.executable)
                cargo.write_text(fake_cargo, encoding="utf-8")
                tee.write_text(
                    '#!/usr/bin/env bash\n'
                    f'"{shutil.which("tee")}" "$@" || exit "$?"\n'
                    'tee_status=$FAKE_TEE_STATUS\n'
                    'for arg in "$@"; do if [[ "$arg" == -a ]]; then tee_status=$FAKE_STORAGE_TEE_STATUS; fi; done\n'
                    'if [[ "$tee_status" -ne 0 ]]; then echo tee-error >&2; fi\n'
                    'exit "$tee_status"\n', encoding="utf-8")
                cargo.chmod(0o755)
                tee.chmod(0o755)
                env = dict(os.environ, RUNNER_TEMP=directory, RUNNER_OS=runner_os,
                           PATH=directory + os.pathsep + os.environ["PATH"])

                build = run_step("Build workspace", dict(env, GITHUB_OUTPUT=str(build_output),
                                 FAKE_CARGO_STATUS=str(build_cargo), FAKE_TEE_STATUS=str(build_tee),
                                 FAKE_STORAGE_CARGO_STATUS="0", FAKE_STORAGE_TEE_STATUS="0"))
                self.assertEqual(build.returncode, build_cargo or build_tee, build.stderr)
                self.assertIn("standard-output\n", build.stdout)
                self.assertIn("standard-error\n", build.stdout + build.stderr)
                self.assertFalse((temp / "workspace-build.log").exists())
                expected_calls = ["build --workspace --all-targets --locked"]

                if build.returncode == 0:
                    test = run_step("Test workspace", dict(
                        env, GITHUB_OUTPUT=str(test_output), FAKE_CARGO_STATUS=str(test_cargo),
                        FAKE_TEE_STATUS=str(test_tee), FAKE_STORAGE_CARGO_STATUS=str(storage_cargo),
                        FAKE_STORAGE_TEE_STATUS=str(storage_tee)))
                    if runner_os == "Windows":
                        expected_calls.append("test --workspace --exclude qid-storage --locked")
                        if not (test_cargo or test_tee):
                            expected_calls.append("test -p qid-storage --locked -- --test-threads=1")
                    else:
                        expected_calls.append("test --workspace --locked")
                    test_status = test_cargo or test_tee or storage_cargo or storage_tee
                    self.assertEqual(test.returncode, test_status, test.stderr)
                    self.assertIn("standard-output\nstandard-error\n", test.stdout)
                    self.assertFalse((temp / "workspace-tests.log").exists())
                    with (temp / "test-binary-timings.csv").open(newline="", encoding="utf-8") as handle:
                        rows = list(csv.DictReader(handle))
                    expected_results = ["FAILED" if test_cargo else "ok"]
                    if runner_os == "Windows" and not (test_cargo or test_tee):
                        expected_results.append("FAILED" if storage_cargo else "ok")
                    self.assertEqual([row["result"] for row in rows], expected_results)

                if runner_os == "Windows":
                    report_step = "Report Windows build and test phases"
                    # Wire the actual workflow's step outputs into the report shell.
                    outputs = {
                        name: dict(line.split("=", 1) for line in path.read_text().splitlines() if line)
                        if path.exists() else {}
                        for name, path in (("workspace-build", build_output), ("workspace-test", test_output))
                    }
                    report_env = {key: outputs[step_id].get(output, "")
                                  for key, step_id, output in re.findall(
                                      r"^          (\w+): \$\{\{ steps\.([\w-]+)\.outputs\.(\w+) \}\}$",
                                      step(report_step), re.M)}
                    report = run_step(report_step, dict(env, **report_env))
                    self.assertEqual(report.returncode, 0, report.stderr)
                    phases = json.loads((temp / "windows-build-test-phases.json").read_text())
                    self.assertGreaterEqual(phases.pop("build_command_wall_seconds"), 0)
                    if not build.returncode:
                        self.assertGreaterEqual(phases.pop("test_command_wall_seconds"), 0)
                    else:
                        self.assertIsNone(phases.pop("test_command_wall_seconds"))
                    has_csv = not build.returncode and test.returncode == 0
                    binary_count = 2 if has_csv else 1
                    self.assertEqual(phases, {
                        "runner_setup_seconds": None,
                        "build_cargo_finished_seconds": None if build.returncode else 62.0,
                        "test_binary_sum_seconds": 1.23 * binary_count if has_csv else None,
                        "test_binary_count": binary_count if has_csv else None,
                        "runner_cleanup_seconds": None,
                    })
                else:
                    self.assertFalse(build_output.exists())
                    self.assertFalse(test_output.exists())
                self.assertEqual((temp / "cargo-calls").read_text().splitlines(), expected_calls)


if __name__ == "__main__":
    unittest.main()
