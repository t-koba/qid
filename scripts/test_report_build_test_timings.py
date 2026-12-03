"""Bounded tests for Windows build-test phase parsing and sanitization."""

import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "build_test_timings", Path(__file__).with_name("report-build-test-timings.py")
)
timings = importlib.util.module_from_spec(spec)
spec.loader.exec_module(timings)


class BuildTestTimingsTests(unittest.TestCase):
    def test_cargo_finished_duration_formats(self):
        for line, expected in (
            ("    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.00s", 0.0),
            ("\x1b[1m\x1b[32m    Finished\x1b[0m `dev` profile [unoptimized + debuginfo] "
             "target(s) in 12.34s\r\n", 12.34),
            ("    Finished release [optimized] target(s) in 3m 07s", 187.0),
            ("    Finished `release` profile [optimized] target(s) in 1h 02m 03s", 3723.0),
        ):
            with self.subTest(line=line):
                self.assertEqual(timings.cargo_finished(["Compiling synthetic_crate\n", line]), expected)

    def test_missing_malformed_or_ambiguous_cargo_duration(self):
        prefix = "Finished `dev` profile [unoptimized] target(s) in "
        for lines in (
            [], ["warning: " + prefix + "12s"], [prefix + "-1s"], [prefix + "1m 60s"],
            [prefix + "12s synthetic-file.log"], [prefix + "9" * 400 + "s"],
            [prefix + "12s", prefix + "13s"],
        ):
            with self.subTest(lines=lines):
                self.assertIsNone(timings.cargo_finished(lines))

    def test_binary_aggregate_ignores_non_duration_columns(self):
        self.assertEqual(timings.binary_aggregate(io.StringIO(
            'binary,duration_seconds,result\r\n'
            '"fixture/with,comma.exe",0.10,ok\r\n'
            'fixture-two.exe,0.20,FAILED\r\n'
            'fixture-three.exe,0.00,ok\r\n'
        )), (0.30, 3))
        self.assertEqual(timings.binary_aggregate(["duration_seconds\n", "0.00\n"]), (0.0, 1))

    def test_report_nulls_unavailable_or_unusable_measurements_without_leaking_input(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "synthetic-input.csv"
            output = Path(directory) / "phases.json"
            header = "binary,duration_seconds\n"
            for csv_text in (None, header, "binary,other\nx,1\n", header + "fixture,0.5\n"
                             "fixture,NaN\n", header + '"fixture,1\n', header + "fixture\n"):
                with self.subTest(csv_text=csv_text):
                    if csv_text is not None:
                        source.write_text(csv_text, encoding="utf-8")
                    self.assertEqual(timings.main([
                        "report", "--test-csv", str(source), "--output", str(output),
                        "--build-wall=0,125", "--cargo-finished=fixture/log.txt",
                    ]), 0)
                    self.assertEqual(json.loads(output.read_text(encoding="utf-8")), {
                        "runner_setup_seconds": None,
                        "build_cargo_finished_seconds": None,
                        "build_command_wall_seconds": 0.125,
                        "test_command_wall_seconds": None,
                        "test_binary_sum_seconds": None,
                        "test_binary_count": None,
                        "runner_cleanup_seconds": None,
                    })


if __name__ == "__main__":
    unittest.main()
