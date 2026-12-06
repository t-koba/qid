"""Result-handling tests for the test-only SCIM runner."""

import contextlib
import importlib.util
import io
import os
import sys
import types
import unittest
from enum import Enum, auto
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


_RUNNER_PATH = Path(__file__).with_name("run.py")
_SPEC = importlib.util.spec_from_file_location("scim_interop_runner", _RUNNER_PATH)
_RUNNER = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(_RUNNER)


class Outcome(Enum):
    PASSED = auto()
    WARNING = auto()
    FAILED = auto()
    SKIPPED = auto()


def result(resource_type, outcome, tags):
    status_name = "SKIPPED" if outcome is Outcome.SKIPPED else "SUCCESS"
    return SimpleNamespace(
        status=SimpleNamespace(name=status_name, outcome=outcome),
        resource_type=resource_type,
        title="test",
        attribute=None,
        reason=None,
        tags=set(tags),
    )


class ResultAccountingTests(unittest.TestCase):
    def run_with_results(self, results):
        class HttpClient:
            def __init__(self, *, base_url):
                self.base_url = base_url

            def close(self):
                pass

        class SCIMClient:
            def __init__(self, http_client):
                self.http_client = http_client

        httpx2 = types.ModuleType("httpx2")
        httpx2.Client = HttpClient
        scim2_client = types.ModuleType("scim2_client")
        scim2_client.__path__ = []
        engines = types.ModuleType("scim2_client.engines")
        engines.__path__ = []
        engine = types.ModuleType("scim2_client.engines.httpx2")
        engine.SyncSCIMClient = SCIMClient
        tester = types.ModuleType("scim2_tester")
        tester.Outcome = Outcome
        tester.check_server = lambda client, **kwargs: results
        modules = {
            "httpx2": httpx2,
            "scim2_client": scim2_client,
            "scim2_client.engines": engines,
            "scim2_client.engines.httpx2": engine,
            "scim2_tester": tester,
        }
        output = io.StringIO()
        with patch.dict(sys.modules, modules), patch.dict(os.environ), patch.object(
            _RUNNER, "version", return_value="0.6.6"
        ), contextlib.redirect_stdout(output):
            exit_code = _RUNNER.main(
                ["run.py", "http://127.0.0.1:1234/scim/v2"]
            )
        return exit_code, output.getvalue()

    def test_discovery_pass_with_skipped_user_and_group_crud_fails(self):
        results = [
            result(None, Outcome.PASSED, {"discovery"}),
            result("User", Outcome.SKIPPED, {"crud:create"}),
            result("Group", Outcome.SKIPPED, {"crud:create"}),
        ]

        exit_code, output = self.run_with_results(results)

        self.assertEqual(exit_code, 1)
        self.assertIn("no passed CRUD check for resource type(s): Group, User", output)

    def test_passed_crud_check_for_each_resource_succeeds(self):
        results = [
            result("User", Outcome.PASSED, {"crud:create"}),
            result("Group", Outcome.PASSED, {"crud:read"}),
        ]

        exit_code, output = self.run_with_results(results)

        self.assertEqual(exit_code, 0)
        self.assertIn("CRUD coverage=['Group', 'User']", output)

    def test_partial_resource_coverage_fails(self):
        results = [
            result("User", Outcome.PASSED, {"crud:create"}),
            result("Group", Outcome.SKIPPED, {"crud:read"}),
        ]

        exit_code, output = self.run_with_results(results)

        self.assertEqual(exit_code, 1)
        self.assertIn("resource type(s): Group", output)

    def test_any_failed_result_still_fails(self):
        results = [
            result("User", Outcome.PASSED, {"crud:create"}),
            result("Group", Outcome.PASSED, {"crud:read"}),
            result("User", Outcome.FAILED, {"crud:update"}),
        ]

        exit_code, _ = self.run_with_results(results)

        self.assertEqual(exit_code, 1)


if __name__ == "__main__":
    unittest.main()
