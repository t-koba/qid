#!/usr/bin/env python3
"""Run the pinned scim2-tester Users/Groups smoke against loopback qid-scim."""

from __future__ import annotations

import os
import sys
from importlib.metadata import version
from urllib.parse import urlsplit

EXPECTED_TESTER_VERSION = "0.6.6"
FIXED_SEED = 20261206
RESOURCE_TYPES = ["User", "Group"]
INCLUDE_TAGS = {"discovery", "crud"}


def base_url_from(argv: list[str]) -> str:
    if len(argv) > 1:
        value = argv[1]
    else:
        value = os.environ.get("QID_SCIM_BASE_URL", "").strip()
    if not value:
        raise SystemExit("usage: run.py <loopback-scim-base-url> (or set QID_SCIM_BASE_URL)")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.port is None
        or parsed.path.rstrip("/") != "/scim/v2"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise SystemExit("SCIM interop smoke accepts only an http loopback /scim/v2 URL")
    return value.rstrip("/")


def assess_results(results: list[object], outcome_enum: object) -> tuple[int, int, set[str]]:
    """Count failures and successful CRUD coverage for the intended resources."""
    failures = 0
    passed = 0
    passed_crud_resources: set[str] = set()
    for result in results:
        outcome = result.status.outcome
        if outcome is outcome_enum.FAILED:
            failures += 1
        elif outcome is outcome_enum.PASSED:
            passed += 1
            tags = result.tags or set()
            has_crud_tag = any(tag == "crud" or tag.startswith("crud:") for tag in tags)
            if has_crud_tag and result.resource_type in RESOURCE_TYPES:
                passed_crud_resources.add(result.resource_type)
    return failures, passed, passed_crud_resources


def main(argv: list[str]) -> int:
    base_url = base_url_from(argv)
    # This destructive tester is only for its ephemeral loopback fixture.
    for variable in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        os.environ.pop(variable, None)
    os.environ["NO_PROXY"] = "127.0.0.1"
    os.environ["no_proxy"] = "127.0.0.1"

    installed = version("scim2-tester")
    if installed != EXPECTED_TESTER_VERSION:
        raise SystemExit(
            f"expected scim2-tester {EXPECTED_TESTER_VERSION}, found {installed!r}"
        )

    from httpx2 import Client
    from scim2_client.engines.httpx2 import SyncSCIMClient
    from scim2_tester import Outcome, check_server

    print(
        f"scim2-tester {installed}: base_url={base_url} "
        f"resource_types={RESOURCE_TYPES} seed={FIXED_SEED} "
        f"include_tags={sorted(INCLUDE_TAGS)}",
        flush=True,
    )
    http_client = Client(base_url=base_url)
    try:
        client = SyncSCIMClient(http_client)
        results = check_server(
            client,
            include_tags=INCLUDE_TAGS,
            resource_types=RESOURCE_TYPES,
            seed=FIXED_SEED,
        )
    finally:
        http_client.close()

    if not results:
        raise SystemExit("scim2-tester check_server returned no checks")
    for result in results:
        status = result.status
        outcome = status.outcome
        print(
            f"{status.name}/{outcome.name} "
            f"resource={result.resource_type!r} check={result.title!r} "
            f"attribute={result.attribute!r} reason={result.reason!r}",
            flush=True,
        )

    failures, passed, passed_crud_resources = assess_results(results, Outcome)
    missing_resources = sorted(set(RESOURCE_TYPES) - passed_crud_resources)
    if missing_resources:
        print(
            "no passed CRUD check for resource type(s): "
            + ", ".join(missing_resources),
            flush=True,
        )
    print(
        f"scim2-tester: {passed} passed, {failures} failed; "
        f"CRUD coverage={sorted(passed_crud_resources)} "
        f"({len(results)} checks)",
        flush=True,
    )
    return int(failures > 0 or bool(missing_resources))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
