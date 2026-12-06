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
CRUD_OPERATIONS = ("create", "read", "update", "delete")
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


def client_provider_for_scope(client: object) -> object:
    """Compose only the selected resource models from published discovery data.

    The pinned scim2-models release cannot compose qid's unrelated custom
    HTTPS schema IDs into its provider. Keep discovery requests real, but build
    the client's model catalog only from schemas referenced by User and Group.
    """
    from scim2_models import ResourceType, Schema, ScimProvider

    resource_types = client.query(ResourceType).resources or []
    selected_types = [
        resource_type
        for resource_type in resource_types
        if resource_type.name in RESOURCE_TYPES
    ]
    selected_names = [resource_type.name for resource_type in selected_types]
    if (
        len(selected_names) != len(RESOURCE_TYPES)
        or set(selected_names) != set(RESOURCE_TYPES)
    ):
        raise SystemExit(
            "SCIM discovery must publish exactly one resource type for each of "
            f"{RESOURCE_TYPES}; found {selected_names!r}"
        )

    required_schema_ids: set[str] = set()
    for resource_type in selected_types:
        if resource_type.schema_ is None:
            raise SystemExit(
                f"SCIM resource type {resource_type.name!r} has no base schema URI"
            )
        required_schema_ids.add(str(resource_type.schema_))
        for extension in resource_type.schema_extensions or []:
            if extension.schema_ is None:
                raise SystemExit(
                    f"SCIM resource type {resource_type.name!r} has an extension "
                    "without a schema URI"
                )
            required_schema_ids.add(str(extension.schema_))

    schemas = client.query(Schema).resources or []
    selected_schemas = [
        schema
        for schema in schemas
        if schema.id is not None and str(schema.id) in required_schema_ids
    ]
    selected_schema_ids = {str(schema.id) for schema in selected_schemas}
    missing_schema_ids = sorted(required_schema_ids - selected_schema_ids)
    if missing_schema_ids:
        raise SystemExit(
            "SCIM discovery omitted schema(s) required by User/Group: "
            + ", ".join(missing_schema_ids)
        )

    try:
        return ScimProvider.from_discovery(selected_schemas, selected_types)
    except Exception as error:
        raise SystemExit(
            f"cannot compose discovered User/Group schemas: {error}"
        ) from error


def assess_results(
    results: list[object], outcome_enum: object
) -> tuple[int, int, dict[str, set[str]]]:
    """Count failures and successful resource/CRUD-operation coverage."""
    failures = 0
    passed = 0
    passed_crud_operations = {resource_type: set() for resource_type in RESOURCE_TYPES}
    for result in results:
        outcome = result.status.outcome
        if outcome is outcome_enum.FAILED:
            failures += 1
        elif outcome is outcome_enum.PASSED:
            passed += 1
            for tag in result.tags or set():
                if not tag.startswith("crud:"):
                    continue
                operation = tag.removeprefix("crud:").split(":", 1)[0]
                if (
                    result.resource_type in passed_crud_operations
                    and operation in CRUD_OPERATIONS
                ):
                    passed_crud_operations[result.resource_type].add(operation)
    return failures, passed, passed_crud_operations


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
        client.provider = client_provider_for_scope(client)
        print(
            "client models composed from published discovery for "
            f"resource_types={RESOURCE_TYPES}; unrelated resource schemas omitted",
            flush=True,
        )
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

    failures, passed, passed_crud_operations = assess_results(results, Outcome)
    missing_pairs = [
        f"{resource_type}:{operation}"
        for resource_type in RESOURCE_TYPES
        for operation in CRUD_OPERATIONS
        if operation not in passed_crud_operations[resource_type]
    ]
    if missing_pairs:
        print(
            "no passed CRUD check for resource/operation pair(s): "
            + ", ".join(missing_pairs),
            flush=True,
        )
    coverage = {
        resource_type: sorted(passed_crud_operations[resource_type])
        for resource_type in RESOURCE_TYPES
    }
    print(
        f"scim2-tester: {passed} passed, {failures} failed; "
        f"CRUD coverage={coverage} ({len(results)} checks)",
        flush=True,
    )
    return int(failures > 0 or bool(missing_pairs))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
