#!/usr/bin/env bash
set -euo pipefail

expected=${1:?usage: check-rust-test-selection.sh TEST_NAME cargo-test-args...}
shift
if (($# == 0)); then
  echo "cargo test arguments are required" >&2
  exit 2
fi

listing=$(cargo test "$@" -- --ignored --exact --list)
selected=$(grep -Fxc -- "$expected: test" <<<"$listing" || true)
if [[ "$selected" != 1 ]]; then
  printf '%s\n' "$listing" >&2
  echo "expected exactly one ignored test named $expected" >&2
  exit 1
fi
printf '%s\n' "$listing"
