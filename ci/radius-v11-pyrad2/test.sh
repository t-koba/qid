#!/usr/bin/env bash
# Run the pinned pyrad2 client against qidd's production RADIUS/1.1 listener.
set -euo pipefail
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repo_root"
python=${QID_PYTHON:-$(command -v python3)}
"$python" - <<'PY'
import pyrad2

if pyrad2.__version__ != "3.2":
    raise SystemExit(f"expected pyrad2 3.2, found {pyrad2.__version__}")
PY

test_name=radius_eap_tls::tests::pyrad2_peer::independent_pyrad2_radius_v11_peer
peer_tests=$(cargo test -p qidd --locked --bin qidd "$test_name" -- --ignored --exact --list)
if [[ $(grep -Fxc -- "$test_name: test" <<<"$peer_tests" || true) != 1 ]]; then
  printf '%s\n' "$peer_tests" >&2
  echo "expected exactly one ignored pyrad2 peer test named $test_name" >&2
  exit 1
fi
printf '%s\n' "$peer_tests"
QID_PYTHON="$python" cargo test \
  -p qidd --locked --bin qidd "$test_name" -- --ignored --exact --nocapture
