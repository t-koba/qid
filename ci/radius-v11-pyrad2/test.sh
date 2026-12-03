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
bash ./scripts/check-rust-test-selection.sh "$test_name" -p qidd --locked --bin qidd "$test_name"
QID_PYTHON="$python" cargo test \
  -p qidd --locked --bin qidd "$test_name" -- --ignored --exact --nocapture
