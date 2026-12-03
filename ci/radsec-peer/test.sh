#!/usr/bin/env bash
# Build the pinned test-only peers and run the loopback RadSec test.
set -euo pipefail

if (( $# != 0 && $# != 2 )); then
  echo "usage: $0 [path/to/radsecproxy-1.9.3.tar.gz path/to/wpa_supplicant-2.12.tar.gz]" >&2
  exit 2
fi
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/qid-radsec-peer.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
source "$repo_root/ci/eapol-test.sh"

# SHA-256 matches the FreeBSD ports distinfo for the upstream release asset.
unpack_peer "$work" https://github.com/radsecproxy/radsecproxy/releases/download/1.9.3/radsecproxy-1.9.3.tar.gz \
  5120ef132ffa84072b34670026ac22e2f2774382d21fe7d684be6f1e8b6ae022 "${1:-}"
(
  cd "$work/radsecproxy-1.9.3"
  ./configure
  make -j2 radsecproxy
)
build_eapol_test "$work" "${2:-}"

cd "$repo_root"
export QID_EAPOL_TEST
test_name=radius_eap_tls::tests::radsec_peer::independent_radsec_peer
bash ./scripts/check-rust-test-selection.sh "$test_name" -p qidd --locked --bin qidd "$test_name"
QID_RADSECPROXY="$work/radsecproxy-1.9.3/radsecproxy" \
  cargo test -p qidd --locked --bin qidd "$test_name" \
    -- --ignored --exact --nocapture
