#!/usr/bin/env bash
# Build the pinned EAP-TLS peer and run the loopback-only qidd test.
set -euo pipefail

if (( $# > 1 )); then
  echo "usage: $0 [path/to/wpa_supplicant-2.12.tar.gz]" >&2
  exit 2
fi
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/qid-eap-tls-ocsp.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
source "$repo_root/ci/eapol-test.sh"
build_eapol_test "$work" "${1:-}"
cc -std=c11 -O2 -Wall -Wextra -Werror "$repo_root/ci/eap-tls-ocsp/make-staples.c" \
  -o "$work/make-staples" -lcrypto

cd "$repo_root"
export QID_EAPOL_TEST
QID_MAKE_OCSP_STAPLES="$work/make-staples" \
  cargo test -p qidd --locked --bin qidd radius_eap_tls::tests::ocsp_peer::independent_ocsp_peer \
    -- --ignored --exact --nocapture
