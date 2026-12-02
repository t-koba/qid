#!/usr/bin/env bash
# Build the pinned EAP-TLS peer and run the loopback-only qidd test.
set -euo pipefail

readonly archive=wpa_supplicant-2.12.tar.gz
readonly sha256=08e23937e16d0155e55cab2b51f51fbe10d80a1aa91c4e15442645059b737ef6
if (( $# > 1 )); then
  echo "usage: $0 [path/to/$archive]" >&2
  exit 2
fi
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/qid-eap-tls-ocsp.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
if (( $# == 1 )); then
  cp -- "$1" "$work/$archive"
else
  curl --fail --silent --show-error --location --proto '=https' --max-time 60 \
    "https://w1.fi/releases/$archive" -o "$work/$archive"
fi
(
  cd "$work"
  printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check --strict
  tar -xzf "$archive"
)

peer_dir="$work/wpa_supplicant-2.12/wpa_supplicant"
cat > "$peer_dir/.config" <<'CONFIG'
CONFIG_DRIVER_NONE=y
CONFIG_EAP_TLS=y
CONFIG_EAPOL_TEST=y
CONFIG_TLS=openssl
CONFIG
# GCC reports two const-qualifier warnings in hostap 2.12's unrelated
# 802.11 helpers; keep warnings fatal except for this upstream compatibility case.
CFLAGS="${CFLAGS:+$CFLAGS }-Wno-error=discarded-qualifiers" \
  make -C "$peer_dir" -j2 eapol_test
cc -std=c11 -O2 -Wall -Wextra -Werror "$repo_root/ci/eap-tls-ocsp/make-staples.c" \
  -o "$work/make-staples" -lcrypto

cd "$repo_root"
QID_EAPOL_TEST="$peer_dir/eapol_test" QID_MAKE_OCSP_STAPLES="$work/make-staples" \
  cargo test -p qidd --locked --bin qidd radius_eap_tls::tests::ocsp_peer::independent_ocsp_peer \
    -- --ignored --exact --nocapture
