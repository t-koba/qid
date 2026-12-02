#!/usr/bin/env bash
# Build pinned, test-only peers for the loopback RADIUS/1.1 test.
set -euo pipefail

if (( $# != 0 && $# != 2 )); then
  echo "usage: $0 [path/to/freeradius-server-3.2.11.tar.gz path/to/wpa_supplicant-2.12.tar.gz]" >&2
  exit 2
fi
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/qid-radius-v11-peer.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
source "$repo_root/ci/eapol-test.sh"

# Official gzip release asset: release_3_2_11 (6f62142bc4bada1fcfe189d8a54855594f4ad68f).
unpack_peer "$work" https://freeradius.org/ftp/pub/freeradius/freeradius-server-3.2.11.tar.gz \
  6cc6be535ca33ad13080b7d4114b75f810a946f11ae0788f54557a271066b114 "${1:-}"
peer_dir="$work/freeradius-server-3.2.11"
install_dir="$work/freeradius-install"
(
  cd "$peer_dir"
  # Install under the scratch directory so the daemon and its modules resolve
  # the same config, dictionary, and library paths as a normal installation.
  ./configure --prefix="$install_dir" --with-radiusv11
  if ! grep -Eq '^#define WITH_RADIUSV11 1$' src/include/autoconf.h; then
    echo 'FreeRADIUS was configured without RADIUS/1.1' >&2
    exit 1
  fi
  make -j2
  make install
)
build_eapol_test "$work" "${2:-}"

radiusd="$install_dir/sbin/radiusd"
raddb="$install_dir/etc/raddb"
dictionaries="$install_dir/share/freeradius"
for path in "$radiusd" "$raddb/radiusd.conf" "$dictionaries/dictionary"; do
  if [[ ! -e "$path" ]]; then
    echo "FreeRADIUS install is missing $path" >&2
    exit 1
  fi
done
export LD_LIBRARY_PATH="$install_dir/lib:$install_dir/lib/freeradius${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
"$radiusd" -v

cd "$repo_root"
test_name=radius_eap_tls::tests::radius_v11_peer::independent_radius_v11_peer
peer_tests=$(cargo test -p qidd --locked --bin qidd "$test_name" -- --ignored --exact --list)
if [[ $(grep -Fxc -- "$test_name: test" <<<"$peer_tests" || true) != 1 ]]; then
  printf '%s\n' "$peer_tests" >&2
  echo "expected exactly one ignored peer test named $test_name" >&2
  exit 1
fi
printf '%s\n' "$peer_tests"
QID_FREERADIUS="$radiusd" QID_FREERADIUS_RADDB="$raddb" QID_FREERADIUS_DICTIONARIES="$dictionaries" \
  cargo test -p qidd --locked --bin qidd "$test_name" -- --ignored --exact --nocapture
