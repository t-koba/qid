#!/usr/bin/env bash
# Sourced by the Linux EAP-TLS peer tests; the caller owns the scratch directory.

unpack_peer() (
  local work=$1 url=$2 sha256=$3 source=${4:-} archive=${2##*/}
  if [[ -n "$source" ]]; then
    cp -- "$source" "$work/$archive"
  else
    curl --fail --silent --show-error --location --proto '=https' --max-time 60 --retry 3 --retry-delay 5 --retry-all-errors \
      "$url" -o "$work/$archive"
  fi
  cd "$work"
  printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check --strict || return
  tar -xzf "$archive"
)

build_eapol_test() {
  local work=$1 source=${2:-}
  unpack_peer "$work" https://w1.fi/releases/wpa_supplicant-2.12.tar.gz \
    08e23937e16d0155e55cab2b51f51fbe10d80a1aa91c4e15442645059b737ef6 "$source"
  local peer_dir="$work/wpa_supplicant-2.12/wpa_supplicant"
  cat > "$peer_dir/.config" <<'CONFIG'
CONFIG_DRIVER_NONE=y
CONFIG_EAP_TLS=y
CONFIG_EAPOL_TEST=y
CONFIG_TLS=openssl
CONFIG
  # Allow hostap 2.12's GCC const-qualifier warnings in unrelated 802.11 helpers.
  CFLAGS="${CFLAGS:+$CFLAGS }-Wno-error=discarded-qualifiers" \
    make -C "$peer_dir" -j2 eapol_test
  export QID_EAPOL_TEST="$peer_dir/eapol_test"
}
