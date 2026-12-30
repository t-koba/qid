#!/usr/bin/env bash
# Sourced by the Linux EAP-TLS peer tests; the caller owns the scratch directory.

unpack_peer() (
  local work=$1 url=$2 sha256=$3 source=${4:-} fallback=${5:-} archive=${2##*/}
  if [[ -n "$source" ]]; then
    cp -- "$source" "$work/$archive"
  else
    local candidate downloaded=false
    for candidate in "$url" "$fallback"; do
      [[ -n "$candidate" ]] || continue
      if curl --fail --silent --show-error --location --proto '=https' --max-time 60 --retry 3 --retry-delay 5 --retry-all-errors \
        "$candidate" -o "$work/$archive"; then
        downloaded=true
        break
      fi
      rm -f -- "$work/$archive"
      if [[ "$candidate" == "$url" && -n "$fallback" ]]; then
        echo "Primary peer archive unavailable; trying the pinned FreeBSD distfile mirror" >&2
      fi
    done
    [[ "$downloaded" == true ]] || return 1
  fi
  cd "$work"
  printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check --strict || return
  tar -xzf "$archive"
)

build_eapol_test() {
  local work=$1 source=${2:-}
  # FreeBSD mirrors this same release archive; the existing digest remains authoritative.
  unpack_peer "$work" https://w1.fi/releases/wpa_supplicant-2.12.tar.gz \
    08e23937e16d0155e55cab2b51f51fbe10d80a1aa91c4e15442645059b737ef6 "$source" \
    https://distcache.freebsd.org/ports-distfiles/wpa_supplicant-2.12.tar.gz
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
