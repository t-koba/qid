#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/qid-config-check.XXXXXX")"
TARGET_DIR="${QID_CONFIG_CHECK_TARGET_DIR:-${ROOT_DIR}/target}"
QIDC_BUILD_BIN="${TARGET_DIR}/debug/qidc"
QIDC="${TMP_DIR}/qidc"
REPORT_FILE="${TMP_DIR}/report.json"
PLACEHOLDER_URL="offline-sample://valid"

cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

link_or_copy() {
  local src="$1"
  local dst="$2"
  ln "$src" "$dst" 2>/dev/null || cp "$src" "$dst"
}

# EAP-TLS samples validate file contents. Generate disposable PKI material instead
# of checking in a private key or exempting the samples from the material check.
(
  mkdir -m 700 "${TMP_DIR}/eap-tls"
  cd "${TMP_DIR}/eap-tls"
  umask 077
  touch index.txt
  printf '01\n' > serial
  printf '01\n' > crlnumber
  cat > ca.cnf <<'EOF'
[ca]
default_ca = sample
[sample]
database = index.txt
new_certs_dir = .
serial = serial
crlnumber = crlnumber
certificate = client-ca.pem
private_key = ca-key.pem
default_md = sha256
default_days = 1
default_crl_days = 1
policy = subject
x509_extensions = server
[subject]
commonName = supplied
[server]
basicConstraints = critical,CA:false
extendedKeyUsage = serverAuth
subjectAltName = DNS:sample.invalid
EOF
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 1 \
    -subj '/CN=Sample CA' -addext 'basicConstraints=critical,CA:true' \
    -addext 'keyUsage=critical,digitalSignature,keyCertSign,cRLSign' -keyout ca-key.pem -out client-ca.pem
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -subj '/CN=sample.invalid' -keyout server-key.pem -out server.csr
  openssl ca -batch -notext -config ca.cnf -in server.csr -out server.pem
  cat server.pem client-ca.pem > server-chain.pem
  openssl ca -gencrl -config ca.cnf -out client-ca.crl.pem
  openssl ocsp -index index.txt -CA client-ca.pem -rsigner client-ca.pem -rkey ca-key.pem \
    -issuer client-ca.pem -cert server.pem -no_nonce -ndays 1 -respout server.ocsp.der
)

cargo build -p qidc --locked --target-dir "${TARGET_DIR}"

if [ ! -x "${QIDC_BUILD_BIN}" ]; then
  echo "missing built qidc binary: ${QIDC_BUILD_BIN}" >&2
  exit 1
fi
link_or_copy "${QIDC_BUILD_BIN}" "${QIDC}"

if [ ! -x "${QIDC}" ]; then
  echo "missing runnable qidc binary: ${QIDC}" >&2
  exit 1
fi

samples=("${ROOT_DIR}/config/qid.example.yaml" "${ROOT_DIR}/scripts/release/quickstart.yaml")
while IFS= read -r sample; do
  samples+=("${sample}")
done < <(find "${ROOT_DIR}/config/usecases" -type f -name '*.yaml' | sort)

for sample in "${samples[@]}"; do
  rel="${sample#${ROOT_DIR}/}"
  echo "checking ${rel}"
  # Supply every url_env explicitly so checks never depend on (or expose) real
  # environment values and the placeholder file backend is used offline.
  env_overrides=()
  while IFS= read -r name; do
    [[ -n "${name}" ]] || continue
    name="${name%\"}"
    name="${name#\"}"
    name="${name%'}"
    name="${name#'}"
    if [[ ! "${name}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      echo "unsafe url_env name in ${rel}" >&2
      exit 1
    fi
    env_overrides+=("${name}=${PLACEHOLDER_URL}")
  done < <(sed -n 's/^[[:space:]]*url_env:[[:space:]]*\([^[:space:]#][^[:space:]#]*\).*/\1/p' "${sample}" | sort -u)
  qidc_exit=0
  (
    cd "${TMP_DIR}"
    env "${env_overrides[@]}" "${QIDC}" --config "${sample}" check >"${REPORT_FILE}"
  ) || qidc_exit=$?
  python3 - "${rel}" "${REPORT_FILE}" "${qidc_exit}" <<'PY_REPORT'
import json
import sys

rel, path, exit_text = sys.argv[1:]
try:
    with open(path, "r", encoding="utf-8") as handle:
        report = json.load(handle)
except (OSError, ValueError):
    print(
        f"{rel}: qidc check exited with status {exit_text} without a valid JSON report",
        file=sys.stderr,
    )
    sys.exit(1)

status = report.get("status") if isinstance(report, dict) else None
summary = report.get("summary") if isinstance(report, dict) else None
errors = summary.get("errors") if isinstance(summary, dict) else None
if status not in ("ok", "warning", "error") or type(errors) is not int or errors < 0:
    print(f"{rel}: qidc check returned an invalid report (exit={exit_text})", file=sys.stderr)
    sys.exit(1)

if status == "error" or errors > 0 or exit_text != "0":
    print(
        f"{rel}: qidc check reported status={status} errors={errors} exit={exit_text}",
        file=sys.stderr,
    )
    sys.exit(1)
PY_REPORT
done

echo "checked ${#samples[@]} config sample(s)"
