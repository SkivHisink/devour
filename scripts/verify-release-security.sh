#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 5 ] && [ "$#" -ne 6 ]; then
  echo "usage: $0 ARTIFACT OUTPUT_DIRECTORY SYFT GRYPE GRYPE_DB_ARCHIVE [PUBLIC_PINS_JSON]" >&2
  exit 64
fi

artifact=$1
output_directory=$2
syft=$3
grype=$4
grype_db_archive=$5
script_directory=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
source_directory=$(CDPATH= cd -- "$script_directory/.." && pwd -P)
if [ "$#" -eq 6 ]; then
  # Explicit public-data mode never opens or executes the legacy shell config.
  command -v python3 >/dev/null || {
    echo "release-security public pins validation requires python3" >&2
    exit 1
  }
  validated_pins=$(python3 - "$6" <<'DEVOUR_PUBLIC_PINS_PY'
import datetime
import json
import re
import sys
from pathlib import Path


def reject():
    raise ValueError("invalid public pins")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            reject()
        result[key] = value
    return result


try:
    path = Path(sys.argv[1])
    if path.suffix != ".json" or path.is_symlink() or not path.is_file() or path.stat().st_size > 8192:
        reject()
    with path.open("rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        reject()
    pins = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=lambda value: reject())
    names = ("syftVersion", "syftBinarySha256", "grypeVersion", "grypeBinarySha256",
             "grypeDatabaseSha256", "grypeDatabaseSchema", "grypeDatabaseBuilt", "failSeverity")
    if (not isinstance(pins, dict) or set(pins) != {"schema", *names}
            or pins["schema"] != "devour.release-security-pins.v1"
            or any(not isinstance(pins[name], str) for name in names)):
        reject()
    version = r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})"
    if any(re.fullmatch(version, pins[name]) is None for name in ("syftVersion", "grypeVersion")):
        reject()
    if any(re.fullmatch(r"[0-9a-f]{64}", pins[name]) is None for name in
           ("syftBinarySha256", "grypeBinarySha256", "grypeDatabaseSha256")):
        reject()
    if (re.fullmatch("v" + version, pins["grypeDatabaseSchema"]) is None
            or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
                            pins["grypeDatabaseBuilt"]) is None
            or pins["failSeverity"] != "high"):
        reject()
    datetime.datetime.strptime(pins["grypeDatabaseBuilt"], "%Y-%m-%dT%H:%M:%SZ")
    print("\n".join(pins[name] for name in names))
except (OSError, UnicodeError, ValueError, RecursionError, IndexError):
    print("release-security public pins are missing or invalid", file=sys.stderr)
    sys.exit(1)
DEVOUR_PUBLIC_PINS_PY
)
  mapfile -t public_pins <<<"$validated_pins"
  [ "${#public_pins[@]}" -eq 8 ] || exit 1
  DEVOUR_SYFT_VERSION=${public_pins[0]}
  DEVOUR_SYFT_BINARY_SHA256=${public_pins[1]}
  DEVOUR_GRYPE_VERSION=${public_pins[2]}
  DEVOUR_GRYPE_BINARY_SHA256=${public_pins[3]}
  DEVOUR_GRYPE_DB_SHA256=${public_pins[4]}
  DEVOUR_GRYPE_DB_SCHEMA=${public_pins[5]}
  DEVOUR_GRYPE_DB_BUILT=${public_pins[6]}
  DEVOUR_GRYPE_FAIL_SEVERITY=${public_pins[7]}
else
  pins="$source_directory/security/supply-chain-pins.env"
  [ -f "$pins" ] || {
    echo "release-security pins are missing: $pins" >&2
    exit 1
  }
  # shellcheck disable=SC1090
  . "$pins"
fi

for required_file in "$artifact" "$syft" "$grype" "$grype_db_archive"; do
  [ -f "$required_file" ] || {
    echo "required release-security input is missing: $required_file" >&2
    exit 1
  }
done
case "$(basename -- "$artifact")" in
  *[!A-Za-z0-9._+-]*)
    echo "artifact basename contains unsupported characters" >&2
    exit 1
    ;;
esac

sha256_of() {
  sha256sum "$1" | awk '{print $1}'
}

require_sha256() {
  actual=$(sha256_of "$1")
  expected=$2
  label=$3
  if [ "$actual" != "$expected" ]; then
    echo "$label SHA-256 is $actual, expected $expected" >&2
    exit 1
  fi
}

require_sha256 "$syft" "$DEVOUR_SYFT_BINARY_SHA256" "Syft executable"
require_sha256 "$grype" "$DEVOUR_GRYPE_BINARY_SHA256" "Grype executable"
require_sha256 \
  "$grype_db_archive" "$DEVOUR_GRYPE_DB_SHA256" "Grype database"

syft_version=$(
  SYFT_CHECK_FOR_APP_UPDATE=false "$syft" version
)
printf '%s\n' "$syft_version" | grep -E \
  "^Version:[[:space:]]+$DEVOUR_SYFT_VERSION$" >/dev/null || {
  echo "Syft version does not match $DEVOUR_SYFT_VERSION" >&2
  exit 1
}
grype_version=$(
  GRYPE_CHECK_FOR_APP_UPDATE=false "$grype" version
)
printf '%s\n' "$grype_version" | grep -E \
  "^Version:[[:space:]]+$DEVOUR_GRYPE_VERSION$" >/dev/null || {
  echo "Grype version does not match $DEVOUR_GRYPE_VERSION" >&2
  exit 1
}

mkdir -p "$output_directory"
output_directory=$(CDPATH= cd -- "$output_directory" && pwd -P)
temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/devour-security.XXXXXXXX")
cleanup() {
  rm -rf -- "$temporary_root"
}
trap cleanup EXIT HUP INT TERM
extracted="$temporary_root/artifact"
mkdir -p "$extracted"

case "$artifact" in
  *.tar.gz|*.tgz)
    tar -xzf "$artifact" -C "$extracted"
    ;;
  *.deb)
    command -v dpkg-deb >/dev/null
    dpkg-deb -x "$artifact" "$extracted"
    ;;
  *.zip|*.apk|*.aab)
    command -v unzip >/dev/null
    unzip -q "$artifact" -d "$extracted"
    ;;
  *)
    echo "unsupported release artifact type: $artifact" >&2
    exit 1
    ;;
esac

require_exactly_one() {
  name=$1
  mapfile -d '' matches < <(find "$extracted" -type f -name "$name" -print0)
  if [ "${#matches[@]}" -ne 1 ]; then
    echo "artifact requires exactly one $name; found ${#matches[@]}" >&2
    exit 1
  fi
  printf '%s' "${matches[0]}"
}

direct_sbom=$(require_exactly_one Devour.spdx.json)
release_materials_directory=$(dirname -- "$direct_sbom")
for release_material in LICENSE NOTICE Devour.release-materials.json; do
  [ -f "$release_materials_directory/$release_material" ] || {
    echo "release material is missing beside the direct SBOM: $release_material" >&2
    exit 1
  }
done

# Derive the version from this artifact, not the checkout or a release constant.
# The direct SPDX document must agree with the hash-bound release manifest.
command -v python3 >/dev/null || {
  echo "release-security package metadata validation requires python3" >&2
  exit 1
}
package_version=$(python3 - "$release_materials_directory/Devour.release-materials.json" "$direct_sbom" <<'DEVOUR_PACKAGE_VERSION_PY'
import hashlib
import json
import re
import sys
from pathlib import Path


def reject():
    raise ValueError("invalid package metadata")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            reject()
        result[key] = value
    return result


def load_document(filename):
    path = Path(filename)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1048576:
        reject()
    with path.open("rb") as stream:
        raw = stream.read(1048577)
    if len(raw) > 1048576:
        reject()
    document = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=lambda value: reject())
    if not isinstance(document, dict):
        reject()
    return document, raw


try:
    materials, _ = load_document(sys.argv[1])
    sbom, sbom_bytes = load_document(sys.argv[2])
    version = materials.get("version")
    if (materials.get("schema") != "devour.release-materials.v1"
            or materials.get("product") != "Devour"
            or not isinstance(version, str) or len(version) > 32
            or re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version) is None):
        reject()
    hashes = materials.get("materials")
    if (not isinstance(hashes, dict)
            or hashes.get("Devour.spdx.json") != hashlib.sha256(sbom_bytes).hexdigest()
            or sbom.get("spdxVersion") != "SPDX-2.3"
            or sbom.get("documentDescribes") != ["SPDXRef-Package-Devour"]):
        reject()
    packages = sbom.get("packages")
    if not isinstance(packages, list) or any(not isinstance(item, dict) for item in packages):
        reject()
    roots = [item for item in packages if item.get("name") == "Devour"
             or item.get("SPDXID") == "SPDXRef-Package-Devour"]
    if (len(roots) != 1 or roots[0].get("name") != "Devour"
            or roots[0].get("SPDXID") != "SPDXRef-Package-Devour"
            or roots[0].get("versionInfo") != version):
        reject()
    print(version)
except (OSError, UnicodeError, ValueError, RecursionError, IndexError):
    print("release-security package version metadata is missing, invalid or inconsistent", file=sys.stderr)
    sys.exit(1)
DEVOUR_PACKAGE_VERSION_PY
)

artifact_name=$(basename -- "$artifact")
report_prefix=${artifact_name//+/_}
report_prefix=${report_prefix//./_}
distribution_sbom="$output_directory/$report_prefix.distribution.sbom.syft.json"
runtime_sbom="$output_directory/$report_prefix.runtime.sbom.syft.json"
runtime_spdx="$output_directory/$report_prefix.runtime.sbom.spdx.json"
vulnerability_report="$output_directory/$report_prefix.vulnerabilities.grype.json"
database_status="$output_directory/$report_prefix.grype-db-status.txt"
summary="$output_directory/$report_prefix.security-summary.json"

SYFT_CHECK_FOR_APP_UPDATE=false \
SYFT_SOURCE_NAME="Devour-distribution-$artifact_name" \
SYFT_SOURCE_VERSION="$package_version" \
  "$syft" scan "dir:$extracted" \
    -o "syft-json=$distribution_sbom"

SYFT_CHECK_FOR_APP_UPDATE=false \
SYFT_GOLANG_CAPTURE_SYMBOLS=all \
SYFT_SOURCE_NAME="Devour-runtime-$artifact_name" \
SYFT_SOURCE_VERSION="$package_version" \
  "$syft" scan "dir:$extracted" \
    --override-default-catalogers binary \
    -o "syft-json=$runtime_sbom" \
    -o "spdx-json@2.3=$runtime_spdx"

grep -F '"capture-symbols":"all"' "$runtime_sbom" >/dev/null || {
  echo "runtime SBOM did not record Go symbol capture" >&2
  exit 1
}
grep -F '"version":"'$DEVOUR_SYFT_VERSION'"' "$runtime_sbom" >/dev/null || {
  echo "runtime SBOM did not record the pinned Syft version" >&2
  exit 1
}

grype_cache="$temporary_root/grype-db"
mkdir -p "$grype_cache"
GRYPE_CHECK_FOR_APP_UPDATE=false \
GRYPE_DB_CACHE_DIR="$grype_cache" \
  "$grype" db import "$grype_db_archive"
GRYPE_CHECK_FOR_APP_UPDATE=false \
GRYPE_DB_AUTO_UPDATE=false \
GRYPE_DB_CACHE_DIR="$grype_cache" \
  "$grype" db status >"$database_status"
grep -F "Schema:    $DEVOUR_GRYPE_DB_SCHEMA" "$database_status" >/dev/null
grep -F "Built:     $DEVOUR_GRYPE_DB_BUILT" "$database_status" >/dev/null

set +e
GRYPE_CHECK_FOR_APP_UPDATE=false \
GRYPE_DB_AUTO_UPDATE=false \
GRYPE_DB_CACHE_DIR="$grype_cache" \
  "$grype" "sbom:$runtime_sbom" \
    -o json \
    --file "$vulnerability_report" \
    --fail-on "$DEVOUR_GRYPE_FAIL_SEVERITY"
grype_status=$?
set -e
if [ "$grype_status" -ne 0 ] && [ "$grype_status" -ne 2 ]; then
  echo "Grype failed before producing a policy verdict: $grype_status" >&2
  exit "$grype_status"
fi
[ -s "$vulnerability_report" ] || {
  echo "Grype vulnerability report is empty" >&2
  exit 1
}

artifact_sha256=$(sha256_of "$artifact")
direct_sbom_sha256=$(sha256_of "$direct_sbom")
distribution_sbom_sha256=$(sha256_of "$distribution_sbom")
runtime_sbom_sha256=$(sha256_of "$runtime_sbom")
runtime_spdx_sha256=$(sha256_of "$runtime_spdx")
vulnerability_report_sha256=$(sha256_of "$vulnerability_report")
if [ "$grype_status" -eq 0 ]; then
  verdict=PASS_NO_FINDINGS_AT_OR_ABOVE_THRESHOLD
else
  verdict=FAIL_FINDINGS_AT_OR_ABOVE_THRESHOLD
fi

cat >"$summary" <<EOF
{
  "schema": "devour.release-security.v1",
  "artifact": "$artifact_name",
  "packageVersion": "$package_version",
  "artifactSha256": "$artifact_sha256",
  "directSbomSha256": "$direct_sbom_sha256",
  "distributionSbomSha256": "$distribution_sbom_sha256",
  "runtimeSbomSha256": "$runtime_sbom_sha256",
  "runtimeSpdxSha256": "$runtime_spdx_sha256",
  "vulnerabilityReportSha256": "$vulnerability_report_sha256",
  "syftVersion": "$DEVOUR_SYFT_VERSION",
  "grypeVersion": "$DEVOUR_GRYPE_VERSION",
  "grypeDatabaseSchema": "$DEVOUR_GRYPE_DB_SCHEMA",
  "grypeDatabaseBuilt": "$DEVOUR_GRYPE_DB_BUILT",
  "grypeDatabaseSha256": "$DEVOUR_GRYPE_DB_SHA256",
  "failSeverity": "$DEVOUR_GRYPE_FAIL_SEVERITY",
  "grypeExitCode": $grype_status,
  "verdict": "$verdict"
}
EOF

for report in \
    "$distribution_sbom" "$runtime_sbom" "$runtime_spdx" \
    "$vulnerability_report" "$database_status" "$summary"; do
  (
    cd -- "$(dirname -- "$report")"
    sha256sum "$(basename -- "$report")" >"$(basename -- "$report").sha256"
  )
done

printf '%s\n' \
  "Release security verdict: $verdict" \
  "artifact_sha256=$artifact_sha256" \
  "runtime_sbom_sha256=$runtime_sbom_sha256" \
  "vulnerability_report_sha256=$vulnerability_report_sha256"
exit "$grype_status"
