#!/usr/bin/env bash

set -Eeuo pipefail

fail()
{
    printf '%s\n' "RBAR9999 FAIL: $*" >&2
    exit 1
}

if [[ $# -ne 5 ]]; then
    fail 'usage: verify-linux-apt-repository.sh <repository-root> <public-keyring> <primary-fingerprint> <amd64.deb> <arm64.deb>'
fi

for required_command in apt-get awk cat chmod cmp cp dpkg-deb find gpgv grep gzip \
        mkdir mktemp rm sed sha256sum stat wc; do
    command -v "$required_command" >/dev/null 2>&1 ||
        fail "required command is unavailable: $required_command"
done

repository_root=$1
public_keyring=$2
expected_primary_fingerprint=${3^^}
amd64_input=$4
arm64_input=$5

[[ -d "$repository_root" ]] ||
    fail "signed repository root is unavailable: $repository_root"
repository_root=$(cd -- "$repository_root" && pwd -P)
[[ -f "$public_keyring" && ! -L "$public_keyring" ]] ||
    fail "archive public keyring is unavailable or is a symlink: $public_keyring"
public_keyring=$(cd -- "$(dirname -- "$public_keyring")" &&
    printf '%s/%s\n' "$(pwd -P)" "$(basename -- "$public_keyring")")
[[ "$expected_primary_fingerprint" =~ ^[0-9A-F]{40}$ ]] ||
    fail 'archive primary fingerprint must contain exactly 40 hexadecimal characters'

if [[ -n "$(find "$repository_root" -type l -print -quit)" ]]; then
    fail 'signed repository must not contain symbolic links'
fi
if [[ -n "$(find "$repository_root" -type f -perm /022 -print -quit)" ]]; then
    fail 'signed repository files must not be group- or world-writable'
fi

release_dir="$repository_root/dists/stable"
release_file="$release_dir/Release"
inrelease_file="$release_dir/InRelease"
release_signature="$release_dir/Release.gpg"
embedded_keyring="$repository_root/devour-archive-keyring.gpg"
for required_file in "$release_file" "$inrelease_file" "$release_signature" \
        "$embedded_keyring"; do
    [[ -f "$required_file" && ! -L "$required_file" ]] ||
        fail "signed repository file is unavailable: $required_file"
done
cmp --silent "$public_keyring" "$embedded_keyring" ||
    fail 'published archive keyring differs from the protected-runner keyring'

release_field()
{
    field_name=$1
    sed -n "s/^${field_name}:[[:space:]]*//p" "$release_file"
}

[[ "$(release_field Origin)" == Devour ]] || fail 'Release Origin must be Devour'
[[ "$(release_field Label)" == Devour ]] || fail 'Release Label must be Devour'
[[ "$(release_field Suite)" == stable ]] || fail 'Release Suite must be stable'
[[ "$(release_field Codename)" == stable ]] ||
    fail 'Release Codename must be stable'
[[ "$(release_field Components)" == main ]] ||
    fail 'Release Components must contain only main'
[[ "$(release_field Architectures)" == 'amd64 arm64' ]] ||
    fail 'Release Architectures must be exactly amd64 arm64'
[[ "$(release_field Acquire-By-Hash)" == yes ]] ||
    fail 'Release must enable Acquire-By-Hash'
[[ -n "$(release_field Date)" ]] || fail 'Release Date is missing'
[[ -n "$(release_field Valid-Until)" ]] || fail 'Release Valid-Until is missing'

temporary_root=$(mktemp -d)
cleanup()
{
    status=$?
    if [[ -n "${temporary_root:-}" && -d "$temporary_root" &&
          "$temporary_root" != / ]]; then
        rm -rf -- "$temporary_root"
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

verify_signature()
{
    signature_kind=$1
    status_file="$temporary_root/${signature_kind}.status"
    payload_file="$temporary_root/${signature_kind}.payload"
    if [[ "$signature_kind" == detached ]]; then
        if ! gpgv --homedir "$temporary_root" --keyring "$public_keyring" \
                --status-fd 3 "$release_signature" "$release_file" \
                3>"$status_file"; then
            fail 'Release.gpg verification failed'
        fi
    else
        if ! gpgv --homedir "$temporary_root" --keyring "$public_keyring" \
                --status-fd 3 --output "$payload_file" "$inrelease_file" \
                3>"$status_file"; then
            fail 'InRelease verification failed'
        fi
        cmp --silent "$payload_file" "$release_file" ||
            fail 'InRelease signed payload differs from Release'
    fi
    awk -v expected="$expected_primary_fingerprint" '
        $1 == "[GNUPG:]" && $2 == "VALIDSIG" &&
        ($3 == expected || $NF == expected) { accepted = 1 }
        END { exit accepted ? 0 : 1 }
    ' "$status_file" ||
        fail "$signature_kind signature is not bound to the expected primary fingerprint"
}

verify_signature detached
verify_signature inline
printf '%s\n' \
    "RBAR0001 PASS: InRelease and Release.gpg match fingerprint $expected_primary_fingerprint"

release_sha256_entries="$temporary_root/release-sha256.txt"
awk '
    $0 == "SHA256:" { inside = 1; next }
    inside && /^ / { print $1, $2, $3; next }
    inside { exit }
' "$release_file" >"$release_sha256_entries"
[[ -s "$release_sha256_entries" ]] || fail 'Release SHA256 section is empty'

release_entry_count=0
while read -r expected_hash expected_size relative_path; do
    [[ "$expected_hash" =~ ^[0-9a-f]{64}$ ]] ||
        fail "Release contains invalid SHA-256 for $relative_path"
    [[ "$expected_size" =~ ^[0-9]+$ ]] ||
        fail "Release contains invalid size for $relative_path"
    [[ -n "$relative_path" && "$relative_path" != /* &&
       "$relative_path" != *\\* ]] ||
        fail "Release contains unsafe index path: $relative_path"
    IFS=/ read -r -a path_parts <<<"$relative_path"
    for path_part in "${path_parts[@]}"; do
        [[ -n "$path_part" && "$path_part" != . && "$path_part" != .. ]] ||
            fail "Release contains non-canonical index path: $relative_path"
    done
    index_file="$release_dir/$relative_path"
    [[ -f "$index_file" && ! -L "$index_file" ]] ||
        fail "Release index is unavailable: $relative_path"
    actual_hash=$(sha256sum "$index_file" | sed 's/[[:space:]].*$//')
    actual_size=$(stat -c '%s' "$index_file")
    [[ "$actual_hash" == "$expected_hash" &&
       "$actual_size" == "$expected_size" ]] ||
        fail "Release hash/size mismatch for $relative_path"
    release_entry_count=$((release_entry_count + 1))
done <"$release_sha256_entries"
[[ $release_entry_count -ge 4 ]] ||
    fail 'Release must authenticate compressed and uncompressed indices for both architectures'

package_name=
package_version=
verify_package_index()
{
    architecture=$1
    source_deb=$2
    [[ -f "$source_deb" && ! -L "$source_deb" ]] ||
        fail "$architecture input DEB is unavailable or is a symlink"
    source_deb=$(cd -- "$(dirname -- "$source_deb")" &&
        printf '%s/%s\n' "$(pwd -P)" "$(basename -- "$source_deb")")

    actual_package=$(dpkg-deb --field "$source_deb" Package)
    actual_version=$(dpkg-deb --field "$source_deb" Version)
    actual_architecture=$(dpkg-deb --field "$source_deb" Architecture)
    [[ "$actual_package" == devour ]] ||
        fail "$architecture input package is not devour"
    [[ "$actual_architecture" == "$architecture" ]] ||
        fail "$architecture input has Architecture=$actual_architecture"
    if [[ -z "$package_name" ]]; then
        package_name=$actual_package
        package_version=$actual_version
    elif [[ "$actual_package" != "$package_name" ||
            "$actual_version" != "$package_version" ]]; then
        fail 'amd64 and arm64 repository inputs must have identical package/version identity'
    fi

    pool_relative="pool/main/r/devour/$(basename -- "$source_deb")"
    pool_deb="$repository_root/$pool_relative"
    [[ -f "$pool_deb" && ! -L "$pool_deb" ]] ||
        fail "repository pool lost $pool_relative"
    cmp --silent "$source_deb" "$pool_deb" ||
        fail "repository pool package differs from audited $architecture input"
    expected_deb_hash=$(sha256sum "$source_deb" | sed 's/[[:space:]].*$//')
    expected_deb_size=$(stat -c '%s' "$source_deb")

    packages_file="$release_dir/main/binary-$architecture/Packages"
    packages_gzip="$packages_file.gz"
    [[ -f "$packages_file" && -f "$packages_gzip" ]] ||
        fail "$architecture Packages indices are incomplete"
    gzip --test "$packages_gzip" || fail "$architecture Packages.gz is corrupt"
    gzip --decompress --stdout "$packages_gzip" |
        cmp --silent - "$packages_file" ||
        fail "$architecture Packages.gz differs from Packages"
    [[ "$(grep -c '^Package:' "$packages_file")" -eq 1 ]] ||
        fail "$architecture Packages must contain exactly one stanza"

    index_value()
    {
        index_field=$1
        sed -n "s/^${index_field}:[[:space:]]*//p" "$packages_file"
    }
    [[ "$(index_value Package)" == "$actual_package" ]] ||
        fail "$architecture Packages package identity mismatch"
    [[ "$(index_value Version)" == "$actual_version" ]] ||
        fail "$architecture Packages version mismatch"
    [[ "$(index_value Architecture)" == "$architecture" ]] ||
        fail "$architecture Packages architecture mismatch"
    [[ "$(index_value Filename)" == "$pool_relative" ]] ||
        fail "$architecture Packages filename mismatch"
    [[ "$(index_value Size)" == "$expected_deb_size" ]] ||
        fail "$architecture Packages size mismatch"
    [[ "$(index_value SHA256)" == "$expected_deb_hash" ]] ||
        fail "$architecture Packages SHA-256 mismatch"

    for required_index in "$packages_file" "$packages_gzip"; do
        required_release_path=${required_index#"$release_dir/"}
        required_index_hash=$(sha256sum "$required_index" |
            sed 's/[[:space:]].*$//')
        awk -v target="$required_release_path" '
            $0 == "SHA256:" { inside = 1; next }
            inside && /^ / && $3 == target { found = 1 }
            inside && !/^ / { exit }
            END { exit found ? 0 : 1 }
        ' "$release_file" ||
            fail "Release does not authenticate $required_release_path with SHA-256"
        by_hash_file="$(dirname -- "$required_index")/by-hash/SHA256/$required_index_hash"
        [[ -f "$by_hash_file" && ! -L "$by_hash_file" ]] ||
            fail "Acquire-By-Hash object is unavailable for $required_release_path"
        cmp --silent "$required_index" "$by_hash_file" ||
            fail "Acquire-By-Hash object differs from $required_release_path"
    done
    printf '%s\n' \
        "RBAR0002 PASS: $architecture Packages and exact DEB SHA-256 accepted"
}

verify_package_index amd64 "$amd64_input"
verify_package_index arm64 "$arm64_input"

deb_count=$(find "$repository_root/pool" -type f -name '*.deb' -print | wc -l)
[[ $deb_count -eq 2 ]] ||
    fail "signed repository pool must contain exactly two DEBs; found $deb_count"

verify_apt_client()
{
    architecture=$1
    expected_deb=$2
    apt_root="$temporary_root/apt-$architecture"
    lists_dir="$apt_root/lists"
    archives_dir="$apt_root/archives"
    download_dir="$apt_root/download"
    sources_file="$apt_root/devour.sources"
    status_file="$apt_root/status"
    trusted_keyring="$apt_root/devour-archive-keyring.gpg"
    mkdir -p "$lists_dir/partial" "$archives_dir/partial" "$download_dir"
    : >"$status_file"
    cp -- "$public_keyring" "$trusted_keyring"
    chmod 0644 "$trusted_keyring"
    cat >"$sources_file" <<EOF
Types: deb
URIs: file:$repository_root
Suites: stable
Components: main
Architectures: $architecture
Signed-By: $trusted_keyring
EOF

    apt_options=(
        -o "APT::Architecture=$architecture"
        -o 'APT::Get::List-Cleanup=0'
        -o 'Acquire::AllowInsecureRepositories=false'
        -o 'Acquire::AllowDowngradeToInsecureRepositories=false'
        -o 'Acquire::Check-Valid-Until=true'
        -o 'Acquire::Languages=none'
        -o 'Debug::NoLocking=1'
        -o "Dir::Etc::sourcelist=$sources_file"
        -o 'Dir::Etc::sourceparts=-'
        -o 'Dir::Etc::trusted=-'
        -o 'Dir::Etc::trustedparts=-'
        -o "Dir::State::lists=$lists_dir"
        -o "Dir::State::status=$status_file"
        -o "Dir::Cache::archives=$archives_dir"
    )
    apt-get "${apt_options[@]}" update
    (
        cd -- "$download_dir"
        apt-get "${apt_options[@]}" download \
            "${package_name}:${architecture}=${package_version}"
    )
    shopt -s nullglob
    downloaded_debs=("$download_dir"/*.deb)
    [[ ${#downloaded_debs[@]} -eq 1 ]] ||
        fail "APT $architecture download did not produce exactly one DEB"
    cmp --silent "${downloaded_debs[0]}" "$expected_deb" ||
        fail "APT $architecture download differs from the audited DEB"
    printf '%s\n' \
        "RBAR0003 PASS: apt-secure update/download accepted $architecture"
}

verify_apt_client amd64 "$amd64_input"
verify_apt_client arm64 "$arm64_input"

printf '%s\n' \
    'RBAR0004 PASS: signed dual-architecture Devour APT repository accepted'
