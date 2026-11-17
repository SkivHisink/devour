#!/usr/bin/env bash

set -Eeuo pipefail

fail()
{
    printf '%s\n' "RBLM9999 FAIL: $*" >&2
    exit 1
}

if [[ $# -ne 2 ]]; then
    fail 'usage: verify-linux-runtime-matrix.sh <linux-x64-build-dir> <agent-sha256>'
fi

if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
    fail 'the distro runtime matrix requires a native Linux x86_64 host'
fi

for required_command in docker dpkg dpkg-deb sha256sum tar sed zstd; do
    command -v "$required_command" >/dev/null 2>&1 ||
        fail "required command is unavailable: $required_command"
done
docker info >/dev/null 2>&1 ||
    fail 'a reachable privileged Docker daemon is required'

repository_root=$(CDPATH='' cd -- \
    "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build_dir=$1
if [[ "$build_dir" != /* ]]; then
    build_dir="$repository_root/$build_dir"
fi
[[ -d "$build_dir" ]] || fail "Linux x64 build directory is missing: $build_dir"

expected_agent_sha256=${2,,}
[[ "$expected_agent_sha256" =~ ^[0-9a-f]{64}$ ]] ||
    fail 'agent SHA-256 must contain exactly 64 hexadecimal characters'

evidence_dir=${DEVOUR_LINUX_RUNTIME_EVIDENCE_DIR:-out/verification/linux-runtime-matrix}
if [[ "$evidence_dir" != /* ]]; then
    evidence_dir="$repository_root/$evidence_dir"
fi
mkdir -p -- "$evidence_dir"

shopt -s nullglob
tgz_candidates=("$build_dir"/Devour-*-Linux-x86_64.tar.gz)
deb_candidates=("$build_dir"/devour_*_amd64.deb)
[[ ${#tgz_candidates[@]} -eq 1 ]] ||
    fail "expected one Linux x64 TGZ in $build_dir; found ${#tgz_candidates[@]}"
[[ ${#deb_candidates[@]} -eq 1 ]] ||
    fail "expected one Linux amd64 DEB in $build_dir; found ${#deb_candidates[@]}"
package_tgz=${tgz_candidates[0]}
package_deb=${deb_candidates[0]}
probe="$build_dir/devour_linux_privileged_acceptance_probe"
hysteria_fixture="$build_dir/devour_linux_hysteria2_server_fixture"
openvpn_fixture="$build_dir/devour_linux_openvpn_server_fixture"
for required_binary in "$probe" "$hysteria_fixture" "$openvpn_fixture"; do
    [[ -x "$required_binary" ]] ||
        fail "required native acceptance binary is missing or not executable: $required_binary"
done

temporary_root=$(mktemp -d)
run_token=${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}-$$-${RANDOM}
run_token=$(printf '%s' "$run_token" | sed 's/[^a-zA-Z0-9_.-]/-/g')
declare -a owned_containers=()
declare -a owned_images=()

cleanup()
{
    status=$?
    if [[ $status -ne 0 ]]; then
        for container_name in "${owned_containers[@]:-}"; do
            if docker container inspect "$container_name" >/dev/null 2>&1; then
                {
                    printf '%s\n' "container=$container_name"
                    docker logs "$container_name" 2>&1 || true
                    docker exec "$container_name" journalctl --no-pager -n 200 \
                        2>&1 || true
                } >>"$evidence_dir/failure-diagnostics.log"
            fi
        done
    fi
    for container_name in "${owned_containers[@]:-}"; do
        docker rm -f "$container_name" >/dev/null 2>&1 || true
    done
    for image_name in "${owned_images[@]:-}"; do
        docker image rm -f "$image_name" >/dev/null 2>&1 || true
    done
    rm -rf -- "$temporary_root"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

agent_member_lines=$(tar -tzf "$package_tgz" |
    sed -n '\|/libexec/devour-vpn-agent$|p')
[[ $(printf '%s\n' "$agent_member_lines" | sed '/^$/d' | wc -l) -eq 1 ]] ||
    fail 'Linux TGZ must contain exactly one privileged agent executable'
agent_member=$(printf '%s\n' "$agent_member_lines" | sed -n '1p')
actual_agent_sha256=$(tar -xOf "$package_tgz" "$agent_member" | sha256sum |
    sed 's/[[:space:]].*$//')
[[ "$actual_agent_sha256" == "$expected_agent_sha256" ]] ||
    fail "packaged agent SHA-256 is $actual_agent_sha256; expected $expected_agent_sha256"

old_version=$(dpkg-deb --field "$package_deb" Version)
[[ -n "$old_version" ]] || fail 'finished DEB has no Version field'
upgrade_version="${old_version}+runtime1"
dpkg --compare-versions "$upgrade_version" gt "$old_version" ||
    fail "synthetic upgrade version is not newer: $upgrade_version"
upgrade_root="$temporary_root/upgrade-root"
upgrade_deb="$temporary_root/devour-runtime-upgrade_amd64.deb"
dpkg-deb --raw-extract "$package_deb" "$upgrade_root"
sed -i "s/^Version:.*/Version: $upgrade_version/" \
    "$upgrade_root/DEBIAN/control"
control_version=$(sed -n 's/^Version:[[:space:]]*//p' \
    "$upgrade_root/DEBIAN/control")
[[ "$control_version" == "$upgrade_version" ]] ||
    fail 'synthetic upgrade control rewrite failed'
dpkg-deb --root-owner-group --build "$upgrade_root" "$upgrade_deb" >/dev/null

package_tgz_sha256=$(sha256sum "$package_tgz" | sed 's/[[:space:]].*$//')
package_deb_sha256=$(sha256sum "$package_deb" | sed 's/[[:space:]].*$//')
upgrade_deb_sha256=$(sha256sum "$upgrade_deb" | sed 's/[[:space:]].*$//')
probe_sha256=$(sha256sum "$probe" | sed 's/[[:space:]].*$//')
hysteria_fixture_sha256=$(sha256sum "$hysteria_fixture" |
    sed 's/[[:space:]].*$//')
openvpn_fixture_sha256=$(sha256sum "$openvpn_fixture" |
    sed 's/[[:space:]].*$//')

wait_for_systemd()
{
    container_name=$1
    attempt=0
    while [[ $attempt -lt 90 ]]; do
        state=$(docker exec "$container_name" systemctl is-system-running \
            2>/dev/null || true)
        if [[ "$state" == running || "$state" == degraded ]]; then
            docker exec "$container_name" systemctl is-active --quiet \
                systemd-resolved ||
                fail "systemd-resolved is not active in $container_name"
            return
        fi
        sleep 1
        attempt=$((attempt + 1))
    done
    fail "systemd did not become ready in $container_name"
}

start_acceptance_container()
{
    image_name=$1
    container_name=$2
    docker run --detach --privileged --cgroupns=host \
        --tmpfs /run --tmpfs /run/lock \
        --volume /sys/fs/cgroup:/sys/fs/cgroup:rw \
        --name "$container_name" "$image_name" >/dev/null
    owned_containers+=("$container_name")
    wait_for_systemd "$container_name"
}

remove_acceptance_container()
{
    container_name=$1
    docker rm -f "$container_name" >/dev/null
}

run_distribution()
{
    distro_code=$1
    ubuntu_base=$2
    image_name="devour-linux-runtime-acceptance:${distro_code}-${run_token}"
    lifecycle_container="devour-rblp-${distro_code}-${run_token}"
    runtime_container="devour-rbla-${distro_code}-${run_token}"
    image_log="$evidence_dir/${distro_code}-image-build.log"
    lifecycle_log="$evidence_dir/${distro_code}-rblp.log"
    runtime_log="$evidence_dir/${distro_code}-rbla.log"

    owned_images+=("$image_name")
    {
        printf '%s\n' "acceptance_base=$ubuntu_base"
        docker build --pull \
            --build-arg "DEVOUR_UBUNTU_BASE=$ubuntu_base" \
            --tag "$image_name" \
            --file "$repository_root/docker/linux-runtime-acceptance.Dockerfile" \
            "$repository_root"
        printf '%s\n' "acceptance_image=$image_name"
        docker image inspect --format 'acceptance_image_id={{.Id}}' "$image_name"
    } 2>&1 | tee "$image_log"

    start_acceptance_container "$image_name" "$lifecycle_container"
    docker cp "$repository_root/scripts/verify-linux-deb-lifecycle.sh" \
        "$lifecycle_container:/tmp/verify-linux-deb-lifecycle.sh"
    docker cp "$package_deb" "$lifecycle_container:/tmp/devour-old.deb"
    docker cp "$upgrade_deb" "$lifecycle_container:/tmp/devour-upgrade.deb"
    {
        printf '%s\n' "acceptance_image=$image_name"
        docker image inspect --format 'acceptance_image_id={{.Id}}' "$image_name"
        printf '%s\n' "old_deb_sha256=$package_deb_sha256"
        printf '%s\n' "upgrade_deb_sha256=$upgrade_deb_sha256"
        docker exec "$lifecycle_container" systemctl is-system-running
        docker exec "$lifecycle_container" systemctl is-active systemd-resolved
        docker exec --env DEVOUR_LINUX_DEB_LIFECYCLE_CONTAINER=1 \
            "$lifecycle_container" /bin/sh /tmp/verify-linux-deb-lifecycle.sh \
            /tmp/devour-old.deb /tmp/devour-upgrade.deb
    } 2>&1 | tee "$lifecycle_log"
    remove_acceptance_container "$lifecycle_container"

    start_acceptance_container "$image_name" "$runtime_container"
    docker cp "$repository_root/scripts/verify-linux-privileged-runtime.sh" \
        "$runtime_container:/tmp/verify-linux-privileged-runtime.sh"
    docker cp "$package_tgz" "$runtime_container:/tmp/devour-package.tar.gz"
    docker cp "$probe" "$runtime_container:/tmp/devour-acceptance-probe"
    docker cp "$hysteria_fixture" \
        "$runtime_container:/tmp/devour-hysteria-server-fixture"
    docker cp "$openvpn_fixture" \
        "$runtime_container:/tmp/devour-openvpn-server-fixture"
    docker exec "$runtime_container" chmod 0755 \
        /tmp/devour-acceptance-probe \
        /tmp/devour-hysteria-server-fixture \
        /tmp/devour-openvpn-server-fixture
    {
        printf '%s\n' "acceptance_image=$image_name"
        docker image inspect --format 'acceptance_image_id={{.Id}}' "$image_name"
        printf '%s\n' "package_sha256=$package_tgz_sha256"
        printf '%s\n' "probe_sha256=$probe_sha256"
        printf '%s\n' "hysteria_fixture_sha256=$hysteria_fixture_sha256"
        printf '%s\n' "openvpn_fixture_sha256=$openvpn_fixture_sha256"
        printf '%s\n' "expected_agent_sha256=$expected_agent_sha256"
        docker exec "$runtime_container" systemctl is-system-running
        docker exec "$runtime_container" systemctl is-active systemd-resolved
        docker exec --env DEVOUR_LINUX_ACCEPTANCE_CONTAINER=1 \
            "$runtime_container" /bin/sh \
            /tmp/verify-linux-privileged-runtime.sh \
            /tmp/devour-package.tar.gz \
            /tmp/devour-acceptance-probe \
            "$expected_agent_sha256" \
            /tmp/devour-hysteria-server-fixture \
            /tmp/devour-openvpn-server-fixture
    } 2>&1 | tee "$runtime_log"
    remove_acceptance_container "$runtime_container"

    printf '%s\n' \
        "RBLM0001 PASS: $distro_code RBLP0001-RBLP0007 and RBLA0001-RBLA0021"
}

run_distribution \
    u2204 \
    ubuntu@sha256:3b06811b2afd352be909dd088a004166d665dc76d38b13eada33522a9d915c6f
run_distribution \
    u2404 \
    ubuntu@sha256:561618e2c15bf2397621dd04f96926663a3b5616c189cf7e38db7e82f5c538ea

printf '%s\n' \
    'RBLM0002 PASS: native Linux x64 Ubuntu 22.04/24.04 runtime matrix complete'
