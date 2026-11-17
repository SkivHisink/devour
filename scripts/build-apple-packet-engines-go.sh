#!/bin/sh
set -eu

usage() {
    echo "usage: $0 <wireguard-apple-source> <wireguard-go-source> <amneziawg-go-source> <sing-box-source> <iphoneos|iphonesimulator|macosx> <arch-list> <output-directory>" >&2
    exit 64
}

[ "$#" -eq 7 ] || usage
apple_source=$1
wireguard_go_source=$2
amneziawg_go_source=$3
sing_box_source=$4
platform_name=$5
arch_list=$6
output_dir=$7

[ "$(uname -s)" = "Darwin" ] || {
    echo "Apple packet-engine candidates must be built on macOS." >&2
    exit 69
}
case "$platform_name" in
    iphoneos|iphonesimulator|macosx) ;;
    *) usage ;;
esac
for source_dir in \
    "$apple_source" "$wireguard_go_source" "$amneziawg_go_source" \
    "$sing_box_source"; do
    [ -d "$source_dir/.git" ] || {
        echo "source is not a Git checkout: $source_dir" >&2
        exit 66
    }
done
[ -n "$arch_list" ] || usage
case "$output_dir" in
    ""|/|/System|/Library|/Users) usage ;;
esac

expected_apple_commit=2fec12a6e1f6e3460b6ee483aa00ad29cddadab1
expected_apple_tree=ebaa103174a51e5738124bbf7dd064c33f3ad313
expected_wireguard_go_commit=1e2c3e5a3c1463cb8c7ec92d74aa739587b6642f
expected_wireguard_go_tree=96be843d6d801bb65454abcfd8143283b009ad20
expected_amneziawg_version=3.0.20260805
expected_amneziawg_tag=v3.0.20260805
expected_amneziawg_commit=08d68cdae27762c3e07f36bbb12d2bad32f81926
expected_amneziawg_tree=5e8fb58678fb72d3a7c3c3a6f4f99503dfb578bd
expected_sing_box_version=1.13.12
expected_sing_box_tag=v1.13.12
expected_sing_box_commit=1086ab2563320e0da0c23b3a491d8dfa0939dff4
expected_sing_box_tree=672c41f925539e51ca282bf12e67641f3b4ad781
expected_sing_box_patch_sha256=410c6a384480f0a53055ef304e0c7a950f5d3fd07d24620c125b954197ffd5d6
expected_sing_box_platform_protect_patch_sha256=73353a3f4af94fa53d5653ee5d4ffc3671fe78f9649b16e829c280e4182fcd31
expected_sing_box_configuration_sha256=3d556ef5ab938ea68b378ed427b45dd3d9ed51ca82095eadfceae40a0f3f5213
expected_sing_box_engine_sha256=28b3d0a12ba6f1459430041d6f3fd6ede908f30775fd356b2d10a377c1ffeeea
expected_sing_box_api_sha256=0ed040745cfd00c2ad0bc2bb69067794dd6562db27420bc3174a5509805d2ad3
expected_sing_box_certificate_test_sha256=9ae15dbbae54626673936b7992fbc7f5d8d03db2bda70b935731b02574c8c88d

assert_source() {
    source_dir=$1
    expected_commit=$2
    expected_tree=$3
    label=$4
    actual_commit=$(git -C "$source_dir" rev-parse HEAD)
    actual_tree=$(git -C "$source_dir" rev-parse 'HEAD^{tree}')
    [ "$actual_commit" = "$expected_commit" ] || {
        echo "$label commit mismatch." >&2
        exit 65
    }
    [ "$actual_tree" = "$expected_tree" ] || {
        echo "$label tree mismatch." >&2
        exit 65
    }
    [ -z "$(git -C "$source_dir" status --porcelain)" ] || {
        echo "$label checkout is dirty." >&2
        exit 65
    }
}

assert_source "$apple_source" "$expected_apple_commit" \
    "$expected_apple_tree" "wireguard-apple"
assert_source "$wireguard_go_source" "$expected_wireguard_go_commit" \
    "$expected_wireguard_go_tree" "wireguard-go"
assert_source "$amneziawg_go_source" "$expected_amneziawg_commit" \
    "$expected_amneziawg_tree" "amneziawg-go"
assert_source "$sing_box_source" "$expected_sing_box_commit" \
    "$expected_sing_box_tree" "sing-box"
[ "$(git -C "$amneziawg_go_source" rev-list -n 1 "$expected_amneziawg_tag")" = \
  "$expected_amneziawg_commit" ] || {
    echo "AmneziaWG tag identity mismatch." >&2
    exit 65
}
[ "$(git -C "$sing_box_source" rev-list -n 1 "$expected_sing_box_tag")" = \
  "$expected_sing_box_commit" ] || {
    echo "sing-box tag identity mismatch." >&2
    exit 65
}

go_version=$(go version | awk '{print $3}')
[ "$go_version" = "go1.25.13" ] || {
    echo "Go 1.25.13 is required; found $go_version." >&2
    exit 69
}
sdkroot=$(xcrun --sdk "$platform_name" --show-sdk-path)
clang=$(xcrun --sdk "$platform_name" --find clang)
for tool in lipo shasum nm gofmt xcodebuild; do
    command -v "$tool" >/dev/null
done

mkdir -p "$output_dir/archive" "$output_dir/temp"
output_dir=$(cd "$output_dir" && pwd -P)
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repository_root=$(CDPATH= cd -- "$script_dir/.." && pwd -P)
stage_root=$(mktemp -d "$output_dir/temp/rbapg001-stage.XXXXXX")
case "$stage_root" in
    "$output_dir"/temp/rbapg001-stage.*) ;;
    *) echo "unsafe staging directory: $stage_root" >&2; exit 70 ;;
esac
cleanup() {
    rm -rf "$stage_root"
}
trap cleanup EXIT HUP INT TERM

apple_stage="$stage_root/wireguard-apple"
wireguard_go_stage="$stage_root/wireguard-go"
amneziawg_go_stage="$stage_root/amneziawg-go"
sing_box_stage="$stage_root/sing-box"
git clone --quiet --no-hardlinks "$apple_source" "$apple_stage"
git clone --quiet --no-hardlinks "$wireguard_go_source" "$wireguard_go_stage"
git clone --quiet --no-hardlinks "$amneziawg_go_source" "$amneziawg_go_stage"
git clone --quiet --no-hardlinks "$sing_box_source" "$sing_box_stage"

wireguard_device_overlay="$repository_root/apple/wireguard-go-fork/device/devour_binary_config.go"
amnezia_device_overlay="$repository_root/android/amneziawg-go-fork/device/devour_binary_config.go"
wireguard_api="$repository_root/apple/wireguard-go-fork/libwg-go/api-apple-rbmh.go"
wireguard_deferred="$repository_root/apple/wireguard-go-fork/libwg-go/deferred_tun_events.go"
wireguard_deferred_test="$repository_root/apple/wireguard-go-fork/libwg-go/deferred_tun_events_test.go"
wireguard_rbmh="$repository_root/android/wireguard-go-fork/libwg-go/rbmh.go"
wireguard_rbmh_test="$repository_root/android/wireguard-go-fork/libwg-go/rbmh_test.go"
amnezia_api="$repository_root/apple/amneziawg-go-fork/libawg-go/api-apple-rbma.go"
amnezia_deferred="$repository_root/apple/amneziawg-go-fork/libawg-go/deferred_tun_events.go"
amnezia_parser_dir="$repository_root/apple/amneziawg-go-fork/devourawg"
sing_box_configuration="$repository_root/mobile/sing-box-fork/devourmobile/configuration.go"
sing_box_configuration_test="$repository_root/mobile/sing-box-fork/devourmobile/configuration_test.go"
sing_box_engine="$repository_root/mobile/sing-box-fork/devourmobile/engine.go"
sing_box_api="$repository_root/mobile/sing-box-fork/bridge/api.go"
sing_box_certificate_test="$repository_root/mobile/sing-box-fork/patches/devour_certificate_sha256_test.go"
sing_box_patch="$repository_root/mobile/sing-box-fork/patches/devour-certificate-sha256.patch"
sing_box_platform_protect_patch="$repository_root/mobile/sing-box-fork/patches/devour-android-platform-protect.patch"
for overlay in \
    "$wireguard_device_overlay" "$amnezia_device_overlay" \
    "$wireguard_api" "$wireguard_deferred" "$wireguard_deferred_test" \
    "$wireguard_rbmh" "$wireguard_rbmh_test" \
    "$amnezia_api" "$amnezia_deferred" \
    "$amnezia_parser_dir/rbma.go" "$amnezia_parser_dir/rbma_test.go" \
    "$sing_box_configuration" "$sing_box_configuration_test" \
    "$sing_box_engine" "$sing_box_api" "$sing_box_certificate_test"; do
    [ -f "$overlay" ] || {
        echo "RBAPG001 overlay is missing: $overlay" >&2
        exit 66
    }
    [ -z "$(gofmt -d "$overlay")" ] || {
        echo "RBAPG001 overlay is not gofmt-clean: $overlay" >&2
        exit 65
    }
done
for source_patch in "$sing_box_patch" "$sing_box_platform_protect_patch"; do
    [ -f "$source_patch" ] || {
        echo "RBAPG001 source patch is missing: $source_patch" >&2
        exit 66
    }
done
[ "$(shasum -a 256 "$sing_box_patch" | awk '{print $1}')" = \
  "$expected_sing_box_patch_sha256" ] || {
    echo "sing-box source patch hash mismatch." >&2
    exit 65
}
[ "$(shasum -a 256 "$sing_box_platform_protect_patch" | awk '{print $1}')" = \
  "$expected_sing_box_platform_protect_patch_sha256" ] || {
    echo "sing-box platform-protect patch hash mismatch." >&2
    exit 65
}
[ "$(shasum -a 256 "$sing_box_configuration" | awk '{print $1}')" = \
  "$expected_sing_box_configuration_sha256" ] || {
    echo "sing-box configuration overlay hash mismatch." >&2
    exit 65
}
[ "$(shasum -a 256 "$sing_box_engine" | awk '{print $1}')" = \
  "$expected_sing_box_engine_sha256" ] || {
    echo "sing-box engine overlay hash mismatch." >&2
    exit 65
}
[ "$(shasum -a 256 "$sing_box_api" | awk '{print $1}')" = \
  "$expected_sing_box_api_sha256" ] || {
    echo "sing-box C bridge overlay hash mismatch." >&2
    exit 65
}
[ "$(shasum -a 256 "$sing_box_certificate_test" | awk '{print $1}')" = \
  "$expected_sing_box_certificate_test_sha256" ] || {
    echo "sing-box certificate test overlay hash mismatch." >&2
    exit 65
}
git -C "$sing_box_stage" apply --check "$sing_box_patch"
git -C "$sing_box_stage" apply "$sing_box_patch"
git -C "$sing_box_stage" apply --check "$sing_box_platform_protect_patch"
git -C "$sing_box_stage" apply "$sing_box_platform_protect_patch"
mkdir -p "$sing_box_stage/devourmobile"
cp "$sing_box_configuration" "$sing_box_stage/devourmobile/configuration.go"
cp "$sing_box_configuration_test" \
    "$sing_box_stage/devourmobile/configuration_test.go"
cp "$sing_box_engine" "$sing_box_stage/devourmobile/engine.go"
cp "$sing_box_certificate_test" \
    "$sing_box_stage/common/tls/devour_certificate_sha256_test.go"
cp "$wireguard_device_overlay" \
    "$wireguard_go_stage/device/devour_binary_config.go"
cp "$amnezia_device_overlay" \
    "$amneziawg_go_stage/device/devour_binary_config.go"

go_dir="$apple_stage/Sources/WireGuardKitGo"
rm -f "$go_dir/api-apple.go"
cp "$wireguard_api" "$go_dir/api-apple-rbmh.go"
cp "$wireguard_deferred" "$go_dir/deferred_tun_events.go"
cp "$wireguard_deferred_test" "$go_dir/deferred_tun_events_test.go"
cp "$wireguard_rbmh" "$go_dir/rbmh.go"
cp "$wireguard_rbmh_test" "$go_dir/rbmh_test.go"
cp "$amnezia_api" "$go_dir/api-apple-rbma.go"
cp "$amnezia_deferred" "$go_dir/deferred_tun_events_awg.go"
cp -R "$amnezia_parser_dir" "$go_dir/devourawg"
cp "$sing_box_api" "$go_dir/api-apple-userspace.go"

(
    cd "$go_dir"
    export GOTOOLCHAIN=local
    go mod edit -go=1.25.0
    go mod edit -replace \
        "golang.zx2c4.com/wireguard=$wireguard_go_stage"
    go mod edit -require \
        "github.com/amnezia-vpn/amneziawg-go/v3@$expected_amneziawg_tag"
    go mod edit -replace \
        "github.com/amnezia-vpn/amneziawg-go/v3=$amneziawg_go_stage"
    go mod edit -require \
        "github.com/sagernet/sing-box@$expected_sing_box_tag"
    go mod edit -replace \
        "github.com/sagernet/sing-box=$sing_box_stage"
    go get \
        github.com/go-chi/chi/v5@v5.3.0 \
        github.com/klauspost/compress@v1.18.7 \
        golang.org/x/crypto@v0.55.0 \
        golang.org/x/mod@v0.40.0 \
        golang.org/x/net@v0.58.0 \
        golang.org/x/sys@v0.47.0 \
        golang.org/x/sync@v0.22.0 \
        golang.org/x/text@v0.41.0
    go mod tidy
    [ "$(go list -m -f '{{.Version}}' github.com/go-chi/chi/v5)" = "v5.3.0" ]
    [ "$(go list -m -f '{{.Version}}' github.com/klauspost/compress)" = "v1.18.7" ]
    [ "$(go list -m -f '{{.Version}}' golang.org/x/crypto)" = "v0.55.0" ]
    [ "$(go list -m -f '{{.Version}}' golang.org/x/mod)" = "v0.40.0" ]
    [ "$(go list -m -f '{{.Version}}' golang.org/x/net)" = "v0.58.0" ]
    [ "$(go list -m -f '{{.Version}}' golang.org/x/sys)" = "v0.47.0" ]
    [ "$(go list -m -f '{{.Version}}' golang.org/x/sync)" = "v0.22.0" ]
    [ "$(go list -m -f '{{.Version}}' golang.org/x/text)" = "v0.41.0" ]
    go test . ./devourawg -run '^Test(Devour|Handoff)' -count=1
)
(
    cd "$sing_box_stage"
    export GOTOOLCHAIN=local
    go test -tags with_gvisor,with_quic,with_utls \
        ./devourmobile ./common/tls -count=1
)

mkdir -p "$stage_root/build" "$output_dir/archive"
archives=""
for architecture in $arch_list; do
    case "$architecture" in
        arm64) go_arch=arm64 ;;
        x86_64) go_arch=amd64 ;;
        *) echo "unsupported Apple architecture: $architecture" >&2; exit 64 ;;
    esac
    case "$platform_name:$architecture" in
        iphoneos:arm64|iphonesimulator:arm64|iphonesimulator:x86_64|macosx:arm64|macosx:x86_64) ;;
        *)
            echo "unsupported Apple platform/architecture pair: $platform_name/$architecture" >&2
            exit 64
            ;;
    esac
    case "$platform_name" in
        iphoneos)
            go_os=ios
            deployment_flag="-miphoneos-version-min=${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
            ;;
        iphonesimulator)
            go_os=ios
            deployment_flag="-mios-simulator-version-min=${IPHONESIMULATOR_DEPLOYMENT_TARGET:-${IPHONEOS_DEPLOYMENT_TARGET:-17.0}}"
            ;;
        macosx)
            go_os=darwin
            deployment_flag="-mmacosx-version-min=${MACOSX_DEPLOYMENT_TARGET:-13.0}"
            ;;
    esac
    architecture_archive="$stage_root/build/libdevour-mobile-go-$architecture.a"
    (
        cd "$go_dir"
        export GOTOOLCHAIN=local
        export CGO_ENABLED=1
        export GOOS=$go_os
        export GOARCH=$go_arch
        export CC="$clang"
        export CGO_CFLAGS="-isysroot $sdkroot -arch $architecture $deployment_flag"
        export CGO_LDFLAGS="-isysroot $sdkroot -arch $architecture $deployment_flag"
        # Preserve Go DWARF so dsymutil can retain file/line records before
        # the app and packet extension binaries are stripped for distribution.
        go build -mod=readonly -tags with_gvisor,with_quic,with_utls \
            -buildmode=c-archive -trimpath \
            -buildvcs=false -ldflags='-buildid=' \
            -o "$architecture_archive" .
    )
    rm -f "${architecture_archive%.a}.h"
    archives="$archives $architecture_archive"
done

archive="$output_dir/archive/libdevour-mobile-go.a"
# shellcheck disable=SC2086
lipo -create -output "$archive" $archives
for architecture in $arch_list; do
    lipo -verify_arch "$architecture" "$archive"
done
for required_symbol in \
    _rbwgAppleTurnOn _rbwgAppleTurnOff _rbwgAppleBumpSockets \
    _rbawgAppleTurnOn _rbawgAppleTurnOff _rbawgAppleBumpSockets \
    _rbseAppleTurnOn _rbseHealthy _rbseTurnOff; do
    nm -gU "$archive" | grep -q "${required_symbol}$" || {
        echo "RBAPG001 entry point is missing: $required_symbol" >&2
        exit 70
    }
done
for forbidden_symbol in _wgTurnOn _wgSetConfig _wgGetConfig _wgSetLogger; do
    if nm -gU "$archive" | grep -q "${forbidden_symbol}$"; then
        echo "Legacy text-UAPI entry point is present: $forbidden_symbol" >&2
        exit 70
    fi
done

archive_sha256=$(shasum -a 256 "$archive" | awk '{print $1}')
archive_bytes=$(wc -c < "$archive" | tr -d ' ')
sing_box_license="$output_dir/archive/sing-box-GPL-3.0-or-later.txt"
cp "$sing_box_stage/LICENSE" "$sing_box_license"
sing_box_license_sha256=$(shasum -a 256 "$sing_box_license" | awk '{print $1}')
sing_box_license_bytes=$(wc -c < "$sing_box_license" | tr -d ' ')
xcode_version=$(xcodebuild -version | tr '\n' ' ' | sed 's/[[:space:]]*$//')
manifest="$output_dir/archive/devour-apple-packet-engines-candidate.json"
cat > "$manifest" <<EOF
{
  "contractVersion": "RBAPG001",
  "wireguardAppleRevision": "$expected_apple_commit",
  "wireguardAppleTree": "$expected_apple_tree",
  "wireguardGoRevision": "$expected_wireguard_go_commit",
  "wireguardGoTree": "$expected_wireguard_go_tree",
  "amneziaWgVersion": "$expected_amneziawg_version",
  "amneziaWgTag": "$expected_amneziawg_tag",
  "amneziaWgRevision": "$expected_amneziawg_commit",
  "amneziaWgTree": "$expected_amneziawg_tree",
  "singBoxVersion": "$expected_sing_box_version",
  "singBoxTag": "$expected_sing_box_tag",
  "singBoxRevision": "$expected_sing_box_commit",
  "singBoxTree": "$expected_sing_box_tree",
  "singBoxSourcePatchSha256": "$expected_sing_box_patch_sha256",
  "singBoxPlatformProtectPatchSha256": "$expected_sing_box_platform_protect_patch_sha256",
  "singBoxBuildTags": "with_gvisor,with_quic,with_utls",
  "singBoxConfigTransport": "RBPH0001_TYPED_CBOR_PROGRAMMATIC_OPTIONS_NO_JSON_NO_LOCAL_PROXY",
  "singBoxCertificatePin": "LEAF_DER_SHA256",
  "singBoxLicense": "GPL-3.0-or-later",
  "singBoxLicenseFile": "sing-box-GPL-3.0-or-later.txt",
  "singBoxLicenseBytes": $sing_box_license_bytes,
  "singBoxLicenseSha256": "$sing_box_license_sha256",
  "secretBridge": "BINARY_RBMH0001_RBMA0001_TYPED_CBOR",
  "platform": "$platform_name",
  "architectures": "$arch_list",
  "goVersion": "1.25.13",
  "goChiVersion": "5.3.0",
  "klauspostCompressVersion": "1.18.7",
  "xCryptoVersion": "0.53.0",
  "xNetVersion": "0.56.0",
  "xSysVersion": "0.46.0",
  "xSyncVersion": "0.21.0",
  "xTextVersion": "0.39.0",
  "xcodeVersion": "$xcode_version",
  "archive": "libdevour-mobile-go.a",
  "archiveBytes": $archive_bytes,
  "archiveSha256": "$archive_sha256",
  "verdict": "CANDIDATE_ONLY_NOT_SIGNED_ACCEPTED"
}
EOF

echo "Apple combined WireGuard/AmneziaWG/Xray/Hysteria2 candidate built: $archive"
echo "Manifest: $manifest"
