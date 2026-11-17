#!/bin/sh
set -eu

usage() {
    echo "usage: $0 <wireguard-apple-source> <wireguard-go-source> <iphoneos|macosx> <arch-list> <output-directory>" >&2
    exit 64
}

[ "$#" -eq 5 ] || usage
source_dir=$1
wireguard_go_source_dir=$2
platform_name=$3
arch_list=$4
output_dir=$5

[ "$(uname -s)" = "Darwin" ] || {
    echo "Apple WireGuard candidates must be built on macOS." >&2
    exit 69
}
case "$platform_name" in
    iphoneos|macosx) ;;
    *) usage ;;
esac
[ -d "$source_dir/.git" ] || {
    echo "source is not a Git checkout: $source_dir" >&2
    exit 66
}
[ -d "$wireguard_go_source_dir/.git" ] || {
    echo "wireguard-go source is not a Git checkout: $wireguard_go_source_dir" >&2
    exit 66
}
[ -n "$arch_list" ] || usage
case "$output_dir" in
    ""|/|/System|/Library|/Users) usage ;;
esac

expected_commit=2fec12a6e1f6e3460b6ee483aa00ad29cddadab1
expected_tree=ebaa103174a51e5738124bbf7dd064c33f3ad313
expected_wireguard_go_commit=1e2c3e5a3c1463cb8c7ec92d74aa739587b6642f
expected_wireguard_go_tree=96be843d6d801bb65454abcfd8143283b009ad20
actual_commit=$(git -C "$source_dir" rev-parse HEAD)
actual_tree=$(git -C "$source_dir" rev-parse 'HEAD^{tree}')
[ "$actual_commit" = "$expected_commit" ] || {
    echo "WireGuard Apple commit mismatch." >&2
    exit 65
}
[ "$actual_tree" = "$expected_tree" ] || {
    echo "WireGuard Apple tree mismatch." >&2
    exit 65
}
[ -z "$(git -C "$source_dir" status --porcelain)" ] || {
    echo "WireGuard Apple checkout is dirty." >&2
    exit 65
}
actual_wireguard_go_commit=$(git -C "$wireguard_go_source_dir" rev-parse HEAD)
actual_wireguard_go_tree=$(git -C "$wireguard_go_source_dir" rev-parse 'HEAD^{tree}')
[ "$actual_wireguard_go_commit" = "$expected_wireguard_go_commit" ] || {
    echo "wireguard-go commit mismatch." >&2
    exit 65
}
[ "$actual_wireguard_go_tree" = "$expected_wireguard_go_tree" ] || {
    echo "wireguard-go tree mismatch." >&2
    exit 65
}
[ -z "$(git -C "$wireguard_go_source_dir" status --porcelain)" ] || {
    echo "wireguard-go checkout is dirty." >&2
    exit 65
}

go_version=$(go version | awk '{print $3}')
[ "$go_version" = "go1.25.13" ] || {
    echo "Go 1.25.13 is required; found $go_version." >&2
    exit 69
}
xcrun --sdk "$platform_name" --show-sdk-path >/dev/null
command -v make >/dev/null
command -v lipo >/dev/null
command -v shasum >/dev/null
command -v nm >/dev/null
command -v gofmt >/dev/null

mkdir -p "$output_dir/archive" "$output_dir/temp"
output_dir=$(cd "$output_dir" && pwd -P)
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repository_root=$(CDPATH= cd -- "$script_dir/.." && pwd -P)
stage_root=$(mktemp -d "$output_dir/temp/rbwa0001-stage.XXXXXX")
case "$stage_root" in
    "$output_dir"/temp/rbwa0001-stage.*) ;;
    *) echo "unsafe staging directory: $stage_root" >&2; exit 70 ;;
esac
cleanup() {
    rm -rf "$stage_root"
}
trap cleanup EXIT HUP INT TERM

apple_stage="$stage_root/wireguard-apple"
wireguard_go_stage="$stage_root/wireguard-go"
git clone --quiet --no-hardlinks "$source_dir" "$apple_stage"
git clone --quiet --no-hardlinks "$wireguard_go_source_dir" "$wireguard_go_stage"

device_overlay="$repository_root/apple/wireguard-go-fork/device/devour_binary_config.go"
api_overlay="$repository_root/apple/wireguard-go-fork/libwg-go/api-apple-rbmh.go"
deferred_tun_overlay="$repository_root/apple/wireguard-go-fork/libwg-go/deferred_tun_events.go"
rbmh_source="$repository_root/android/wireguard-go-fork/libwg-go/rbmh.go"
for overlay in "$device_overlay" "$api_overlay" "$deferred_tun_overlay" "$rbmh_source"; do
    [ -f "$overlay" ] || {
        echo "RBWA0001 overlay is missing: $overlay" >&2
        exit 66
    }
    [ -z "$(gofmt -d "$overlay")" ] || {
        echo "RBWA0001 overlay is not gofmt-clean: $overlay" >&2
        exit 65
    }
done
cp "$device_overlay" "$wireguard_go_stage/device/devour_binary_config.go"
go_dir="$apple_stage/Sources/WireGuardKitGo"
rm -f "$go_dir/api-apple.go"
cp "$api_overlay" "$go_dir/api-apple-rbmh.go"
cp "$deferred_tun_overlay" "$go_dir/deferred_tun_events.go"
cp "$rbmh_source" "$go_dir/rbmh.go"
(
    cd "$go_dir"
    go mod edit -replace "golang.zx2c4.com/wireguard=$wireguard_go_stage"
)
make -C "$go_dir" build \
    PLATFORM_NAME="$platform_name" \
    ARCHS="$arch_list" \
    DESTDIR="$output_dir/archive" \
    BUILDDIR="$stage_root/build"

archive="$output_dir/archive/libwg-go.a"
[ -f "$archive" ] || {
    echo "libwg-go.a was not produced." >&2
    exit 70
}
for architecture in $arch_list; do
    lipo -verify_arch "$architecture" "$archive"
done
nm -gU "$archive" | grep -q '_rbwgAppleTurnOn$' || {
    echo "RBWA0001 binary entry point is missing from libwg-go.a." >&2
    exit 70
}
for required_symbol in _rbwgAppleTurnOff _rbwgAppleBumpSockets; do
    nm -gU "$archive" | grep -q "${required_symbol}$" || {
        echo "RBWA0001 entry point is missing: $required_symbol" >&2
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
xcode_version=$(xcodebuild -version | tr '\n' ' ' | sed 's/[[:space:]]*$//')
manifest="$output_dir/archive/devour-wireguard-apple-candidate.json"
cat > "$manifest" <<EOF
{
  "contractVersion": "RBWA0001",
  "sourceRevision": "$expected_commit",
  "sourceTree": "$expected_tree",
  "wireguardGoRevision": "$expected_wireguard_go_commit",
  "wireguardGoTree": "$expected_wireguard_go_tree",
  "secretBridge": "BINARY_RBMH0001",
  "platform": "$platform_name",
  "architectures": "$arch_list",
  "goVersion": "1.25.13",
  "xcodeVersion": "$xcode_version",
  "archive": "libwg-go.a",
  "archiveBytes": $archive_bytes,
  "archiveSha256": "$archive_sha256",
  "verdict": "CANDIDATE_ONLY_NOT_SIGNED_ACCEPTED"
}
EOF

echo "Apple WireGuard Go candidate built: $archive"
echo "Manifest: $manifest"
