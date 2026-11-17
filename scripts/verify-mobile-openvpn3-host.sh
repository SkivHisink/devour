#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || ! -d "$1/.git" ]]; then
    echo "usage: $0 <exact-openvpn3-checkout>" >&2
    exit 64
fi

OPENVPN3_SOURCE="$(cd "$1" && pwd -P)"
REPOSITORY_ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
VERIFY_ROOT="$(mktemp -d)"
trap 'rm -rf -- "$VERIFY_ROOT"' EXIT

JAVA_INCLUDE_ROOT=""
for candidate in /usr/lib/jvm/default-java /usr/lib/jvm/java-*-openjdk-*; do
    if [[ -f "$candidate/include/jni.h" ]]; then
        JAVA_INCLUDE_ROOT="$candidate/include"
        break
    fi
done
if [[ -z "$JAVA_INCLUDE_ROOT" ||
      ! -f "$JAVA_INCLUDE_ROOT/linux/jni_md.h" ]]; then
    echo "a Linux JDK with JNI headers is required" >&2
    exit 69
fi

COMMON_FLAGS=(
    -std=c++20 -O0 -fPIC
    -DUSE_ASIO -DASIO_STANDALONE -DHAVE_LZ4 -DUSE_OPENSSL
    -DUSE_TUN_BUILDER
    -I"$REPOSITORY_ROOT" -I"$REPOSITORY_ROOT/src"
    -isystem "$OPENVPN3_SOURCE"
)
OWNED_WARNINGS=(-Wall -Wextra -Wpedantic -Werror)
UPSTREAM_WARNINGS=(-Wall -Wextra -Wpedantic)

echo STEP_bridge
g++ "${COMMON_FLAGS[@]}" "${OWNED_WARNINGS[@]}" \
    -c "$REPOSITORY_ROOT/mobile/openvpn3-fork/DevourOpenVpn3Bridge.cpp" \
    -o "$VERIFY_ROOT/bridge.o"

echo STEP_jni
g++ -std=c++20 -O0 -fPIC \
    -I"$REPOSITORY_ROOT" \
    -isystem "$JAVA_INCLUDE_ROOT" \
    -isystem "$JAVA_INCLUDE_ROOT/linux" \
    "${OWNED_WARNINGS[@]}" \
    -c "$REPOSITORY_ROOT/android/openvpn3-fork/jni.cpp" \
    -o "$VERIFY_ROOT/jni.o"

echo STEP_ovpncli
g++ "${COMMON_FLAGS[@]}" "${UPSTREAM_WARNINGS[@]}" \
    -c "$OPENVPN3_SOURCE/client/ovpncli.cpp" \
    -o "$VERIFY_ROOT/ovpncli.o"

echo STEP_epoch
g++ "${COMMON_FLAGS[@]}" "${UPSTREAM_WARNINGS[@]}" \
    -c "$OPENVPN3_SOURCE/openvpn/crypto/data_epoch.cpp" \
    -o "$VERIFY_ROOT/epoch.o"

echo STEP_typed
g++ -std=c++20 -O0 -fPIC -I"$REPOSITORY_ROOT/src" \
    "${OWNED_WARNINGS[@]}" -Wmissing-field-initializers \
    -c "$REPOSITORY_ROOT/src/agent/TypedProtocolConfigurations.cpp" \
    -o "$VERIFY_ROOT/typed.o"

echo STEP_wireguard_parser
g++ -std=c++20 -O0 -fPIC -I"$REPOSITORY_ROOT/src" \
    "${OWNED_WARNINGS[@]}" \
    -c "$REPOSITORY_ROOT/src/agent/WireGuardConfiguration.cpp" \
    -o "$VERIFY_ROOT/wireguard.o"

echo STEP_link
g++ -shared -Wl,--no-undefined \
    "$VERIFY_ROOT/bridge.o" \
    "$VERIFY_ROOT/jni.o" \
    "$VERIFY_ROOT/ovpncli.o" \
    "$VERIFY_ROOT/epoch.o" \
    "$VERIFY_ROOT/typed.o" \
    "$VERIFY_ROOT/wireguard.o" \
    -lssl -lcrypto -llz4 -pthread -ldl \
    -o "$VERIFY_ROOT/libdevour-openvpn3-host-check.so"

echo OPENVPN3_NATIVE_COMPILE_LINK_PASS
