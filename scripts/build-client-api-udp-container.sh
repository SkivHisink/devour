#!/bin/sh
# Runs only inside the pinned Go image. The application source mount is read-only.
set -eu
export LC_ALL=C
export TZ=UTC
umask 022

if [ "$(go version)" != 'go version go1.26.11 linux/amd64' ]; then
    echo 'Unexpected Go toolchain; refusing helper build.' >&2
    exit 1
fi

case "${1:-}" in
    prepare)
        cd /source
        # Download the explicitly required graph, not unrelated dependency test
        # modules that would expand the reviewed go.sum under "download all".
        go mod download
        go mod verify
        go list -deps -mod=readonly \
            -f '{{if .Module}}{{.Module.Path}}|{{.Module.Version}}|{{.Module.Dir}}{{end}}' . \
            > /work/linked-modules-unsorted.txt
        sed '/^$/d' /work/linked-modules-unsorted.txt | sort -u > /materials/linked-modules.txt
        [ -s /materials/linked-modules.txt ] || {
            echo 'Linked module metadata is empty.' >&2; exit 1;
        }
        : > /materials/go-modules.json
        while IFS='|' read -r module version directory; do
            go list -m -mod=readonly -json "$module" >> /materials/go-modules.json
        done < /materials/linked-modules.txt
        cp /source/go.mod /materials/go.mod
        cp /source/go.sum /materials/go.sum
        tar --sort=name --format=ustar --mtime='@0' --owner=0 --group=0 --numeric-owner \
            --mode='u=rw,go=r' -cf /work/client-api-udp-source.tar \
            -T /driver/source-files.txt
        gzip -n -9 -c /work/client-api-udp-source.tar > /materials/client-api-udp-source.tar.gz
        mkdir -p /materials/licenses/go
        cp /usr/local/go/LICENSE /materials/licenses/go/LICENSE
        if [ -f /usr/local/go/PATENTS ]; then cp /usr/local/go/PATENTS /materials/licenses/go/PATENTS; fi
        {
            printf '%s\n' 'Devour Client API UDP helper — third-party notices' \
                'These are the license/notice texts distributed with the exact linked dependency modules.' \
                'The source snapshot and go.mod/go.sum identify the reviewed first-party source and dependency pins.' \
                '' 'Go go1.26.11 standard library and runtime: licenses/go/LICENSE'
        } > /materials/THIRD_PARTY_NOTICES.txt
        while IFS='|' read -r module version directory; do
            [ "$module" != 'devour/client-api-udp' ] || continue
            [ -n "$version" ] && [ -d "$directory" ] || {
                echo 'Dependency metadata is incomplete.' >&2; exit 1;
            }
            label=$(printf '%s@%s' "$module" "$version" | tr '/!' '__')
            destination="/materials/licenses/$label"
            mkdir -p "$destination"
            find "$directory" -type f \( -iname 'LICENSE*' -o -iname 'COPYING*' \
                -o -iname 'NOTICE*' -o -iname 'PATENTS*' \) | LC_ALL=C sort > /work/license-files.txt
            [ -s /work/license-files.txt ] || {
                echo 'A linked dependency has no collected license text.' >&2; exit 1;
            }
            printf '\n%s %s\n' "$module" "$version" >> /materials/THIRD_PARTY_NOTICES.txt
            while IFS= read -r license; do
                relative=${license#"$directory"/}
                mkdir -p "$destination/$(dirname "$relative")"
                cp "$license" "$destination/$relative"
                printf '  licenses/%s/%s\n' "$label" "$relative" >> /materials/THIRD_PARTY_NOTICES.txt
            done < /work/license-files.txt
        done < /materials/linked-modules.txt
        ;;
    build)
        cd /source
        go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w -buildid=' \
            -o /result/devour-client-api-udp.exe .
        go version -m /result/devour-client-api-udp.exe > /result/go-build-info.txt
        ;;
    *)
        echo 'Unsupported container build operation.' >&2
        exit 1
        ;;
esac
