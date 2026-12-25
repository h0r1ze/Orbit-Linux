#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
if [ "$(id -u)" -eq 0 ]; then
    echo 'Запустите установку от обычного пользователя Linux без sudo.' >&2
    exit 1
fi
sha256sum --quiet -c packaging/files.sha256
base="$HOME/.local/opt/orbit"
mkdir -p "$base"
version=$(sha256sum packaging/files.sha256 | cut -c1-16)
dest="$base/$version"
if [ ! -d "$dest" ]; then
    temp=$(mktemp -d "$base/.install-XXXXXXXX")
    trap 'rm -rf -- "$temp"' EXIT
    mkdir -p "$temp/packaging"
    while read -r hash path; do
        case "$path" in /*|*..*) exit 1;; esac
        mkdir -p "$temp/$(dirname "$path")"
        cp -- "$path" "$temp/$path"
    done < packaging/files.sha256
    cp packaging/files.sha256 "$temp/packaging/"
    (cd "$temp" && sha256sum --quiet -c packaging/files.sha256)
    mv -T -- "$temp" "$dest"
    trap - EXIT
fi
(cd "$dest" && sha256sum --quiet -c packaging/files.sha256)
ln -s "$version" "$base/.link-$$"
mv -Tf "$base/.link-$$" "$base/current"
printf '%s\n' 'NodeHarbor установлена. При первом запуске выберите «Главный сервер» или «Клиент».' 'Повторный запуск — sh ~/.local/opt/orbit/current/start.sh'
if [ "${1:-}" = "--install-only" ]; then exit 0; fi
exec sh "$dest/start.sh" "$@"
