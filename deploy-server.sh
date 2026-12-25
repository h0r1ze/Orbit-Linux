#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
if [ "$(id -u)" -eq 0 ]; then
    echo 'Запустите установку от обычного пользователя Linux без sudo.' >&2
    exit 1
fi
sha256sum --quiet -c files.sha256
base="$HOME/.local/opt/orbit"
mkdir -p "$base"
version=$(sha256sum files.sha256 | cut -c1-16)
dest="$base/$version"
if [ ! -d "$dest" ]; then
    temp=$(mktemp -d "$base/.install-XXXXXXXX")
    trap 'rm -rf -- "$temp"' EXIT
    mkdir "$temp/static" "$temp/vendor"
    while read -r hash path; do
        case "$path" in /*|*..*) exit 1;; esac
        cp -- "$path" "$temp/$path"
    done < files.sha256
    cp files.sha256 "$temp/"
    (cd "$temp" && sha256sum --quiet -c files.sha256)
    mv -T -- "$temp" "$dest"
    trap - EXIT
fi
(cd "$dest" && sha256sum --quiet -c files.sha256)
ln -sfnT "$version" "$base/current"
printf '%s\n' 'Серверная часть установлена. Для первого запуска выберите «Главный сервер».' 'Повторный запуск — sh ~/.local/opt/orbit/current/start.sh'
if [ "${1:-}" = "--install-only" ]; then exit 0; fi
exec sh "$dest/start.sh" "$@"
