#!/bin/sh
set -eu
cd "$(dirname "$0")"
fail() {
    printf '%s\n' "$1" >&2
    if [ -t 0 ]; then printf 'Enter — закрыть '; read -r answer || :; fi
    exit 1
}
python_ready() {
    command -v python3 >/dev/null 2>&1 &&
        python3 -I -c 'import sys,sqlite3,pty,http.server;sys.exit(sys.version_info<(3,9))' 2>/dev/null
}
bootstrap() {
    # Only literal package names from the checks below. Never run the console as root.
    if [ ! -x /usr/bin/pkexec ] || [ ! -t 0 ]; then
        fail "Для запуска нужны пакеты $*. Установите их из репозитория ОС. Для автоматической установки нужен pkexec и интерактивный терминал."
    fi
    os_id=$(sed -n 's/^ID=//p' /etc/os-release | tr -d "\"'")
    case "$os_id" in
      redos|fedora|centos|rhel|rocky|almalinux) manager=dnf ;;
      debian|ubuntu|astra|astralinux|linuxmint|altlinux|alt|altlinux-kworkstation) manager=apt ;;
      *) fail "Для этой ОС установите пакеты запуска вручную: $*" ;;
    esac
    printf 'Для запуска нужны пакеты %s. Установить через %s? [y/N] ' "$*" "$manager"
    read -r answer || exit 1
    case "$answer" in y|Y|да|Да) ;; *) fail 'Установка отменена.' ;; esac
    if [ "$manager" = dnf ]; then
        /usr/bin/pkexec --disable-internal-agent /usr/bin/dnf -y --setopt=gpgcheck=1 install "$@" || fail 'Установка пакетов не завершена.'
    else
        /usr/bin/pkexec --disable-internal-agent /usr/bin/apt-get -y --no-remove install "$@" || fail 'Установка пакетов не завершена.'
    fi
}
# Background jobs and diagnostics never install software.
if [ "$#" -eq 0 ]; then
    if ! command -v sha256sum >/dev/null 2>&1; then bootstrap coreutils; fi
fi
command -v sha256sum >/dev/null 2>&1 || fail 'Нужна утилита sha256sum из coreutils.'
current="$HOME/.local/opt/orbit/current"
if [ -f "$current/app/VERSION" ] && [ -f app/VERSION ]; then
    newer=$(cat "$current/app/VERSION")
    here=$(cat app/VERSION)
    if [ "$newer" != "$here" ] && [ "$(printf "%s\n" "$newer" "$here" | sort -V | tail -1)" = "$newer" ]; then
        exec sh "$current/start.sh" "$@"
    fi
fi
sha256sum --quiet -c packaging/files.sha256 || fail 'Не пройдена проверка файлов. Распакуйте полную копию архива.'
if ! python_ready && [ "$#" -eq 0 ]; then
    bootstrap python3
fi
python_ready || fail 'Нужен Python 3.9+ с модулями sqlite3, pty и http.server. Проверьте версию в репозитории ОС.'
if [ "$#" -eq 1 ] && [ "$1" = "--stop" ]; then
    exec python3 -B app/launcher_tui.py --stop
fi
if [ "$#" -eq 1 ] && [ "$1" = "--menu" ]; then
    exec python3 -B app/launcher_tui.py
fi
if [ "$#" -eq 1 ] && [ "$1" = "--direct" ]; then
    exec python3 -B app/supervisor.py
fi
if [ "$#" -eq 0 ] && [ -t 0 ] && [ -t 1 ]; then
    exec python3 -B app/launcher_tui.py
fi
exec python3 -B app/supervisor.py "$@"
