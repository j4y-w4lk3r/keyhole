#!/bin/sh
# kh/install.sh [--dry-run] [--force] (21/12/2026): point this machine's kh commands at this repo.
#   ~/.local/bin/<script>      -> link to kh/linux or kh/macos (kh-vault-backup, kh-root: kh/bin)
#   ~/.config/zsh/kh.zsh       -> link to kh/<os>/kh.zsh
#   Linux: ~/.config/systemd/user/<unit>  -> link to kh/linux/systemd (then daemon-reload)
#   macOS: ~/Library/LaunchAgents/<plist> <- kh/macos/launchd with @HOME@ filled in (a rendered file)
# A real file that differs from the repo is left alone and reported, unless --force: back it up first.
# Compiled helpers (kh-popup, kh-lockwatch, kh-stick-run on macOS) are built by hand from tools/ and
# kh/macos; this script does not rebuild them (a rebuild would ask macOS for permissions again).
# The private hosts are not here: they come from the stick, see lib/kh-settings.sh.
set -eu
K=$(cd "$(dirname "$0")" && pwd -P)
dry=0 force=0 fail=0
for a in "$@"; do case $a in --dry-run) dry=1 ;; --force) force=1 ;; *) echo "usage: install.sh [--dry-run] [--force]" >&2; exit 2 ;; esac; done
case $(uname -s) in
Darwin) os=macos; scripts="kh kh-secret kh-ssh kh-stick kh-type keyhole-add-generated" ;;
*)      os=linux; scripts="kh-age kh-popup kh-repin kh-secret kh-ssh kh-up ggs-password-to-keyhole" ;;
esac

link() {   # link SRC DST
	if [ -L "$2" ] && [ "$(readlink "$2")" = "$1" ]; then echo "ok      $2"; return 0; fi
	if [ -e "$2" ] && [ ! -L "$2" ] && ! cmp -s "$1" "$2"; then
		if [ $force = 0 ]; then echo "DIFFERS $2 (not the repo version: back it up, then --force)"; fail=1; return 0; fi
	fi
	echo "link    $2 -> $1"
	[ $dry = 1 ] || { mkdir -p "$(dirname "$2")"; ln -sfn "$1" "$2"; }
}

for s in $scripts; do link "$K/$os/$s" "$HOME/.local/bin/$s"; done
for s in kh-vault-backup kh-root; do link "$K/bin/$s" "$HOME/.local/bin/$s"; done
link "$K/$os/kh.zsh" "$HOME/.config/zsh/kh.zsh"

if [ $os = linux ]; then
	for u in "$K"/linux/systemd/*.service; do link "$u" "$HOME/.config/systemd/user/$(basename "$u")"; done
	[ $dry = 1 ] || systemctl --user daemon-reload
else
	for p in "$K"/macos/launchd/*.plist; do
		d=$HOME/Library/LaunchAgents/$(basename "$p")
		if sed "s|@HOME@|$HOME|g" "$p" | cmp -s - "$d"; then echo "ok      $d"; continue; fi
		if [ -e "$d" ] && [ $force = 0 ]; then echo "DIFFERS $d (back it up, then --force; reload with launchctl)"; fail=1; continue; fi
		echo "render  $d (reload it: launchctl bootout + bootstrap gui/$(id -u))"
		[ $dry = 1 ] || sed "s|@HOME@|$HOME|g" "$p" > "$d"
	done
fi
exit $fail
