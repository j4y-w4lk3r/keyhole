# kh: keyhole, from the J4Y-USB-DAY stick plugged into this machine (kh-up starts a local daemon).
# 03/12/2026: no forwarding to another machine any more;
# where the stick isn't plugged in, kh says so and stops.
#   kh status          off | locked | unlocked
#   kh lock            forget the vault now (the daemon keeps running; next use = one touch)
#   kh unlock | kh on  unlock (one touch); starts the daemon if none runs
#   kh on bu | kh on daily   use that bio key even when both are plugged in (default: daily first)
#   kh which           which bio key is plugged in (silent, no touch)
#   kh off             lock and stop the daemon
#   kh list | kh get NAME | cmd   (touch the bio key where the stick is, if locked)
#   kh show NAME       show one secret on the terminal's alternate screen: never in the scrollback,
#                      tmux history or any file; hidden again after Enter or 30 s
# ej: lock keyhole, unmount and power off the J4Y-USB-DAY stick (then it is safe to unplug)
# A password is never shown on this terminal: kh get must be piped (kh get NAME | wl-copy, | cmd ...).
# 27/11/2026: direct reads from the stick (keyhole get/list) point the plugin at the same bio key
_kh_dev() { case $1 in *-bu.txt) ~/.local/bin/kh-which --device bu ;; *) ~/.local/bin/kh-which --device daily ;; esac 2>/dev/null; }
# x: keyhole · Secrets vault: status, unlock, lock
kh() {
	if [ "$1" = show ]; then
		[ -n "$2" ] && [ -t 1 ] || { echo "usage: kh show NAME (on a terminal)" >&2; return 2; }
		local _s; _s=$(kh get "$2" 2>/dev/null)
		[ -n "$_s" ] || { echo "kh: no '$2' (or not unlocked)" >&2; return 1; }
		tput smcup; clear; printf '\n   %s\n\n   %s\n' "$_s" "(Enter, or 30 s: hidden again)"
		read -t 30 -s _; tput rmcup; _s=; return 0
	fi
	if [ "$1" = get ] && [ -t 1 ]; then
		echo "kh: pipe it (kh get $2 | wl-copy), or use kh show $2" >&2
		return 2
	fi
	local V=/run/media/$USER/J4Y-USB-DAY/vault/keyhole-trial.age I=$(~/.local/bin/kh-which --path 2>/dev/null)
	[ -n "$I" ] || I=$HOME/.config/j4y/age/age-identity-daily.txt   # 25/11/2026: the plugged bio key
	if command -v keyhole >/dev/null && { [ -r "$V" ] || keyhole session >/dev/null 2>&1; }; then
		case $1 in
		status) keyhole session 2>/dev/null || echo off ;;
		which) ~/.local/bin/kh-which --all ;;
		on) ~/.local/bin/kh-up "${@:2}" ;;
		lock) keyhole lock >/dev/null 2>&1; echo "kh: $(keyhole session 2>/dev/null || echo off)" >&2 ;;
		unlock) ~/.local/bin/kh-up "${@:2}" ;;
		off) keyhole lock >/dev/null 2>&1; systemctl --user stop keyhole-daemon.service 2>/dev/null
			pkill -u "$USER" -f '^(/home/[^ ]*/)?keyhole daemon ' ; echo "kh: off" >&2 ;;
		list) if [ "$(keyhole session 2>/dev/null)" = unlocked ]; then keyhole names; else FIDO2_TOKEN=$(_kh_dev "$I") keyhole list "$V" -i "$I"; fi ;;
		get)
			[ -n "$2" ] || { echo "usage: kh get NAME" >&2; return 2; }
			if [ "$(keyhole session 2>/dev/null)" = locked ]; then
				# 27/11/2026: unlock through kh-up (owl popup, fresh FIDO2_TOKEN), so only the right bio key
				# blinks even after a replug or a boot-time start
				echo ">> touch the bio key when it blinks" >&2; ~/.local/bin/kh-up >/dev/null 2>&1
				for _ in $(seq 120); do [ "$(keyhole session 2>/dev/null)" = unlocked ] && break; sleep 0.5; done
			fi
			if [ "$(keyhole session 2>/dev/null)" = unlocked ] && keyhole names 2>/dev/null | grep -qxF -- "$2"; then
				keyhole ask "$2"
			else
				FIDO2_TOKEN=$(_kh_dev "$I") keyhole get "$V" -i "$I" "$2"
			fi ;;
		*) sed -n '2,12p' ~/.config/zsh/kh.zsh >&2; return 2 ;;
		esac
		return
	fi
	echo "kh: keyhole is not here (no J4Y-USB-DAY stick on ${HOST%%.*}); run kh where the stick is plugged in" >&2
	return 1
}

# ej (23/11/2026): eject the J4Y-USB-DAY stick: keyhole locked first, then unmount + power off.
ej() {
	local dev=/dev/disk/by-label/J4Y-USB-DAY disk
	[ -e $dev ] || { echo "ej: J4Y-USB-DAY is not plugged in"; return 1; }
	keyhole lock >/dev/null 2>&1
	local m; m=$(findmnt -rn -o TARGET -S "$(readlink -f $dev)")
	[ -n "$m" ] && find "$m" -path "$m/.Spotlight-V100" -prune -o -name '._*' -type f -delete 2>/dev/null
	disk=/dev/$(lsblk -no PKNAME "$(readlink -f $dev)")
	if [ -n "$m" ] && ! udisksctl unmount -b $dev >/dev/null 2>&1 &&
		! { ~/.local/bin/yazi-leave "$m" && udisksctl unmount -b $dev >/dev/null 2>&1; }; then
		echo "ej: the stick is still in use by:"; fuser -vm "$m" 2>&1 | awk 'NR>1{print "   "$NF" (pid "$(NF-2)")"}' | sort -u | head -5
		echo "   close it, or cd out of $m (e.g. in yazi), then ej again"; return 1
	fi
	udisksctl power-off -b "$disk" && echo "ej: J4Y-USB-DAY can be unplugged now"
}
