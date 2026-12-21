# kh-settings.sh (21/12/2026): sourced by the kh scripts (sh, bash and zsh). Reads the private settings
# (which hosts keep the backups, where OpenBao's table lives) from the J4Y stick, so this public repo
# shows how things work but not where they are. Nothing is kept on the machines themselves.
#
# The file is <stick>/.j4y/kh/settings: plain lines NAME=value, NAME starting with KH_. It is read, never
# run: any other line, or a value with characters outside A-Z a-z 0-9 @ . _ / ~ : -, is skipped, so a
# changed stick cannot make the scripts run code. J4Y-USB-DAY first, then J4Y-USB-BU. See settings.example.
# KH_SETTINGS_FILE=path reads only that file (tests).

_kh_settings_read() {   # _kh_settings_read FILE: load its KH_ lines; 1 if it is not readable
	[ -r "$1" ] || return 1
	while IFS= read -r _kh_l || [ -n "$_kh_l" ]; do
		case $_kh_l in
		KH_[A-Z_]*=*)
			_kh_n=${_kh_l%%=*}; _kh_v=${_kh_l#*=}
			case $_kh_n in *[!A-Z_]*) continue ;; esac
			case $_kh_v in ''|*[!A-Za-z0-9@._/~:-]*) continue ;; esac
			eval "$_kh_n=\$_kh_v"; export "$_kh_n" ;;
		esac
	done < "$1"
	KH_SETTINGS=$1; export KH_SETTINGS
	unset _kh_l _kh_n _kh_v
	return 0
}

kh_settings() {
	[ -n "${KH_SETTINGS:-}" ] && return 0
	if [ -n "${KH_SETTINGS_FILE:-}" ]; then
		_kh_settings_read "$KH_SETTINGS_FILE" && return 0
	else
		_kh_u=${USER:-$(id -un)}
		_kh_settings_read "/run/media/$_kh_u/J4Y-USB-DAY/.j4y/kh/settings" ||
		_kh_settings_read "/Volumes/J4Y-USB-DAY/.j4y/kh/settings" ||
		_kh_settings_read "/run/media/$_kh_u/J4Y-USB-BU/.j4y/kh/settings" ||
		_kh_settings_read "/Volumes/J4Y-USB-BU/.j4y/kh/settings"
		_kh_r=$?; unset _kh_u
		[ $_kh_r = 0 ] && { unset _kh_r; return 0; }
		unset _kh_r
	fi
	echo "kh: no settings: plug in the J4Y-USB-DAY stick (it holds .j4y/kh/settings)" >&2
	return 1
}
