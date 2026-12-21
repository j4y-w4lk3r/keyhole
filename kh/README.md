# kh: the keyhole helpers

`keyhole` is the vault. `kh` is everything around it on a desktop: unlock with one bio key
touch when the stick goes in, lock when it comes out, copy the vault to a backup host, load ssh
keys, and show a popup while the key blinks. Linux (Hyprland, systemd) and macOS (launchd).

| Folder | What is in it |
| --- | --- |
| `lib/kh-settings.sh` | Reads the private settings from the stick (see below) |
| `bin/kh-vault-backup` | Copies the vault to the backup host when it changed (both systems) |
| `bin/kh-root` | Opens the vault with the ROOT bio key: copies its identity from a microSD (FAT, no private permissions) into a private RAM file, then wipes it (both systems) |
| `linux/` | `kh-up` (start or unlock the daemon with the right key), `kh-age`, `kh-popup`, `kh-repin`, `kh-secret`, `kh-ssh`, `kh.zsh`, `ggs-password-to-keyhole` (one-off: ggs's Postgres password into keyhole) |
| `linux/systemd/` | The user units: daemon, unlock on plug-in, lock on removal, vault backup |
| `macos/` | `kh` (on, lock, off, get, show, list), `kh-stick` (plug-in watcher), `kh-stick-run.c`, `kh-secret`, `kh-ssh`, `kh-type`, `kh.zsh`, `keyhole-add-generated` (new random password straight into keyhole, never shown) |
| `macos/launchd/` | The launch agents, with `@HOME@` for the home folder |
| `../tools/kh-which` | Which bio key is plugged in, without a touch |
| `../tools/kh-popup`, `../tools/kh-lockwatch` | The macOS popup and lock watcher (Swift) |

## Private settings live on the stick

This repo is public, so it says how things work but not where they are. The backup host, its
folders and the OpenBao host are read from `.j4y/kh/settings` on the J4Y-USB-DAY stick (the
J4Y-USB-BU stick as a fallback). The file is plain `NAME=value` lines, read and never run: see
`settings.example`. Without the stick, `kh list`, `kh-repin` and `kh-vault-backup` say so and stop.

## Install

```sh
kh/install.sh --dry-run   # what would change
kh/install.sh             # link ~/.local/bin and ~/.config/zsh/kh.zsh to this folder
```

A file that differs from the repo is reported and left alone; back it up, then `--force`.

On macOS, build `kh-stick-run` once and point the `com.j4y.kh-stick` agent at it:

```sh
clang -O2 -o ~/.local/bin/kh-stick-run kh/macos/kh-stick-run.c
codesign -s - -i dev.j4y.kh-stick-run -f ~/.local/bin/kh-stick-run
```

macOS then asks once whether it may read the stick. launchd would otherwise run the plain
shell, which has no permission for removable volumes, and the unlock could never finish.
