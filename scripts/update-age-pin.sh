#!/bin/bash
# Trust the binary named in a pin file, then rebuild keyhole.
#   bash scripts/update-age-pin.sh          # age.pin
#   bash scripts/update-age-pin.sh gpg.pin  # gpg.pin
#   bash scripts/update-age-pin.sh fido.pin # the Bio plugin age runs
# Run this yourself after an upgrade. It is not a package hook:
# a hook would bless whatever file appeared at that path.

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
name="${1:-age.pin}"
if [[ "$name" == */* ]]; then
  echo "pass a pin file name in the repo root, such as age.pin, gpg.pin, or fido.pin" >&2
  exit 1
fi
pin="$root/$name"

if [[ ! -f "$pin" ]]; then
  echo "missing $pin" >&2
  exit 1
fi

mapfile -t lines < <(grep -v -e '^[[:space:]]*$' -e '^[[:space:]]*#' "$pin")
path="${lines[0]:-}"
old="${lines[1]:-}"

if [[ "$path" != /* ]]; then
  echo "$name path must be absolute" >&2
  exit 1
fi
if [[ ! "$old" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "$name sha256 must be 64 hex characters" >&2
  exit 1
fi
if [[ ! -f "$path" ]]; then
  echo "missing $path" >&2
  exit 1
fi

new=$(sha256sum -- "$path" | awk '{print $1}')
if [[ "$new" == "$old" ]]; then
  echo "$path already matches $name"
  # the pin is current, but is every installed keyhole built with it? (04/12/2026)
  built="$root/target/release/keyhole"
  if [[ -x "$built" ]]; then
    want=$(sha256sum -- "$built" | awk '{print $1}')
    for t in "$HOME/.local/bin/keyhole" /usr/local/bin/keyhole; do
      [[ -e "$t" ]] || continue
      if [[ $(sha256sum -- "$t" | awk '{print $1}') != "$want" ]]; then
        echo "OLD BUILD $t: install it with: sudo install -o root -g root -m 755 $built $t" >&2
        [[ "$t" == "$HOME"/* ]] && echo "  (or without sudo: install -m 755 $built $t)" >&2
      fi
    done
  fi
  exit 0
fi

echo "$name    $old"
echo "installed  $new"
echo "path       $path"

if [[ ! -t 0 ]]; then
  echo "refusing to update the pin without a terminal confirmation" >&2
  exit 1
fi

read -r -p "Type yes to trust this binary and rebuild: " answer
if [[ "$answer" != "yes" ]]; then
  echo "pin unchanged" >&2
  exit 1
fi

tmp=$(mktemp)
{
  grep -e '^[[:space:]]*#' "$pin" || true
  printf '%s\n%s\n' "$path" "$new"
} >"$tmp"
mv "$tmp" "$pin"

cd "$root"
cargo build --release
./target/release/keyhole version

# Install the rebuild everywhere this machine runs keyhole (04/12/2026: after age 1.4.0 only
# ~/.local/bin got the new pin; the root copy that F+1 uses kept refusing age, so F+1 broke).
# ~/.local/bin/keyhole: kh and your shell. /usr/local/bin/keyhole: root-owned, used by
# /usr/local/bin/keyhole-1password (F+1); only replaced if it is there, through sudo.
built="$root/target/release/keyhole"
want=$(sha256sum -- "$built" | awk '{print $1}')
targets=("$HOME/.local/bin/keyhole")
install -m 755 -- "$built" "$HOME/.local/bin/keyhole"
if [[ -e /usr/local/bin/keyhole ]]; then
  echo "installing the root copy /usr/local/bin/keyhole (sudo)"
  sudo install -o root -g root -m 755 -- "$built" /usr/local/bin/keyhole
  targets+=(/usr/local/bin/keyhole)
fi
bad=0
for t in "${targets[@]}"; do
  got=$(sha256sum -- "$t" | awk '{print $1}')
  if [[ "$got" == "$want" ]]; then echo "ok        $t"; else echo "DIFFERENT $t" >&2; bad=1; fi
done
exit "$bad"
