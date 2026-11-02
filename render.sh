#!/bin/bash
# Rebuild both animations of the same opening path, then print the mpv lines.
set -euo pipefail
root="$(cd "$(dirname "$0")" && pwd)"

"$root/manim/.venv/bin/manim" -r 1920,1080 --fps 30 --renderer=cairo \
  --disable_caching "$root/manim/open_vault.py" OpenVault

if ! curl -sf -o /dev/null http://localhost:9000/; then
  echo "Start the Motion Canvas editor first, in another terminal:" >&2
  echo "  cd $root/motion && npm start" >&2
  exit 1
fi
node "$root/motion/render.mjs"
narration="$root/audio/narration.wav"
mux() {
  ffmpeg -y -i "$1" -i "$narration" -c:v copy -c:a aac -b:a 64k -shortest "$2"
}
mux "$root/manim/media/videos/open_vault/1080p30/OpenVault.mp4" "$root/manim/media/videos/open_vault/1080p30/OpenVault-spoken.mp4"
mux "$root/motion/output/open-vault.mp4" "$root/motion/output/open-vault-spoken.mp4"

echo
echo "mpv $root/manim/media/videos/open_vault/1080p30/OpenVault-spoken.mp4"
echo "mpv $root/motion/output/open-vault-spoken.mp4"
