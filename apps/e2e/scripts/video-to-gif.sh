#!/bin/sh
# Turns the recorded demo video into the README GIF with a two-pass palette
# (much smaller and sharper than ffmpeg's default GIF encoding).
#
#   scripts/video-to-gif.sh <input.webm> <output.gif>
#
# Needs ffmpeg on PATH. Local files only; nothing is downloaded.
set -eu

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <input.webm> <output.gif>" >&2
  exit 2
fi
input=$1
output=$2

if ! command -v ffmpeg >/dev/null 2>&1; then
  echo "video-to-gif: ffmpeg not found; install it to regenerate $output" >&2
  exit 2
fi
if [ ! -f "$input" ]; then
  echo "video-to-gif: no such file: $input" >&2
  exit 2
fi

palette=$(mktemp "${TMPDIR:-/tmp}/palette.XXXXXX.png")
trap 'rm -f "$palette"' EXIT

filters="fps=8,scale=880:-1:flags=lanczos"
ffmpeg -loglevel error -y -i "$input" -vf "$filters,palettegen=stats_mode=diff" "$palette"
ffmpeg -loglevel error -y -i "$input" -i "$palette" \
  -lavfi "$filters [x]; [x][1:v] paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle" \
  "$output"
echo "video-to-gif: wrote $output ($(wc -c <"$output") bytes)"
