#!/usr/bin/env bash
# Build the theme's fixed-width font files from JetBrains Mono's release.
#
#   dev/fonts/build.sh <JetBrainsMono-2.304.zip>
#
# The zip is the release asset of
# https://github.com/JetBrains/JetBrainsMono/releases/tag/v2.304 (checked by
# SHA-256 below; SIL Open Font License 1.1, no reserved font name). Out of
# its upright variable font this writes, next to the stylesheet,
#
#   fonts/jetbrains-mono-latin.woff2      Basic Latin, Latin-1, Latin
#                                         Extended-A and the punctuation,
#                                         arrows and signs the pages use
#   fonts/jetbrains-mono-cyrillic.woff2   Cyrillic and the numero sign, fetched
#                                         by a browser only for a page that
#                                         shows one of them
#   fonts/OFL.txt                         the font's licence, as released
#
# with weights 400 to 700 and without what a log or an address must not get:
# the code ligatures (calt) that would draw "->", "!=" or "www" as one sign.
# No layout feature stays, so the zero has one shape everywhere (the font's
# own, with a dot): only some rules of the stylesheet ask for a slashed
# one. The copyright, trademark and licence lines stay in the files'
# name table. The ranges below are the stylesheet's unicode-range values,
# and exactly what the font has of them: a code point it lacks fails the
# build (the subsetter also asks for a sign's mirror image, which is why
# the division slash U+2215 is not among them: the font has no U+29F5).
# tests/fonts.test.js holds the two together and pins the files'
# hashes. Nothing is put in place before both files are made.
#
# Needs fonttools with brotli (pyftsubset, fonttools varLib.instancer) and
# unzip. Written with fonttools 4.69.1: another version may compress the
# same glyphs to other bytes, and then the pinned hashes change with it.
set -euo pipefail

zip=${1:?usage: dev/fonts/build.sh <JetBrainsMono-2.304.zip>}
want=6f6376c6ed2960ea8a963cd7387ec9d76e3f629125bc33d1fdcd7eb7012f7bbf

latin='U+0020-007E, U+00A0-0131, U+0134-017F, U+0218-021B, U+1E9E, U+2010, U+2013-2014, U+2018-201A, U+201C-201E, U+2020-2022, U+2026, U+2030, U+2032-2033, U+2039-203A, U+20AC, U+2122, U+2190-2193, U+2212, U+221E, U+2248, U+2260, U+2264-2265, U+FFFD'
cyrillic='U+0401-040C, U+040E-044F, U+0451-045C, U+045E-045F, U+0490-0491, U+04B0-04B1, U+2116'

here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$here/../.." && pwd)/luci-theme-vantage/htdocs/luci-static/vantage/fonts

got=$(sha256sum < "$zip" | cut -d' ' -f1)
[ "$got" = "$want" ] || { echo "build.sh: $zip is not JetBrainsMono-2.304.zip (sha256 $got)" >&2; exit 1; }

work=$(mktemp -d -p "${TMPDIR:-/tmp}" vantage-font.XXXXXX)
trap 'rm -f -- "$work/JetBrainsMono[wght].ttf" "$work/var.ttf" "$work/OFL.txt" "$work/jetbrains-mono-latin.woff2" "$work/jetbrains-mono-cyrillic.woff2"; rmdir -- "$work"' EXIT
unzip -q -j "$zip" 'fonts/variable/JetBrainsMono\[wght\].ttf' OFL.txt -d "$work"
fonttools varLib.instancer -q --no-recalc-timestamp "$work/JetBrainsMono[wght].ttf" wght=400:700 -o "$work/var.ttf"

subset() {
	pyftsubset "$work/var.ttf" --unicodes="${2// /}" --no-ignore-missing-unicodes \
		--layout-features='' --name-IDs=0,1,2,3,4,5,6,7,13,14 --no-hinting \
		--no-recalc-timestamp --flavor=woff2 --output-file="$work/$1"
}
subset jetbrains-mono-latin.woff2 "$latin"
subset jetbrains-mono-cyrillic.woff2 "$cyrillic"
cp "$work/jetbrains-mono-latin.woff2" "$work/jetbrains-mono-cyrillic.woff2" "$work/OFL.txt" "$out/"

(cd "$out" && sha256sum jetbrains-mono-latin.woff2 jetbrains-mono-cyrillic.woff2 OFL.txt)
