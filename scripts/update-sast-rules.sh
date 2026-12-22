#!/usr/bin/env bash
# Vendor a gerion-rules release into gerion_cli/sast_rules/.
#
#   scripts/update-sast-rules.sh path/to/gerion-rules-<version>.tar.gz
#
# The tarball's .sha256 file must sit next to it (gerion-rules `make bundle` writes both).
# The previous rules are replaced completely, so removed upstream rules disappear too.
set -euo pipefail

tarball="${1:?usage: $0 path/to/gerion-rules-<version>.tar.gz}"
(cd "$(dirname "$tarball")" && sha256sum -c "$(basename "$tarball").sha256")

dest="$(cd "$(dirname "$0")/.." && pwd)/gerion_cli/sast_rules"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tar -xzf "$tarball" -C "$work"
src="$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'gerion-rules-*')"
[ -f "$src/manifest.json" ] && [ -f "$src/rules.json" ] || { echo "not a gerion-rules bundle: $tarball" >&2; exit 1; }

rm -rf "$dest"
mkdir -p "$dest"
cp -R "$src"/. "$dest"/
python3 -c "import json,sys; m=json.load(open(sys.argv[1])); print(f\"gerion-rules {m['version']}: {m['rules']} rules\")" "$dest/manifest.json"
