#!/bin/sh
set -eu
cd "$(dirname "$0")"
skill="$HOME/.local/share/secret/skills/secret"
mkdir -p "$HOME/.local/bin" "$skill"
install -m 644 skills/secret/SKILL.md "$skill/SKILL.md"
mkdir -p "$HOME/.local/share/secret/extension"
install -m 644 extension/manifest.json extension/background.js "$HOME/.local/share/secret/extension/"
if [ -e "/Library/Application Support/Secret/approved.json" ]; then
  # Also converts what is stored, and keeps ~/.local/bin/secret a link to the approved version.
  ./secret service update
else
  install -m 755 ./secret "$HOME/.local/bin/secret"
fi
echo "Run secret setup to configure agents."
