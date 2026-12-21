#!/bin/sh
set -eu
cd "$(dirname "$0")"
skill="$HOME/.local/share/secret/skills/secret"
mkdir -p "$HOME/.local/bin" "$skill"
install -m 755 ./secret "$HOME/.local/bin/secret"
install -m 644 skills/secret/SKILL.md "$skill/SKILL.md"
echo "Run secret setup to configure agents."
