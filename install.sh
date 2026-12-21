#!/bin/sh
set -eu
cd "$(dirname "$0")"
swift build -c release -debug-info-format none
mkdir -p "$HOME/.local/bin"
install -m 755 .build/release/secret "$HOME/.local/bin/secret"
skill="$HOME/.local/share/secret/skills/secret"
mkdir -p "$skill"
install -m 644 skills/secret/SKILL.md "$skill/SKILL.md"
echo "Run secret setup to configure agents."
