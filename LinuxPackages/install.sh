#!/bin/sh
# Installs or updates secret from this folder, for all users of this computer.
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" = 0 ]; then ./secret service install; else sudo ./secret service install; fi
# For the users whose agents should know about secret.
skill="${HOME:?}/.local/share/secret/skills/secret"
if [ "$(id -u)" != 0 ]; then
  mkdir -p "$skill"
  install -m 644 skills/secret/SKILL.md "$skill/SKILL.md"
  echo "Run secret setup to configure agents."
fi
