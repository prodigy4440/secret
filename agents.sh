#!/bin/sh
set -eu
cd "$(dirname "$0")"
source_dir="$PWD/skills/secret"
for parent in "$HOME/.claude/skills" "$HOME/.omp/agent/skills" "$HOME/.agents/skills"; do
    dest="$parent/secret"
    if [ -e "$dest" ] || [ -L "$dest" ]; then
        [ "$dest" -ef "$source_dir" ] || { echo "Existing skill left unchanged at $dest" >&2; exit 1; }
    else
        mkdir -p "$parent"
        ln -s "$source_dir" "$dest"
    fi
done
