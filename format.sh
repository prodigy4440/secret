#!/bin/sh
# Formats the Swift code with Apple's swift-format, which comes with Xcode.
# With --check it changes nothing and fails if a file needs formatting.
set -eu
cd "$(dirname "$0")"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
set -- "${1:-}" Package.swift Sources Tests Integration
mode=$1
shift
case $mode in
  "") xcrun swift-format format --in-place --recursive "$@" ;;
  --check)
    xcrun swift-format lint --strict --recursive "$@" || {
      echo "Run ./format.sh to fix the formatting." >&2
      exit 1
    } ;;
  *) echo "Usage: ./format.sh [--check]" >&2; exit 64 ;;
esac
