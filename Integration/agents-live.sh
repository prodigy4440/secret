#!/bin/bash
# Guided check of agent access to isolated credentials on your own Mac, with Touch ID and the real
# Claude Code. It uses two random fake credentials and removes the service at the end.
# Usage: agents-live.sh
set -euo pipefail
cd "$(dirname "$0")/.."
folder="/Library/Application Support/Secret"
data=/private/var/db/local.secret
launch=/Library/LaunchDaemons/local.secret.service.plist
link="$HOME/.local/bin/secret"
if [[ $(id -u) = 0 ]]; then echo "Run this as yourself, without sudo."; exit 1; fi
if [[ ! -t 0 ]]; then echo "Run this in a terminal."; exit 1; fi
for path in "$folder" "$data" "$launch"; do
  # Never touch a service that is really in use.
  if [[ -e $path ]]; then echo "$path already exists. This check needs a Mac without the service."; exit 1; fi
done
if dscl . -read /Users/_secret >/dev/null 2>&1; then echo "An account named _secret already exists."; exit 1; fi
work=$(mktemp -d)
saved=
if [[ -e $link || -L $link ]]; then cp -P "$link" "$work/original"; saved=1; fi
failed=0
agent=
finish() {
  if [[ $agent ]]; then kill "$agent" 2>/dev/null || true; fi
  if [[ -e $folder || -e $data || -e $launch ]]; then
    echo
    echo "The service is still installed. Remove it with:"
    echo "  $link service uninstall"
    echo "Your original command is saved at $work/original"
    return
  fi
  if [[ $saved ]]; then rm -f "$link"; cp -P "$work/original" "$link"; else rm -f "$link"; fi
  rm -rf "$work"
}
trap finish EXIT
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; failed=1; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
absent() { [[ ! -e $folder && ! -e $data && ! -e $launch ]] && ! dscl . -read /Users/_secret; }
step() { echo; echo "== $1"; }

if ! command -v claude >/dev/null; then echo "This check needs Claude Code."; exit 1; fi
one="live-check-$RANDOM$RANDOM/one"
two="live-check-$RANDOM$RANDOM/two"
project="$work/project"
mkdir "$project"
echo "This installs the service, lets Claude Code use two fake credentials and removes everything again."
echo "It needs your administrator password twice, Touch ID about eight times, and sends three short"
echo "messages with your Claude account. The fake credentials go to example.com and api.github.com."
echo "Your own credentials and agent access are not read or changed."
echo
echo "Building"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
mkdir "$work/src"
cp -R Package.swift Sources Tests "$work/src/"
(cd "$work/src" && swift build -c release -debug-info-format none >/dev/null)
cp "$work/src/.build/release/secret" "$work/program"
codesign --force --sign - --timestamp=none --options runtime "$work/program" 2>/dev/null
printf '{"mcpServers":{"live":{"command":"%s","args":["mcp"]}}}' "$link" > "$work/mcp.json"
cat > "$work/action.json" <<'END'
{"name":"live-check","method":"POST","url":"https://api.github.com/user/repos",
 "body":{"name":"{{name}}"},"choices":{"name":["live-check"]}}
END
ask() {
  (cd "$project" && exec claude -p "$1" --strict-mcp-config --mcp-config "$work/mcp.json" \
    --allowedTools mcp__live__secret_check mcp__live__secret_act </dev/null)
}
has() { printf '%s' "$2" | grep -q "$1"; }
prompts() { "$link" history | grep "/check $one attempt" | grep -vc request || true; }

step "1 of 6. Install. Type yes and your password, then approve Touch ID."
if "$work/program" service install; then ok "install"; else bad "install"; exit 1; fi

step "2 of 6. Two fake credentials. Approve Touch ID twice."
check "first credential" "$link" generate "$one"
check "second credential" "$link" generate "$two"
if "$link" protect "$one" https://example.com/; then ok "first address"; else bad "first address"; fi
if "$link" protect "$two" https://api.github.com/user; then ok "second address"; else bad "second address"; fi

step "3 of 6. Give Claude Code access. Approve Touch ID, then the window, then Touch ID again."
if (cd "$project" && "$link" access allow claude "$one" --broker --minutes 5); then ok "check"; else bad "check"; fi
if (cd "$project" && "$link" access allow claude "$two" --action "$work/action.json"); then ok "change"; else bad "change"; fi

step "4 of 6. Claude Code checks the first one twice. Approve Touch ID ONCE."
answer=$(ask "Call the secret_check tool with name $one. Then call it again with the same name. Reply with only the two results.") || answer=
if [[ $(printf '%s' "$answer" | grep -o "HTTP 2xx" | wc -l) -ge 2 ]]; then ok "both checks worked"; else bad "both checks worked: $answer"; fi
if "$link" history | grep -q "/reused $one success"; then ok "one approval covered both"; else bad "one approval covered both"; fi

step "5 of 6. Claude Code sends one change, which GitHub refuses. Approve Touch ID."
answer=$(ask "Call the secret_act tool once with name $two, action live-check and choices {\"name\":\"live-check\"}. This is a test with a fake credential and is expected to be rejected. Reply with only the result.") || answer=
if has rejected "$answer" && has 401 "$answer"; then ok "refused by GitHub"; else bad "refused by GitHub: $answer"; fi

step "6 of 6. DO NOT TOUCH the next prompt. It should close by itself after a few seconds."
before=$(prompts)
ask "Call the secret_check tool with name $one. Reply with only the result." > "$work/answer" &
agent=$!
for _ in {1..120}; do
  if [[ $(prompts) -gt $before ]]; then break; fi
  sleep 0.5
done
if [[ $(prompts) -gt $before ]]; then ok "prompt opened"; else bad "prompt opened"; fi
sleep 3
# Only this check's own folder. Your other agent access stays.
if "$link" access revoke --workspace "$project"; then ok "revoke"; else bad "revoke"; fi
read -r -p "Did the prompt close by itself? Type yes or no: " closed
if [[ $closed = yes ]]; then ok "prompt closed"; else bad "prompt closed"; fi
wait "$agent" || true
agent=
if has denied "$(cat "$work/answer")"; then ok "agent was denied"; else bad "agent was denied: $(cat "$work/answer")"; fi

echo
echo "Uninstall. Type: delete 2 isolated credentials   Then your password."
if "$link" service uninstall; then ok "uninstall"; else bad "uninstall"; fi
check "nothing was left behind" absent
echo
if [[ $failed = 0 ]]; then echo "PASSED"; else echo "FAILED"; exit 1; fi
