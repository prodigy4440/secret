import Foundation
import VaultCore

/// Suggests the next word of a command. It reads names only and never prompts or logs.
struct Completion {
  let names: () throws -> [String]
  var codes: () throws -> [String] = { [] }
  var logins: () throws -> [String] = { [] }
  let profiles: () throws -> [String]
  let grants: () throws -> [String]

  /// The last word is the one being typed, and may be empty.
  func candidates(for words: [String]) -> [String] {
    guard let current = words.last else { return [] }
    var prior = Array(words.dropLast())
    let native = prior.first == "--native"
    if native { prior.removeFirst() }
    let found: [String]
    if let command = prior.first {
      found = (try? arguments(command, Array(prior.dropFirst()), current)) ?? []
    } else {
      found =
        commands.split(separator: " ").map(String.init) + (native || !hasLoginKeychain ? [] : ["--native"])
    }
    return Set(found).filter { $0.hasPrefix(current) }.sorted()
  }

  private func arguments(_ command: String, _ args: [String], _ current: String) throws -> [String] {
    let agents = Client.allCases.map(\.rawValue)
    switch (command, args.count) {
    case ("run", _), ("init", 1...): return try environment(command, args, current)
    case ("access", 0): return ["allow", "list", "revoke"]
    case ("access", 1) where args[0] == "revoke":
      return ["--all", "--agent", "--workspace"] + ((try? grants()) ?? [])
    case ("access", 2) where args == ["revoke", "--agent"]: return agents
    case ("access", 1) where args[0] == "allow": return agents
    case ("access", 2) where args[0] == "allow":
      // `--sign-in` takes the name of a login.
      return try safeNames() + ((try? Self.safe(logins())) ?? [])
    case ("access", 3...) where args[0] == "allow":
      return grantOptions(Array(args.dropFirst(3))).filter { $0 != "--minutes" || !Platform.agentsWait }
    case ("agents", 0): return ["install", "list", "verify"]
    case ("agents", 1) where args[0] == "list": return ["--json"]
    case ("agents", 1...) where args[0] == "install": return agents.filter { !args.contains($0) }
    case ("completions", 0): return ["bash", "fish", "powershell", "zsh"]
    case ("history", 0): return ["--agent"]
    case ("history", 1): return agents
    case ("import", 2): return ["--apply"]
    case ("backup", 1): return hasLoginKeychain ? ["--keychain"] : []
    case ("restore", 1...2):
      // `--login` is the old name of `--keychain`.
      return ["--apply", "--keychain"].filter {
        !args.contains($0) && !($0 == "--keychain" && (args.contains("--login") || !hasLoginKeychain))
      }
    case ("otp", 0): return ["add"] + ((try? Self.safe(codes())) ?? [])
    case ("otp", 1): return args == ["add"] ? [] : ["--copy"]
    case ("otp", 2): return args[0] == "add" ? ["--description"] : []
    case ("login", 0):
      return ["add", "delete", "edit", "list", "rename"] + ((try? Self.safe(logins())) ?? [])
    case ("login", 1):
      switch args[0] {
      case "add", "list": return []
      case "delete", "edit", "rename": return try Self.safe(logins())
      default: return ["--otp", "--password"]
      }
    case ("login", 2):
      return ["add": ["--generate"], "delete": ["--yes"], "edit": ["--start", "--username"]][args[0]] ?? []
    case ("login", 4...) where args[0] == "edit" && args[2] != "--username" && args.count % 2 == 0:
      return ["--sign-in"]
    case ("service", 0):
      return ["check", "downgrade", "enroll"] + (hasLoginKeychain ? [] : ["export"])
        + ["install", "status", "uninstall", "update"]
    case ("service", 1) where !hasLoginKeychain: return []
    case ("service", 1) where args == ["downgrade"]: return ["--cancel"]
    case ("service", 1) where args == ["update"]: return ["--no-import"]
    case ("service", 1) where args == ["enroll"]:
      return ["--passphrase", "--remove-passphrase", "--remove-touch-id", "--touch-id"]
    case ("move", _) where hasLoginKeychain:
      if args.last == "--to" { return ["keychain", "service"] }
      if args.contains("--to") { return [] }
      return try safeNames().filter { !args.contains($0) } + (args.isEmpty ? [] : ["--to"])
    case ("vault", 0): return ["default"] + (hasLoginKeychain ? ["forget-old", "import"] : [])
    case ("vault", 1) where args == ["import"] && hasLoginKeychain: return ["--apply"]
    case ("vault", 1...2) where args[0] == "default": return modes(Array(args.dropFirst()))
    case ("notices", 0): return ["--clear"]
    case ("decoy", 0): return ["add", "clear", "list"]
    case ("browser", 0) where hasLoginKeychain: return ["check", "install", "list", "pair", "remove"]
    case ("browser", 1) where args == ["install"]: return ["--user-data-dir"]
    case ("browser", 1) where args == ["pair"]: return ["--name"]
    case ("browser", 1) where args == ["remove"]: return ["--all"]
    case ("browser", 1) where args == ["check"]: return try Self.safe(logins())
    case ("browser", 2) where args[0] == "check": return ["--browser"]
    case ("validate", 0): return try profiles()
    case ("doctor", 0), ("review", 0), ("version", 0): return ["--json"]
    case ("list", 1), ("search", 1), ("exists", 1), ("validate", 1):
      return args == ["--json"] ? [] : ["--json"]
    case ("delete", 1), ("unprotect", 1): return ["--yes"]
    case ("set", 1): return ["--description"]
    case ("edit", 1): return ["--description", "--expires", "--mode", "--program"]
    case ("edit", 2) where args[1] == "--expires": return ["none"]
    case ("edit", 2) where args[1] == "--program": return ["any"]
    case ("edit", 3...) where args[1] == "--program":
      // The shell knows the paths.
      return args.last == "any" || args.last == "--only" || args.last == "--program"
        ? [] : ["--only", "--program"]
    case ("edit", 2...3) where args[1] == "--mode": return modes(Array(args.dropFirst(2)))
    case ("get", 0), ("copy", 0), ("info", 0), ("rotate", 0), ("set", 0), ("edit", 0),
      ("delete", 0), ("protect", 0), ("unprotect", 0), ("broker", 0), ("exists", 0),
      ("rename", 0), ("list", 0), ("pick", 0):
      return try safeNames()
    default: return []
    }
  }

  private func modes(_ args: [String]) -> [String] {
    args.isEmpty ? ["ask", "open", "session"] : args == ["session"] ? ["--minutes"] : []
  }

  /// `run` and `init` take KEY=NAME pairs. After `--` the shell completes the user's own command.
  private func environment(_ command: String, _ args: [String], _ current: String) throws
    -> [String]
  {
    if args.contains("--") { return [] }
    if args.last == "--env" {
      guard let equals = current.firstIndex(of: "=") else { return [] }
      return try safeNames().map { current[...equals] + $0 }
    }
    if command == "init" { return ["--env"] }
    if args.last == "--keep" {
      // Only where `run` takes it.
      guard let (clean, rest) = try? CleanRun.split(args.dropLast()), clean != nil, rest.isEmpty else {
        return []
      }
      let used = Set(args)
      return Launch.variables.filter { CleanRun.isVariable($0) && !used.contains($0) }
    }
    if args.isEmpty { return ["--clean-env", "--env"] + ((try? profiles()) ?? []) }
    if let (clean, rest) = try? CleanRun.split(args), clean != nil, rest.isEmpty {
      return ["--env", "--keep"] + ((try? profiles()) ?? [])
    }
    return args.contains("--env") ? ["--env", "--"] : ["--"]
  }

  private func grantOptions(_ used: [String]) -> [String] {
    if let last = used.last, ["--fetch", "--action", "--browser", "--minutes", "--expires"].contains(last) {
      return []
    }
    var options: Set = ["--minutes", "--expires"]
    var scopes: Set = ["--broker", "--fetch", "--action", "--otp"]
    if hasLoginKeychain { scopes.insert("--sign-in") }
    if used.contains("--sign-in") { return ["--browser", "--expires"].filter { !used.contains($0) } }
    options.formUnion(scopes)
    if !scopes.isDisjoint(with: used) { options.subtract(scopes) }
    if used.contains("--action") || used.contains("--otp") { options.remove("--minutes") }
    if used.contains("--minutes") { options.subtract(["--action", "--otp", "--sign-in"]) }
    return Array(options.subtracting(used))
  }

  /// Names go into a shell command line, so skip any that could carry shell syntax.
  private func safeNames() throws -> [String] { try Self.safe(names()) }

  static func safe(_ names: [String]) -> [String] {
    names.filter { name in
      name.utf8.allSatisfy { $0 < 128 } && (try? validate(name)) != nil
    }
  }
}

/// Reads only a small regular file, so a device or pipe in a project cannot make Tab wait.
func readProfiles(_ path: String) throws -> [String] {
  guard UserFiles.isRegular(path, upTo: 65536) else {
    throw Failure("Expected a small regular file")
  }
  return parseProfiles(try String(contentsOfFile: path, encoding: .utf8))
}

func parseProfiles(_ text: String) -> [String] {
  text.split(whereSeparator: \.isNewline).compactMap { line in
    line.prefix { $0 != "#" }.trimmingCharacters(in: .whitespaces)
      .wholeMatch(of: #/\[([a-zA-Z0-9_-]+)\]/#).map { String($0.1) }
  }
}

/// Each script asks `secret __complete` for candidates. Files are offered only where one is expected.
func completions(_ shell: String) throws -> String {
  switch shell {
  case "zsh":
    return #"""
      _secret() {
        local -a found
        local split=${words[(ie)--]}
        if (( split < CURRENT )); then
          words=("${(@)words[split + 1, -1]}")
          (( CURRENT -= split ))
          _normal
          return
        fi
        found=(${(f)"$(command secret __complete "${(@)words[2, CURRENT - 1]}" "$PREFIX" 2>/dev/null)"})
        if (( $#found )); then
          compadd -- "${found[@]}"
        elif [[ $words[CURRENT-1] == (import|backup|restore|--action|--workspace) ]]; then
          _files
        fi
      }
      compdef _secret secret
      """#
  case "bash":
    // Written for bash 3.2, which macOS includes. Newer versions split words at "=".
    return #"""
      _secret() {
        local -a typed
        local word name last split= joined= i
        for ((i = 1; i <= COMP_CWORD; i++)); do
          word=${COMP_WORDS[i]}
          last=$((${#typed[@]} - 1))
          if [[ $last -ge 0 && ( $word == =* || ( -n $joined && -n $word ) ) ]]; then
            typed[last]+=$word
          else
            typed+=("$word")
          fi
          joined=
          [[ $word == *= ]] && joined=1
        done
        COMPREPLY=()
        last=$((${#typed[@]} - 1))
        for ((i = 0; i < last; i++)); do
          if [[ ${typed[i]} == -- ]]; then
            ((i == last - 1)) && COMPREPLY=($(compgen -c -- "${typed[last]}"))
            return 0
          fi
        done
        [[ ${typed[last]} == *=* && $COMP_WORDBREAKS == *=* ]] && split=1
        while IFS= read -r name; do
          [[ -n $split ]] && name=${name#*=}
          COMPREPLY+=("$name")
        done < <(command secret __complete "${typed[@]}" 2>/dev/null)
      }
      complete -o default -F _secret secret
      """#
  case "fish":
    return #"""
      function __secret_complete
        set -l typed (commandline -opc)
        set -l current (commandline -ct)
        set -e typed[1]
        if set -l split (contains -i -- -- $typed)
          set -e typed[1..$split]
          complete -C (string join ' ' -- (string escape -- $typed) $current)
          return
        end
        set -l found (command secret __complete $typed "$current" 2>/dev/null)
        if set -q found[1]
          printf '%s\n' $found
        else if set -q typed[1]; and contains -- $typed[-1] import backup restore --action --workspace
          __fish_complete_path "$current"
        end
      end
      complete -c secret -f -a '(__secret_complete)'
      """#
  case "powershell":
    // Also for Windows PowerShell 5.1. Without a candidate, PowerShell itself offers files.
    return #"""
      Register-ArgumentCompleter -Native -CommandName secret -ScriptBlock {
        param($current, $command, $cursor)
        $typed = @($command.CommandElements | Select-Object -Skip 1 |
            Where-Object { $_.Extent.EndOffset -lt $cursor })
        $words = @($typed | ForEach-Object { $_.Extent.Text.Trim('"', "'") })
        $split = [array]::IndexOf($words, '--')
        if ($split -ge 0) {
          $start = $typed[$split].Extent.EndOffset + 1
          # Spaces at the end are not part of the command.
          $line = $command.Extent.Text.PadRight($cursor - $command.Extent.StartOffset)
          $line = $line.Substring($start - $command.Extent.StartOffset)
          return [System.Management.Automation.CommandCompletion]::CompleteInput(
            $line, $cursor - $start, $null).CompletionMatches
        }
        $words += "$current".Trim('"', "'")
        # Older versions leave out an empty word unless it has quotation marks.
        if (-not $words[-1] -and $PSNativeCommandArgumentPassing -in $null, 'Legacy') { $words[-1] = '""' }
        $secret = Get-Command secret -CommandType Application | Select-Object -First 1
        & $secret __complete @words 2>$null | ForEach-Object {
          [System.Management.Automation.CompletionResult]::new($_)
        }
      }
      """#
  default: throw Failure("Choose zsh, bash, fish or powershell")
  }
}
