import Foundation
import Prompt

let usage = """
secret set NAME                 Save or replace using hidden input
secret list [PREFIX]            List names
secret search TEXT              Find names
secret get NAME                 Print the value
secret delete NAME --yes        Remove an entry
secret run --env KEY=NAME [--env KEY=NAME ...] -- COMMAND [ARGS...]
secret run PROFILE -- COMMAND [ARGS...]    Read .secret.toml here
"""

func validate(_ name: String) throws {
    guard name.wholeMatch(of: #/[a-zA-Z0-9_][a-zA-Z0-9_.-]*(/[a-zA-Z0-9_][a-zA-Z0-9_.-]*)*/#) != nil
    else { throw Failure("Expected a slash-separated name, e.g. github/token") }
}

func mappings(_ options: [String], config: () throws -> String) throws -> [String:String] {
    var result = [String:String]()
    func add(_ key: String, _ name: String) throws {
        try validate(name)
        guard key.wholeMatch(of: #/[A-Za-z_][A-Za-z_0-9]*/#) != nil, result[key] == nil
        else { throw Failure("Invalid or duplicate variable") }
        result[key] = name
    }
    if options.count == 1 {
        var current = ""
        var seen = Set<String>()
        for line in try config().components(separatedBy: .newlines) {
            let s = line.prefix { $0 != "#" }.trimmingCharacters(in: .whitespaces)
            if s.isEmpty { continue }
            if let m = s.wholeMatch(of: #/\[([\w-]+)\]/#) {
                current = String(m.1)
                guard seen.insert(current).inserted else { throw Failure("Duplicate profile") }
            } else if let m = s.wholeMatch(of: #/(\w+)\s*=\s*"([^"]+)"/#), !current.isEmpty {
                if current == options[0] { try add(String(m.1), String(m.2)) }
            } else { throw Failure("Invalid .secret.toml entry") }
        }
    } else {
        for i in stride(from: 0, to: options.count, by: 2) {
            guard options[i] == "--env", i+1 < options.count,
                  let m = options[i+1].wholeMatch(of: #/([^=]+)=(.+)/#)
            else { throw Failure(usage) }
            try add(String(m.1), String(m.2))
        }
    }
    guard !result.isEmpty else { throw Failure("Missing or empty profile") }
    return result
}

func launch(_ args: [String], store: Store) throws -> Never {
    guard let split = args.firstIndex(of: "--"), split+1 < args.count else { throw Failure(usage) }
    let refs = try mappings(Array(args[..<split])) {
        try String(contentsOfFile: ".secret.toml", encoding: .utf8)
    }
    let command = args[(split+1)...].map { strdup($0) } + [nil]
    for (key, name) in refs {
        let value = try store.read(name)
        guard setenv(key, value, 1) == 0 else { throw Failure("Cannot set environment") }
    }
    execvp(command[0]!, command)
    throw Failure("Cannot execute command")
}

@main
struct CLI {
    static func main() {
        do { try run(Array(CommandLine.arguments.dropFirst())) }
        catch {
            FileHandle.standardError.write(Data("secret: \(error)\n".utf8))
            exit(1)
        }
    }

    static func run(_ args: [String]) throws {
        let store = Store()
        let name = args.dropFirst().first ?? ""
        switch (args.first ?? "--help", args.count) {
        case ("--help", _), ("help", _), ("-h", _): print(usage)
        case ("run", _): try launch(Array(args.dropFirst()), store: store)
        case ("list", 1...2), ("search", 2):
            for entry in try store.names() {
                if args[0] == "list" ? entry.hasPrefix(name) : entry.localizedCaseInsensitiveContains(name) {
                    print(entry)
                }
            }
        case ("set", 2):
            try validate(name)
            var buffer = [CChar](repeating: 0, count: 8194)
            let size = buffer.count
            guard readpassphrase("Enter secret: ", &buffer, size, RPP_REQUIRE_TTY) != nil,
                  let value = String(validatingUTF8: buffer), (1...8192).contains(value.utf8.count)
            else { throw Failure("Use an interactive terminal and 1–8192 bytes of UTF-8 text") }
            try store.save(name, value)
            print("Saved \(name)")
        case ("get", 2): try validate(name); print(try store.read(name))
        case ("delete", 3) where args.last == "--yes":
            try validate(name)
            try store.delete(name)
        default: throw Failure(usage)
        }
    }
}
