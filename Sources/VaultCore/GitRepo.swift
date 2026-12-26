import Foundation

/// The device+inode+path identity of a git repository's common directory. A grant may opt in to
/// covering a whole repository; this is captured then, and recomputed (both link directions verified
/// by inode) when the grant is used, so a forged `.git` cannot borrow another repository's scope.
package struct RepoScope: Codable, Hashable {
  package let path: String
  package let device: Int64
  package let inode: UInt64

  package init(path: String, device: Int64, inode: UInt64) {
    self.path = path
    self.device = device
    self.inode = inode
  }
}

/// The few file operations `GitRepo` needs, kept behind a seam so the link logic is testable in memory.
package protocol FileReading {
  /// Device, inode, and whether it is a directory; nil if the path does not exist.
  func node(_ path: String) -> (device: Int64, inode: UInt64, isDirectory: Bool)?
  /// The contents of a small regular file, or nil if it is not a readable regular file.
  func readFile(_ path: String) -> String?
}

package enum GitRepo {
  /// The common directory of the git repository `workspace` sits in, or nil when there is none or the
  /// worktree link does not check out in both directions by inode. A plain checkout returns its own
  /// `.git`; every linked worktree of one repository returns that repository's shared common dir, so
  /// grants scoped to it match across sibling worktrees.
  package static func commonDir(for workspace: Workspace, files: FileReading) -> RepoScope? {
    let dotGit = join(workspace.path, ".git")
    guard let gitId = files.node(dotGit) else { return nil }
    // A plain checkout: .git is a directory and is itself the common dir.
    if gitId.isDirectory {
      return RepoScope(path: dotGit, device: gitId.device, inode: gitId.inode)
    }
    // A linked worktree: .git is a file "gitdir: <common>/worktrees/<name>".
    guard let text = files.readFile(dotGit), let pointer = gitdirPointer(text) else { return nil }
    let worktreeDir = resolve(pointer, from: parent(dotGit))
    guard files.node(worktreeDir) != nil else { return nil }
    // Both directions: <worktreeDir>/gitdir must point back to this very .git file, by inode.
    guard let back = files.readFile(join(worktreeDir, "gitdir")) else { return nil }
    let backPath = resolve(back.trimmingCharacters(in: .whitespacesAndNewlines), from: worktreeDir)
    guard let backId = files.node(backPath), backId.device == gitId.device, backId.inode == gitId.inode
    else { return nil }
    // The common dir is the parent of "worktrees/<name>".
    let common = parent(parent(worktreeDir))
    guard let commonId = files.node(common) else { return nil }
    return RepoScope(path: common, device: commonId.device, inode: commonId.inode)
  }

  static func gitdirPointer(_ text: String) -> String? {
    let line = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard line.hasPrefix("gitdir:") else { return nil }
    let path = line.dropFirst("gitdir:".count).trimmingCharacters(in: .whitespaces)
    return path.isEmpty ? nil : String(path)
  }

  // MARK: Lexical paths. Inode checks via `stat` do the real verification; these only build the paths.

  private static func join(_ dir: String, _ name: String) -> String {
    dir.hasSuffix("/") ? dir + name : dir + "/" + name
  }
  private static func parent(_ path: String) -> String {
    guard let slash = path.lastIndex(of: "/"), slash != path.startIndex else { return "/" }
    return String(path[path.startIndex..<slash])
  }
  private static func resolve(_ path: String, from base: String) -> String {
    normalize(path.hasPrefix("/") ? path : join(base, path))
  }
  private static func normalize(_ path: String) -> String {
    var parts: [Substring] = []
    for part in path.split(separator: "/", omittingEmptySubsequences: true) {
      if part == "." { continue }
      if part == ".." {
        if !parts.isEmpty { parts.removeLast() }
        continue
      }
      parts.append(part)
    }
    return "/" + parts.joined(separator: "/")
  }
}
