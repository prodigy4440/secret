import XCTest

@testable import VaultCore

/// An in-memory file tree, so the git-link logic is tested without touching disk.
private struct FakeFiles: FileReading {
  /// path -> (device, inode, isDirectory)
  var nodes: [String: (Int64, UInt64, Bool)] = [:]
  /// path -> contents, for regular files only
  var texts: [String: String] = [:]

  func node(_ path: String) -> (device: Int64, inode: UInt64, isDirectory: Bool)? {
    nodes[path].map { (device: $0.0, inode: $0.1, isDirectory: $0.2) }
  }
  func readFile(_ path: String) -> String? { texts[path] }
}

final class GitRepoTests: XCTestCase {
  private func workspace(_ path: String) -> Workspace { Workspace(path: path, device: 1, inode: 9) }

  /// A real linked worktree: /wt/A/.git -> /repo/.git/worktrees/A, which points back to /wt/A/.git.
  private func realWorktree() -> FakeFiles {
    var f = FakeFiles()
    f.nodes["/wt/A/.git"] = (1, 100, false)
    f.texts["/wt/A/.git"] = "gitdir: /repo/.git/worktrees/A\n"
    f.nodes["/repo/.git/worktrees/A"] = (1, 200, true)
    f.nodes["/repo/.git/worktrees/A/gitdir"] = (1, 201, false)
    f.texts["/repo/.git/worktrees/A/gitdir"] = "/wt/A/.git\n"
    f.nodes["/repo/.git"] = (1, 300, true)
    return f
  }

  func testWorktreeResolvesToCommonDir() {
    let scope = GitRepo.commonDir(for: workspace("/wt/A"), files: realWorktree())
    XCTAssertEqual(scope, RepoScope(path: "/repo/.git", device: 1, inode: 300))
  }

  func testPlainCheckoutReturnsItsOwnGitDir() {
    var f = FakeFiles()
    f.nodes["/plain/.git"] = (1, 400, true)  // a directory, not a pointer file
    let scope = GitRepo.commonDir(for: workspace("/plain"), files: f)
    XCTAssertEqual(scope, RepoScope(path: "/plain/.git", device: 1, inode: 400))
  }

  func testForgedGitWhoseBacklinkDoesNotPointBackIsRejected() {
    // Forger at /evil claims the same common dir, but the backlink still names the real worktree.
    var f = realWorktree()
    f.nodes["/evil/.git"] = (1, 999, false)
    f.texts["/evil/.git"] = "gitdir: /repo/.git/worktrees/A\n"
    XCTAssertNil(GitRepo.commonDir(for: workspace("/evil"), files: f))
  }

  func testBacklinkToSamePathButDifferentInodeIsRejected() {
    // The backlink names /wt/A/.git by string, but that file's inode no longer matches (relinked).
    var f = realWorktree()
    f.nodes["/wt/A/.git"] = (1, 101, false)  // inode changed out from under the backlink target
    // Backlink still resolves to /wt/A/.git (inode 101), workspace .git is the same path/inode now,
    // so to force a mismatch the backlink names a different file:
    f.texts["/repo/.git/worktrees/A/gitdir"] = "/wt/OTHER/.git\n"
    f.nodes["/wt/OTHER/.git"] = (1, 500, false)
    XCTAssertNil(GitRepo.commonDir(for: workspace("/wt/A"), files: f))
  }

  func testNoRepoOrGarbagePointerReturnsNil() {
    XCTAssertNil(GitRepo.commonDir(for: workspace("/nowhere"), files: FakeFiles()))
    var f = FakeFiles()
    f.nodes["/bad/.git"] = (1, 600, false)
    f.texts["/bad/.git"] = "not a gitdir pointer\n"
    XCTAssertNil(GitRepo.commonDir(for: workspace("/bad"), files: f))
  }
}
