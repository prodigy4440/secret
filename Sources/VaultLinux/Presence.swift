import Foundation
import VaultCore

/// Whether a user is at the computer, as the login service of systemd (logind) knows it.
enum Presence {
  /// What logind says about one session.
  struct Session: Equatable {
    var type = "wayland"
    var state = "active"
    var isRemote = false
    var desktop = ""
    var isLocked = false
  }

  /// The names that GNOME and KDE give their sessions, also in Ubuntu. Both tell logind when they lock the
  /// screen. Others may not, so for them "not locked" says nothing.
  private static let desktops: Set = [
    "gnome", "gnome-wayland", "gnome-xorg", "gnome-classic", "gnome-classic-wayland", "gnome-classic-xorg",
    "ubuntu", "ubuntu-wayland", "ubuntu-xorg", "kde", "plasma", "plasmawayland", "plasmax11",
  ]

  /// Nil if nobody can tell. Any program of the user can report a locked or an unlocked screen, so "locked"
  /// always counts, and "not locked" only means that nothing has to end.
  static func isPresent(_ sessions: [Session]) -> Bool? {
    if sessions.contains(where: \.isLocked) { return false }
    // Another user is in front, or this one has logged out.
    let active = sessions.filter { $0.state == "active" }
    if active.isEmpty { return false }
    let isKnown = active.contains {
      !$0.isRemote && ["wayland", "x11"].contains($0.type) && desktops.contains($0.desktop.lowercased())
    }
    return isKnown ? true : nil
  }

  private static let login = "org.freedesktop.login1"

  static func sessions(of uid: UserID, _ bus: SystemBus) throws -> [Session] {
    var bus = bus
    let owner = try bus.owner(of: login)
    let all = try bus.call(
      owner, "/org/freedesktop/login1", login + ".Manager", "ListSessions", [], "a(susso)")
    guard case .list(let items) = all else { throw SystemBus.Unexpected() }
    return try items.filter { $0[1].number == uid }.compactMap { item in
      func text(_ name: String) throws -> String {
        guard let text = try get(name).text else { throw SystemBus.Unexpected() }
        return text
      }
      func bool(_ name: String) throws -> Bool {
        guard let bool = try get(name).bool else { throw SystemBus.Unexpected() }
        return bool
      }
      func get(_ name: String) throws -> SystemBus.Value {
        try bus.property(name, of: item[4].text ?? "", login + ".Session", at: owner)
      }
      // Not the screen where users log in, and not what runs in the background.
      guard try text("Class").hasPrefix("user") else { return nil }
      return Session(
        type: try text("Type"), state: try text("State"), isRemote: try bool("Remote"),
        desktop: try text("Desktop"), isLocked: try bool("LockedHint"))
    }
  }
}
