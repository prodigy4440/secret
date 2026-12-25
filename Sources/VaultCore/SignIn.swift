import Foundation

/// A page with one form that this login can be filled in at.
struct SignInPage: Equatable {
  let address: String
  let target: String
  let fields: [BrowserReport.Field]
  var host: String { Sites.host(of: address) }
}

/// What was already sent to the site, and from which pages.
struct SignInProgress: Equatable {
  var fields: Set<BrowserReport.Field> = []
  private var pages: Set<Substring> = []

  init(_ fields: Set<BrowserReport.Field> = [], at address: String? = nil) {
    self.fields = fields
    if let address { pages = [Self.page(address)] }
  }
  private static func page(_ address: String) -> Substring { address.prefix { $0 != "?" && $0 != "#" } }

  mutating func add(_ page: SignInPage) {
    fields.formUnion(page.fields)
    pages.insert(Self.page(page.address))
  }
  func includes(_ address: String) -> Bool { pages.contains(Self.page(address)) }
}

/// Decides what a page means for a sign-in. The browser only says what is there.
enum SignInStep: Equatable {
  case fill(SignInPage)
  /// The site accepted the password, and wants a code.
  case code(SignInPage)
  case end(SignInResult)

  init(_ report: BrowserReport, sites: Sites, after progress: SignInProgress) {
    switch report {
    case .problem(let problem, let submitted):
      // Whatever was sent before this step, the site has not signed in anybody with it.
      self = .end(SignInResult(submitted ? .unknown : .refused, problem.text))
    case .closed: self = .end(SignInResult(.refused, BrowserReport.Problem.closed.text))
    case .page(let address, let forms, let fields, let target):
      self = Self.page(address, forms, fields, target, sites, progress)
    }
  }

  private static func page(
    _ address: String, _ forms: Int, _ fields: [BrowserReport.Field], _ target: String, _ sites: Sites,
    _ progress: SignInProgress
  ) -> SignInStep {
    let host = Sites.host(of: address), filled = progress.fields
    let hasSentPassword = filled.contains(.password)
    /// After the password was sent, nobody knows how far the site got.
    func stop(_ note: String) -> SignInStep {
      .end(SignInResult(hasSentPassword ? .unknown : .refused, note))
    }
    func isIn() -> SignInStep {
      if hasSentPassword { return .end(SignInResult(.signedIn, "Open \(host) in your own tab")) }
      guard filled.isEmpty else { return stop("\(host) opened without asking for the password") }
      return .end(
        SignInResult(
          .alreadySignedIn,
          "\(host) opened without a form to sign in with. Check in your own tab whether it is signed in, and as whom"
        ))
    }
    let asks = Set(fields)
    switch sites.place(of: address) {
    case .elsewhere: return stop("It leads to \(host), which is not one of the addresses of this login")
    case .start:
      // Such a site can ask for a mail address on any page.
      guard asks.isDisjoint(with: [.password, .code]), !hasSentPassword || !asks.contains(.newPassword) else {
        return stop("\(host) asks for a password or code, but is not one of the addresses to sign in at")
      }
      return isIn()
    case .signIn where fields.isEmpty:
      return sites.isStart(address) ? isIn() : stop("\(host) shows a page that asks for nothing known")
    // The same on a site that signs in by itself. Asked again for the username on the same page, it was refused.
    case .signIn where hasSentPassword && asks == [.username] && !progress.includes(address):
      return sites.isStart(address) ? isIn() : stop("\(host) asks for a username again")
    case .signIn: break
    }
    // The page that asks for the password can still show the username.
    let asksAgain =
      hasSentPassword
      ? !asks.isDisjoint(with: filled.union([.username])) : asks == [.username] && filled == [.username]
    if asksAgain && !asks.contains(.newPassword) {
      return .end(SignInResult(.rejected, "\(host) did not accept what was filled in"))
    }
    guard forms == 1, asks.count == fields.count, !asks.contains(.newPassword) else {
      return stop("\(host) has no single form to sign in with")
    }
    guard sites.allowsSignIn(at: target) else {
      return stop("The form at \(host) sends to a place that is not one of the addresses of this login")
    }
    let page = SignInPage(address: address, target: target, fields: fields)
    guard asks.contains(.code) else { return .fill(page) }
    guard asks == [.code], hasSentPassword else {
      return stop("\(host) asks for a code at a point where that is not supported")
    }
    return .code(page)
  }
}

extension BrowserReport.Problem {
  var text: String {
    switch self {
    case .access:
      return "The extension may not see these sites yet. Click its icon in that browser, allow them, and try "
        + "again"
    case .debugger:
      return
        "Another program, such as the one an agent controls the browser with, was connected to the new tab"
    case .changed: return "The page changed before anything was sent"
    case .unsafe: return "The form would have made the password part of an address"
    case .invalid: return "The form does not take this username, password or code, so nothing was sent"
    case .closed: return "The tab was closed"
    case .slow: return "The page did not finish loading"
    case .failed: return "The browser could not open the page"
    case .late: return "The browser did not answer in time"
    case .disconnected: return "The browser disconnected"
    case .removed: return "The browser was removed"
    case .revoked: return "The access was revoked"
    }
  }
  var isDenied: Bool { [.access, .debugger, .changed, .unsafe, .removed, .revoked].contains(self) }
}
