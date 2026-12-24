import VaultCore

/// `secret service ...`. Installing, setting up and removing the service come with its installer.
package enum ServiceCommand {
  package static func run(
    _ args: [String], setUpVault: @escaping () throws -> Void, offerImport: @escaping () throws -> Void,
    // Into this backup file, or without one into a keyring of the desktop, which Windows does not have.
    takeAlong: @escaping (String?) throws -> Void
  ) throws {
    guard args != ["export"] else { return try takeAlong(nil) }
    throw Failure("secret service \(args.first ?? "") isn't available on Windows yet")
  }
}
