// The part for this system. All of them offer the same names, so the other files here need no imports or
// conditions of their own. VaultUnix comes with it.
#if os(macOS)
  @_exported import VaultMac
#elseif os(Linux)
  @_exported import VaultLinux
#elseif os(Windows)
  // Has its own parts in place of VaultUnix.
  @_exported import VaultWindows
#endif

/// For `doctor`: why this account is a bad place for credentials.
var accountWarning: String? {
  #if os(Windows)
    AdministratorWarning.forThisAccount()
  #else
    nil
  #endif
}

/// Whether credentials can be copied to a keyring that the desktop has.
let hasDesktopKeyring: Bool = {
  #if os(Linux)
    true
  #else
    false
  #endif
}()
