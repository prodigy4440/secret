// The part for this system. All of them offer the same names, so the other files here need no imports or
// conditions of their own. VaultUnix comes with it.
#if os(macOS)
  @_exported import VaultMac
#elseif os(Linux)
  @_exported import VaultLinux
#endif
