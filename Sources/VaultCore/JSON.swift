import Foundation

/// JSON's `true` and `1` are both numbers to Foundation, and `1 is Bool` holds on every system. An
/// agent must not pass one for the other, so tell them apart by the two fixed boolean objects.
func isBoolean(_ number: NSNumber) -> Bool {
  number === NSNumber(value: true) || number === NSNumber(value: false)
}

/// Whether the number was written with a fraction or an exponent, such as 1.0.
func isFraction(_ number: NSNumber) -> Bool {
  ["d", "f"].contains(String(cString: number.objCType))
}
