## 1.2.0

New:

* `TOTP.stepAt` gives the number of a time step, to see how far the clock of a phone is off or how late a code arrived.
* `TOTP.expiresAt` gives the exact moment a code ends, to refresh an authenticator screen on time.

Changed:

* The `window` parameter of `HOTP.verify` is deprecated, because it also accepts counters that were already used. Use `matchingCounter` with `lookAhead`.

Fixed:

* `OTPUri` with a colon in the issuer built a QR code that apps split at the wrong place. The issuer is now only written as a parameter in that case.
* `OTPUri.parse` lost the plus of issuers such as `Disney+`.
* Errors of `OTPUri.parse` could contain a secret when the text had several URIs. They only name the parameter now, and text with several lines is refused.
* `OTPUri.parse` refuses a `period` of more than a year.
* `verify` and `Base32.decode` skip the Arabic letter mark, as they do with other invisible characters.
* The error for a secret that is too short said that it is empty.

Docs:

* The README is now a complete guide to two-factor login, from the first QR code to a lost phone. The earlier example did not stop two requests with the same code at the same moment. If you built on it, use the conditional update from step 3. It also works for accounts without a saved step.

## 1.1.0

Changes you may notice:

* `verify` accepts codes the way people type them: with spaces or hyphens, and in Persian, Arabic or full-width digits. Before, it rejected the output of `TOTP.format`. If you keep a list of used codes, store the step or counter and not the text.
* `OTPUri.parse` throws a `FormatException` for values it cannot use, where it fell back to a default before and produced wrong codes: an unknown algorithm, `digits=eight`, `period=abc`, a parameter given twice with different values, a secret that is not Base32, and links for Steam codes.
* `OTPUri` checks its values when you create it. `OTPUri.secret` is now in upper case without spaces and padding, and `counter` is 0 instead of null for an HOTP URI without one. An empty issuer or account is null.
* An empty secret throws an `ArgumentError`. Codes made from it could be computed by anyone.
* `Base32.decode` rejects data after the padding. It decoded to wrong bytes before.
* A negative `window` throws a `RangeError`. Before, it rejected every code.

New:

* `TOTP.generateSecret` and `HOTP.generateSecret` create a secure random secret with the right length for the algorithm.
* `TOTP.matchingStep` returns which time step matched. With `after`, it rejects a code that was already used.
* `HOTP.matchingCounter` returns which counter matched. It only looks ahead, so it never accepts a used counter.
* `TOTP.remainingAt` gives the countdown for a given time.
* `OTPAlgorithm.keyLength` is the recommended secret length.
* `OTPUri` objects can be compared with `==`.

Fixed:

* `OTPUri.parse` read `SHA-256`, `HmacSHA256` and similar spellings as SHA-1, and ignored parameter names in upper case such as `Digits`.
* Error messages of `OTPUri.parse` could contain the whole secret, and those of `Base32.decode` one character of it.
* `OTPUri.parse` split an issuer that contains a colon, kept a trailing slash in the account, and let an empty `issuer` parameter hide the issuer in the label.
* `verify` with a `window` failed next to the largest possible counter.
* TOTP rounded times before 1970 to the wrong step, and a very large `period` threw an `IntegerDivisionByZeroException`.
* `Base32.decode` is about 7 times faster.

## 1.0.3

* fix: HOTP/TOTP generation and verification threw on web because of ByteData.setInt64.
  The counter is now written as two 32-bit halves, giving the same bytes on the VM.
  On the web, counters outside -(2^53 - 1) to 2^53 - 1 throw a `RangeError`.

## 1.0.2

* Declare the real minimum Dart SDK (3.4, required by `crypto` 3.0.7).
* Update dev dependencies to `lints` 6 and `test` 1.33.
* Tidy the example's lint suppressions.

## 1.0.1

* Fix constant-time comparison to use max length of both strings.
* Fix URI label encoding to use literal colon per Google Authenticator spec.
* Add constructor validation for `OTPUri` type, `HOTP`/`TOTP` digits range, and `TOTP` period.
* Clamp `HOTP.verify` window to avoid negative counter values.

## 1.0.0

* HOTP generation and verification (RFC 4226).
* TOTP generation and verification (RFC 6238).
* SHA-1, SHA-256, SHA-512 algorithm support.
* Base32 encoding and decoding (RFC 4648).
* `otpauth://` URI parsing and building.
* Constant-time code comparison.
