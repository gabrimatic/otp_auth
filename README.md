# otp_auth

A Dart package for generating and verifying HOTP and TOTP one-time passwords using RFC 4226 and RFC 6238.

[![pub package](https://img.shields.io/pub/v/otp_auth.svg)](https://pub.dev/packages/otp_auth) [![likes](https://img.shields.io/pub/likes/otp_auth)](https://pub.dev/packages/otp_auth/score) [![downloads](https://img.shields.io/pub/dm/otp_auth)](https://pub.dev/packages/otp_auth/score) [![pub points](https://img.shields.io/pub/points/otp_auth)](https://pub.dev/packages/otp_auth/score) [![CI](https://github.com/gabrimatic/otp_auth/actions/workflows/ci.yml/badge.svg)](https://github.com/gabrimatic/otp_auth/actions/workflows/ci.yml)

## Quick start

```yaml
dependencies:
  otp_auth: ^1.1.0
```

```dart
import 'package:otp_auth/otp_auth.dart';

final totp = TOTP(secret: 'JBSWY3DPEHPK3PXP');
print(totp.now());              // e.g. '492039'
print(TOTP.format(totp.now())); // e.g. '492 039'
print(totp.remaining);          // seconds until expiry
print(totp.verify('492 039'));  // true for the current step, or one step either side
```

## API

| Class | Description |
|---|---|
| `TOTP` | Time-based one-time password (RFC 6238). `now()`, `at(DateTime)`, `verify()`, `matchingStep()`, `remaining`, `remainingAt(DateTime)`, `format()`, `generateSecret()`. |
| `HOTP` | Counter-based one-time password (RFC 4226). `at(int)`, `verify()`, `matchingCounter()`, `generateSecret()`. |
| `OTPUri` | Parses and builds `otpauth://` URIs. `parse()`, `toString()`, `extractSecret()`, `toTOTP()`, `toHOTP()`. |
| `Base32` | RFC 4648 Base32 codec. `encode()`, `decode()`. |
| `OTPAlgorithm` | `sha1`, `sha256`, `sha512`. |

## Add two-factor login to your server

Create a secret for the user and show the URI as a QR code:

```dart
final secret = TOTP.generateSecret(); // 160 random bits
final uri = OTPUri(
  type: 'totp',
  secret: secret,
  issuer: 'My App',
  account: 'user@example.com',
).toString();
```

Check a code, and make sure it works only once:

```dart
final step = TOTP(secret: secret).matchingStep(code, after: user.lastStep);
if (step == null) return false; // wrong, expired or already used

user.lastStep = step; // save it in the same transaction, before you let the user in
return true;
```

Codes are accepted the way people type them: `492039`, `492 039`, `492-039`, and `۴۹۲۰۳۹` or `٤٩٢٠٣٩` from a Persian or Arabic keyboard.

Keep the default algorithm, digits and period unless you control the authenticator app. Some apps ignore these settings in the QR code and would show wrong codes.

## Parameters

### TOTP

| Parameter | Type | Default | Description |
|---|---|---|---|
| `secret` | `String` | required | Base32-encoded shared secret |
| `digits` | `int` | `6` | Number of digits in the output code |
| `algorithm` | `OTPAlgorithm` | `sha1` | Hash algorithm |
| `period` | `int` | `30` | Time step in seconds |

### HOTP

| Parameter | Type | Default | Description |
|---|---|---|---|
| `secret` | `String` | required | Base32-encoded shared secret |
| `digits` | `int` | `6` | Number of digits in the output code |
| `algorithm` | `OTPAlgorithm` | `sha1` | Hash algorithm |

`digits` can be 1 to 8. Both `TOTP` and `HOTP` accept raw bytes via `.fromBytes(secret: Uint8List)`.

## URI parsing

```dart
final uri = OTPUri.parse(
  'otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
);
print(uri.issuer);  // 'GitHub'
print(uri.account); // 'user@example.com'

final totp = uri.toTOTP();
print(totp.now());

// Extract just the secret from any otpauth:// URI
final secret = OTPUri.extractSecret('otpauth://totp/me?secret=JBSWY3DPEHPK3PXP');
```

`parse()` throws a `FormatException` when a value cannot be used, for example an unknown algorithm or `digits=eight`. Guessing a default there would show wrong codes without any error. Missing or empty parameters get the defaults of the format, and an HOTP URI without a counter starts at 0.

The message never contains the secret, so it is safe to log. `toString()` builds the URI and does contain it.

## Security notes

- **Replay protection.** A TOTP code stays valid for its whole window, and `verify()` accepts it every time. On a server, use `matchingStep()` with `after` as shown above. If you keep a list of used codes instead, store the step and not the text, because `492039` and `492 039` are the same code.
- **HOTP counters.** Pass the next expected counter to `matchingCounter()` and store the returned counter plus 1. `lookAhead` finds a token that got ahead of the server. Unlike `verify()` with a `window`, it never accepts a counter from the past.
- **Validation window.** `TOTP.verify` and `matchingStep` accept the previous, current and next time step by default (`window: 1`). Pass `window: 0` for strict checking. Every extra step is one more code that a guess can hit.
- **Rate limits.** A 6-digit code has only a million values. Limit the attempts per account, as RFC 4226 section 7.3 asks for.
- **Secrets.** `generateSecret()` uses the secure random source of the platform and the key length for the algorithm. Keep secrets server-side and never log them. An `otpauth://` URI embeds the secret, so treat the URI and any QR code made from it as a secret too. An empty secret throws an `ArgumentError`.

## RFC compliance

| Standard | Title |
|---|---|
| [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226) | HOTP: An HMAC-Based One-Time Password Algorithm |
| [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) | TOTP: Time-Based One-Time Password Algorithm |
| [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) | Base16, Base32, and Base64 Data Encodings |
| [Key URI format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format) | `otpauth://` URIs, as used by Google Authenticator |

Validated against official test vectors from RFC 4226 Appendix D and RFC 6238 Appendix B.

## Requirements

Dart SDK 3.4 or later.

## Author

[Soroush Yousefpour](https://gabrimatic.info)

<a href="https://www.buymeacoffee.com/gabrimatic" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" width="200"></a>
