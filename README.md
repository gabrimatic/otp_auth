# otp_auth

[![pub package](https://img.shields.io/pub/v/otp_auth.svg)](https://pub.dev/packages/otp_auth)
[![CI](https://github.com/gabrimatic/otp_auth/actions/workflows/ci.yml/badge.svg)](https://github.com/gabrimatic/otp_auth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/gabrimatic/otp_auth/blob/master/LICENSE)

**Authenticator codes in pure Dart: add two-factor login to your server, or build your own authenticator app.**

It covers TOTP (RFC 6238), HOTP (RFC 4226), and the `otpauth://` URIs in QR codes. It works with Google Authenticator, 1Password, Authy, and other apps that follow these standards.

<p align="center">
  <img src="https://github.com/gabrimatic/otp_auth/raw/master/assets/hero.png" width="860" alt="A QR code for an account, the six-digit code with 22 seconds left, and the same code accepted with spaces, a hyphen, and Persian and Arabic digits">
</p>

[Server login](#two-factor-login-on-a-server) · [Authenticator app](#authenticator-app) · [Counter-based codes](#counter-based-codes-hotp) · [Options](#options) · [Security](#security)

## Quick start

Requirements: **Dart >= 3.4**.

```sh
dart pub add otp_auth
```

```dart
import 'package:otp_auth/otp_auth.dart';

final totp = TOTP(secret: 'JBSWY3DPEHPK3PXP');

totp.now();             // '492039'
totp.verify('492 039'); // true
```

`verify()` accepts the same code again until it expires. For a login, use `matchingStep()` as shown below.

## Two-factor login on a server

### 1. Create a secret

```dart
final secret = TOTP.generateSecret();
final uri = OTPUri(
  type: 'totp',
  secret: secret,
  issuer: 'My App',
  account: 'sara@example.com',
).toString();
```

Show `uri` as a QR code, and `secret` as text for people who cannot scan it. Store the secret encrypted, because you need the original to check codes.

Two-factor login stays off until step 2. If the account already uses it, ask for a current code before you create a new secret, and keep the old one until step 2 succeeds.

### 2. Confirm the app

Ask for a first code, so nobody locks themselves out with a QR code they never scanned:

```dart
final step = TOTP(secret: secret).matchingStep(code);
```

If `step` is not null, turn two-factor login on and save `step` as the last used step.

### 3. Check a login

Count the attempt before you look at the code, so many requests at once cannot get around the limit:

```sql
UPDATE users SET failures = failures + 1
WHERE id = :id AND failures < 5
```

If this changed no row, stop here. Otherwise check the code:

```dart
final step = TOTP(secret: secret).matchingStep(code, after: lastStep);
if (step == null) return false; // wrong, expired, or already used
```

Then save the step, but only if the stored one is older. Two requests with the same code can arrive at the same moment, and this lets only one of them in:

```sql
UPDATE users SET last_step = :step, failures = 0
WHERE id = :id AND (last_step IS NULL OR last_step < :step)
```

The login is valid when this changed one row. For someone who is locked out, reset `failures` after a while or after a check by email.

### 4. Plan for a lost phone

Give out a few backup codes in step 2. Make them long and random, and store only their hashes. They count toward the same limit, and a used one is deleted in one update that has to change one row, like the step above.

Decide how support resets two-factor login before the first person asks.

## Authenticator app

Read the QR code, then show the code and its countdown:

```dart
final uri = OTPUri.parse(scannedText);
final totp = uri.toTOTP();
final now = DateTime.now();

print(uri.issuer);                   // My App
print(uri.account);                  // sara@example.com
print(TOTP.format(totp.at(now)));    // 492 039
print(totp.remainingAt(now));        // 22, for the countdown
print(totp.expiresAt(now));          // when to show the next code
```

`parse()` throws a `FormatException` for a value it cannot use, such as an unknown algorithm or `digits=eight`. A guess there would show wrong codes without any error. The message never repeats the input, so you can log it.

`OTPUri.toString()` and `OTPUri.secret` do contain the secret.

## Counter-based codes (HOTP)

A hardware token counts its button presses. Pass the next counter you expect, and look a few ahead for presses that never reached you:

```dart
final hotp = HOTP(secret: secret);
final counter = hotp.matchingCounter(code, nextCounter, lookAhead: 5);

if (counter != null) nextCounter = counter + 1; // save it like the step in 3
```

## Options

| Option | Default | What it does |
| --- | --- | --- |
| `secret` | required | The shared secret in Base32. For raw bytes, use `TOTP.fromBytes` or `HOTP.fromBytes`. |
| `digits` | `6` | Length of the code, up to 8. RFC 4226 asks for at least 6. |
| `algorithm` | `OTPAlgorithm.sha1` | `sha1`, `sha256`, or `sha512`. |
| `period` | `30` | Seconds per code, `TOTP` only. |
| `window` | `1` | How many codes before and after the current one `verify()` and `matchingStep()` accept, for phones with a wrong clock. |

Keep `digits`, `algorithm`, and `period` at their defaults unless you control the authenticator app. Some apps ignore them in the QR code and show wrong codes.

Codes are read the way people type them: `492039`, `492 039`, `492-039`, `۴۹۲۰۳۹`, and `٤٩٢٠٣٩` are the same code.

## Security

- **Limit the attempts.** A 6-digit code has a million values. Count per account and not per session (RFC 4226, section 7.3), as in step 3.
- **Keep the window small.** Every extra step is one more code that a guess can hit.
- **Protect the secret.** Store it encrypted, never log it, and treat the QR code like a password. An empty secret throws an `ArgumentError`.
- **Compare steps, not text.** If you keep a list of used codes, store the step. The same code can be typed in many ways.

The codes match the test vectors of RFC 4226 and RFC 6238 on the Dart VM, in JavaScript, and in WebAssembly. To report a vulnerability: [security policy](https://github.com/gabrimatic/otp_auth/security/policy).

## Links

[Example](https://github.com/gabrimatic/otp_auth/tree/master/example) · [API reference](https://pub.dev/documentation/otp_auth/latest/) · [Changelog](https://pub.dev/packages/otp_auth/changelog) · [Issues](https://github.com/gabrimatic/otp_auth/issues)

Created by [Soroush Yousefpour](https://gabrimatic.info)

<a href="https://www.buymeacoffee.com/gabrimatic"><img src="https://cdn.buymeacoffee.com/buttons/default-orange.png" alt="Buy me a coffee" width="170" height="39"></a>
