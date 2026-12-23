import 'dart:math';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import 'package:otp_auth/src/algorithm.dart';
import 'package:otp_auth/src/base32.dart';
import 'package:otp_auth/src/input.dart';

/// HMAC-based One-Time Password (RFC 4226).
class HOTP {
  final Hmac _hmac;

  /// Number of digits in the generated code, 1 to 8.
  ///
  /// RFC 4226 asks for at least 6. Shorter codes are easy to guess.
  final int digits;

  /// Hash algorithm used.
  final OTPAlgorithm algorithm;

  /// Creates an HOTP instance from a Base32-encoded [secret].
  ///
  /// Throws a [FormatException] when [secret] is not Base32, and an
  /// [ArgumentError] when it is empty.
  HOTP({
    required String secret,
    int digits = 6,
    OTPAlgorithm algorithm = OTPAlgorithm.sha1,
  }) : this.fromBytes(
          secret: Base32.decode(secret),
          digits: digits,
          algorithm: algorithm,
        );

  /// Creates an HOTP instance from raw [secret] bytes.
  ///
  /// Throws an [ArgumentError] when [secret] is empty.
  HOTP.fromBytes({
    required Uint8List secret,
    this.digits = 6,
    this.algorithm = OTPAlgorithm.sha1,
  }) : _hmac = Hmac(algorithm.hash, secret) {
    // Codes made from an empty secret can be computed by anyone.
    if (secret.isEmpty) {
      throw ArgumentError('Is empty or too short', 'secret');
    }
    RangeError.checkValueInInterval(digits, 1, 8, 'digits');
  }

  /// Generates a new random secret, Base32-encoded.
  ///
  /// Uses the secure random source of the platform and the key length that
  /// belongs to [algorithm], see [OTPAlgorithm.keyLength].
  static String generateSecret({OTPAlgorithm algorithm = OTPAlgorithm.sha1}) {
    final random = Random.secure();
    final bytes = Uint8List(algorithm.keyLength);
    for (var i = 0; i < bytes.length; i++) {
      bytes[i] = random.nextInt(256);
    }
    return Base32.encode(bytes);
  }

  /// Generates the OTP for the given [counter].
  ///
  /// The counter is encoded as an 8-byte big-endian value (RFC 4226).
  /// Compiled to JavaScript, integers are only exact up to 2^53 - 1, so a
  /// [counter] outside -(2^53 - 1) to 2^53 - 1 throws a [RangeError] there. The
  /// VM and WebAssembly take every integer.
  String at(int counter) {
    _checkCounter(counter);
    // Two 32-bit halves instead of setInt64, which JavaScript does not have.
    // Division and modulo, not shifts: bitwise operators truncate to 32 bits
    // there. Same bytes as setInt64 for every counter.
    final low = counter % _twoPow32;
    final high = (counter - low) ~/ _twoPow32;
    final counterBytes = ByteData(8)
      ..setInt32(0, high)
      ..setUint32(4, low);
    final hash = _hmac.convert(counterBytes.buffer.asUint8List()).bytes;

    // Dynamic truncation (RFC 4226 Section 5.4)
    final offset = hash.last & 0x0f;
    final code = ((hash[offset] & 0x7f) << 24) |
        ((hash[offset + 1] & 0xff) << 16) |
        ((hash[offset + 2] & 0xff) << 8) |
        (hash[offset + 3] & 0xff);

    return (code % _powersOfTen[digits]).toString().padLeft(digits, '0');
  }

  /// Verifies the [code] against the given [counter].
  ///
  /// [window] also checks that many counters before and after [counter]. The
  /// ones before it were already used, so a used code passes again. Use
  /// [matchingCounter] with `lookAhead` instead, which only looks ahead as
  /// RFC 4226 section 7.4 describes.
  ///
  /// [code] may be written the way people type it: with spaces or hyphens, and
  /// in Persian, Arabic or full-width digits.
  ///
  /// Throws a [RangeError] when [window] is negative.
  bool verify(
    String code,
    int counter, {
    @Deprecated('Accepts counters that were already used. '
        'Use matchingCounter with lookAhead instead.')
    int window = 0,
  }) {
    RangeError.checkNotNegative(window, 'window');
    return findCounter(this, code, counter, behind: window, ahead: window) !=
        null;
  }

  /// Returns the counter that produced [code], or null when none matches.
  ///
  /// Checks [counter] and the [lookAhead] counters after it, which is the
  /// resynchronization of RFC 4226 section 7.4. A token gets ahead of the
  /// server each time its owner asks for a code without using it.
  ///
  /// [counter] is the next one the server expects. After a match, store the
  /// returned counter plus 1, so no code works twice:
  ///
  /// ```dart
  /// final counter = hotp.matchingCounter(code, nextCounter, lookAhead: 5);
  /// if (counter != null) nextCounter = counter + 1;
  /// ```
  ///
  /// On a server, save it in one database update that only succeeds while the
  /// stored counter is not newer. Otherwise two requests with the same code at
  /// the same moment both pass.
  ///
  /// Keep [lookAhead] small, because each extra counter is one more code that
  /// a guess can hit. Reads [code] like [verify] does.
  ///
  /// Throws a [RangeError] when [counter] or [lookAhead] is negative.
  int? matchingCounter(String code, int counter, {int lookAhead = 0}) {
    RangeError.checkNotNegative(counter, 'counter');
    RangeError.checkNotNegative(lookAhead, 'lookAhead');
    return findCounter(this, code, counter, behind: 0, ahead: lookAhead);
  }
}

/// Returns the first counter from [counter] - [behind] to [counter] + [ahead]
/// that produces [code], or null when there is none.
///
/// Skips negative counters, and with [after] everything up to that counter.
int? findCounter(
  HOTP hotp,
  String code,
  int counter, {
  required int behind,
  required int ahead,
  int? after,
}) {
  _checkCounter(counter);
  final typed = normalizeCode(code);
  if (typed == null || typed.length != hotp.digits) return null;

  final last = counter > _maxCounter - ahead ? _maxCounter : counter + ahead;
  var first = max(0, counter - behind);
  if (after != null && after >= first) {
    if (after >= last) return null;
    first = after + 1;
  }

  // Counts from 0, because a counter that stops at the largest integer would
  // overflow before the loop ends.
  for (var i = 0; i <= last - first; i++) {
    if (_constantTimeEquals(hotp.at(first + i), typed)) return first + i;
  }
  return null;
}

const _powersOfTen = [
  1,
  10,
  100,
  1000,
  10000,
  100000,
  1000000,
  10000000,
  100000000,
];
const _twoPow32 = 0x100000000;
const _isJavaScript = identical(0, 0.0);

// JavaScript cannot write 2^63 - 1 as a literal, so it is computed.
const _maxCounter = _isJavaScript ? maxSafeInteger : -1 >>> 1;

void _checkCounter(int counter) {
  if (_isJavaScript &&
      (counter > maxSafeInteger || counter < -maxSafeInteger)) {
    throw RangeError.range(counter, -maxSafeInteger, maxSafeInteger, 'counter');
  }
}

/// Compares two codes of the same length without stopping at the first
/// difference, so the time taken does not tell how many digits were right.
bool _constantTimeEquals(String a, String b) {
  var difference = 0;
  for (var i = 0; i < a.length; i++) {
    difference |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return difference == 0;
}
