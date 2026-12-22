import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import 'package:otp_auth/src/algorithm.dart';
import 'package:otp_auth/src/base32.dart';

/// HMAC-based One-Time Password (RFC 4226).
class HOTP {
  final Uint8List _secret;

  /// Number of digits in the generated code.
  final int digits;

  /// Hash algorithm used.
  final OTPAlgorithm algorithm;

  /// Creates an HOTP instance from a Base32-encoded [secret].
  ///
  /// Throws a [FormatException] when [secret] is not Base32, and an
  /// [ArgumentError] when it is empty.
  HOTP({
    required String secret,
    this.digits = 6,
    this.algorithm = OTPAlgorithm.sha1,
  }) : _secret = Base32.decode(secret) {
    _checkSecret();
    RangeError.checkValueInInterval(digits, 1, 8, 'digits');
  }

  /// Creates an HOTP instance from raw [secret] bytes.
  ///
  /// Throws an [ArgumentError] when [secret] is empty.
  HOTP.fromBytes({
    required Uint8List secret,
    this.digits = 6,
    this.algorithm = OTPAlgorithm.sha1,
  }) : _secret = Uint8List.fromList(secret) {
    _checkSecret();
    RangeError.checkValueInInterval(digits, 1, 8, 'digits');
  }

  /// Generates the OTP for the given [counter].
  ///
  /// The counter is encoded as an 8-byte big-endian value (RFC 4226).
  /// On the web, integers are only exact up to 2^53 - 1, so a [counter]
  /// outside -(2^53 - 1) to 2^53 - 1 throws a [RangeError] there.
  String at(int counter) {
    if (_isWeb && (counter > _maxSafeInt || counter < -_maxSafeInt)) {
      throw RangeError.range(counter, -_maxSafeInt, _maxSafeInt, 'counter');
    }
    final hmac = Hmac(algorithm.hash, _secret);
    // Two 32-bit halves instead of setInt64, which the web does not support.
    // Division and modulo, not shifts: bitwise operators truncate to 32 bits
    // on the web. Same bytes as setInt64 for every counter.
    final low = counter % _twoPow32;
    final high = (counter - low) ~/ _twoPow32;
    final counterBytes = ByteData(8)
      ..setInt32(0, high)
      ..setUint32(4, low);
    final hash = hmac.convert(counterBytes.buffer.asUint8List()).bytes;

    // Dynamic truncation (RFC 4226 Section 5.4)
    final offset = hash.last & 0x0f;
    final code = ((hash[offset] & 0x7f) << 24) |
        ((hash[offset + 1] & 0xff) << 16) |
        ((hash[offset + 2] & 0xff) << 8) |
        (hash[offset + 3] & 0xff);

    final mod =
        [1, 10, 100, 1000, 10000, 100000, 1000000, 10000000, 100000000][digits];
    return (code % mod).toString().padLeft(digits, '0');
  }

  /// Verifies the [code] against the given [counter].
  ///
  /// Optionally checks [window] values before and after [counter]
  /// to account for synchronization drift.
  bool verify(String code, int counter, {int window = 0}) =>
      matchingCounter(code, counter, window: window) != null;

  /// Returns the counter that produced [code], or null when none matches.
  ///
  /// Checks the same counters as [verify]. Store the returned counter and only
  /// accept a later one next time, so a code cannot be used twice.
  int? matchingCounter(String code, int counter, {int window = 0}) {
    final start = counter - window < 0 ? 0 : counter - window;
    for (var i = start; i <= counter + window; i++) {
      if (_constantTimeEquals(at(i), code)) return i;
    }
    return null;
  }

  // Codes made from an empty secret can be computed by anyone.
  void _checkSecret() {
    if (_secret.isEmpty) {
      throw ArgumentError('Must not be empty', 'secret');
    }
  }
}

const _twoPow32 = 0x100000000;
const _maxSafeInt = 9007199254740991; // 2^53 - 1
const _isWeb = identical(0, 0.0);

/// Constant-time string comparison to prevent timing attacks.
bool _constantTimeEquals(String a, String b) {
  final length = a.length > b.length ? a.length : b.length;
  final aPadded = a.padRight(length, '\x00');
  final bPadded = b.padRight(length, '\x00');
  var result = a.length ^ b.length;
  for (var i = 0; i < length; i++) {
    result |= aPadded.codeUnitAt(i) ^ bPadded.codeUnitAt(i);
  }
  return result == 0;
}
