import 'dart:typed_data';
import 'package:otp_auth/src/input.dart';

/// RFC 4648 Base32 codec.
class Base32 {
  static const _alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  static const _padding = 0x3d; // =

  /// Decodes a Base32-encoded [input] to bytes.
  ///
  /// Case-insensitive. Skips spaces, hyphens and invisible characters, so a
  /// secret can be typed or pasted the way it is shown. Padding is optional and
  /// only allowed at the end.
  ///
  /// Bits that do not fill a whole byte are ignored, like in Google
  /// Authenticator, because some services issue such secrets.
  ///
  /// Throws a [FormatException] on any other character. The exception has the
  /// offset of that character and never contains [input], which is usually a
  /// secret.
  static Uint8List decode(String input) {
    final out = Uint8List(input.length * 5 ~/ 8);
    var length = 0;
    var buffer = 0;
    var bitsLeft = 0;
    var padded = false;

    for (var i = 0; i < input.length; i++) {
      final codeUnit = input.codeUnitAt(i);
      if (isSeparator(codeUnit)) continue;
      if (codeUnit == _padding) {
        padded = true;
        continue;
      }
      if (padded) {
        throw FormatException('Base32 data after the padding', null, i);
      }

      final value = _valueOf(codeUnit);
      if (value < 0) {
        throw FormatException('Invalid Base32 character', null, i);
      }
      // At most 7 bits are left over, so 12 bits hold everything needed.
      buffer = (buffer << 5 | value) & 0xfff;
      bitsLeft += 5;
      if (bitsLeft >= 8) {
        bitsLeft -= 8;
        out[length++] = (buffer >> bitsLeft) & 0xff;
      }
    }
    return out.sublist(0, length);
  }

  /// Encodes [bytes] to a Base32 string without padding.
  static String encode(Uint8List bytes) {
    final out = StringBuffer();
    var buffer = 0;
    var bitsLeft = 0;

    for (final byte in bytes) {
      buffer = (buffer << 8 | byte) & 0xfff;
      bitsLeft += 8;
      while (bitsLeft >= 5) {
        bitsLeft -= 5;
        out.write(_alphabet[(buffer >> bitsLeft) & 0x1f]);
      }
    }
    if (bitsLeft > 0) {
      out.write(_alphabet[(buffer << (5 - bitsLeft)) & 0x1f]);
    }
    return out.toString();
  }

  static int _valueOf(int codeUnit) => switch (codeUnit) {
        >= 0x41 && <= 0x5a => codeUnit - 0x41, // A-Z
        >= 0x61 && <= 0x7a => codeUnit - 0x61, // a-z
        >= 0x32 && <= 0x37 => codeUnit - 0x32 + 26, // 2-7
        _ => -1,
      };
}

/// Returns [secret] the way `otpauth://` URIs want it: upper case, without
/// separators and padding.
///
/// Throws a [FormatException] when [secret] is not Base32, and an
/// [ArgumentError] when it is empty or too short for a single byte.
String normalizeSecret(String secret) {
  if (Base32.decode(secret).isEmpty) {
    throw ArgumentError('Is empty or too short', 'secret');
  }
  return String.fromCharCodes(
    secret.codeUnits.where((c) => c != Base32._padding && !isSeparator(c)),
  ).toUpperCase();
}
