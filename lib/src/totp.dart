import 'dart:typed_data';
import 'package:otp_auth/src/algorithm.dart';
import 'package:otp_auth/src/base32.dart';
import 'package:otp_auth/src/hotp.dart';

/// Time-based One-Time Password (RFC 6238).
class TOTP {
  final HOTP _hotp;

  /// Time step in seconds (default: 30).
  final int period;

  /// Number of digits in the generated code.
  int get digits => _hotp.digits;

  /// Hash algorithm used.
  OTPAlgorithm get algorithm => _hotp.algorithm;

  /// Creates a TOTP instance from a Base32-encoded [secret].
  ///
  /// Throws a [FormatException] when [secret] is not Base32, and an
  /// [ArgumentError] when it is empty.
  TOTP({
    required String secret,
    int digits = 6,
    OTPAlgorithm algorithm = OTPAlgorithm.sha1,
    int period = 30,
  }) : this.fromBytes(
          secret: Base32.decode(secret),
          digits: digits,
          algorithm: algorithm,
          period: period,
        );

  /// Creates a TOTP instance from raw [secret] bytes.
  ///
  /// Throws an [ArgumentError] when [secret] is empty.
  TOTP.fromBytes({
    required Uint8List secret,
    int digits = 6,
    OTPAlgorithm algorithm = OTPAlgorithm.sha1,
    this.period = 30,
  }) : _hotp = HOTP.fromBytes(
            secret: secret, digits: digits, algorithm: algorithm) {
    if (period <= 0) {
      throw ArgumentError.value(period, 'period', 'Must be positive');
    }
  }

  /// Generates a new random secret, Base32-encoded.
  ///
  /// Uses the secure random source of the platform and the key length that
  /// belongs to [algorithm], see [OTPAlgorithm.keyLength].
  static String generateSecret({OTPAlgorithm algorithm = OTPAlgorithm.sha1}) =>
      HOTP.generateSecret(algorithm: algorithm);

  /// Generates the current OTP code.
  String now() => at(DateTime.now());

  /// Generates the OTP code for the given [time].
  String at(DateTime time) => _hotp.at(stepAt(time));

  /// The number of the time step at [time], counted from 1970.
  ///
  /// The difference between [matchingStep] and this step tells how far the
  /// clock of a phone is off, or how late the code arrived, in periods.
  int stepAt(DateTime time) => _floorDivide(_secondsAt(time), period);

  /// The moment the code for [time] stops being the current one.
  ///
  /// Schedule the next refresh of an authenticator screen with it.
  /// [remainingAt] gives whole seconds, which is right for a countdown and up
  /// to a second late for a timer.
  DateTime expiresAt(DateTime time) => DateTime.fromMillisecondsSinceEpoch(
        (stepAt(time) + 1) * period * 1000,
        isUtc: time.isUtc,
      );

  /// Seconds remaining until the current code expires.
  int get remaining => remainingAt(DateTime.now());

  /// Seconds remaining at [time] until the code for [time] expires, from 1 to
  /// [period].
  ///
  /// Use the same [time] for [at] and this method, so a code and its countdown
  /// always belong together.
  int remainingAt(DateTime time) => period - _secondsAt(time) % period;

  /// Verifies the [code] against the given [time] (or now).
  ///
  /// The [window] parameter allows [window] steps before and after
  /// the current time step to account for clock drift.
  ///
  /// [code] may be written the way people type it: with spaces or hyphens, and
  /// in Persian, Arabic or full-width digits.
  ///
  /// This accepts the same code again until it expires. On a server, use
  /// [matchingStep] with `after` instead.
  ///
  /// Throws a [RangeError] when [window] is negative.
  bool verify(String code, {DateTime? time, int window = 1}) =>
      matchingStep(code, time: time, window: window) != null;

  /// Returns the time step that produced [code], or null when none matches.
  ///
  /// Checks the same steps as [verify], but only those later than [after]. Pass
  /// the last step you accepted for this user, and store the returned one, so a
  /// code cannot be used twice, as RFC 6238 section 5.2 requires:
  ///
  /// ```dart
  /// final step = totp.matchingStep(code, after: lastStep);
  /// if (step != null) lastStep = step;
  /// ```
  ///
  /// On a server, save it in one database update that only succeeds while the
  /// stored step is older. Otherwise two requests with the same code at the
  /// same moment both pass.
  ///
  /// Throws a [RangeError] when [window] is negative.
  int? matchingStep(
    String code, {
    DateTime? time,
    int window = 1,
    int? after,
  }) {
    RangeError.checkNotNegative(window, 'window');
    return findCounter(
      _hotp,
      code,
      stepAt(time ?? DateTime.now()),
      behind: window,
      ahead: window,
      after: after,
    );
  }

  // Rounds down, also before 1970, where ~/ alone would round up.

  static int _secondsAt(DateTime time) =>
      _floorDivide(time.millisecondsSinceEpoch, 1000);

  static int _floorDivide(int a, int b) => (a - a % b) ~/ b;

  /// Formats a code with a space in the middle for readability.
  ///
  /// Example: `'492039'` → `'492 039'`
  static String format(String code) {
    if (code.length < 4) return code;
    final mid = code.length ~/ 2;
    return '${code.substring(0, mid)} ${code.substring(mid)}';
  }
}
