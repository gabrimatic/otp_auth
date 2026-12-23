import 'package:otp_auth/src/algorithm.dart';
import 'package:otp_auth/src/base32.dart';
import 'package:otp_auth/src/hotp.dart';
import 'package:otp_auth/src/input.dart';
import 'package:otp_auth/src/totp.dart';

/// Parses and builds `otpauth://` URIs, the content of the QR codes that
/// authenticator apps scan.
///
/// Follows the [key URI format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format)
/// of Google Authenticator. Two objects are equal when they build the same URI.
class OTPUri {
  /// OTP type: `'totp'` or `'hotp'`.
  final String type;

  /// The account name (e.g. `user@example.com`).
  final String? account;

  /// The issuer (e.g. `GitHub`).
  final String? issuer;

  /// Base32-encoded secret, in upper case without spaces and padding.
  final String secret;

  /// Hash algorithm.
  final OTPAlgorithm algorithm;

  /// Number of digits.
  final int digits;

  /// Time period in seconds (TOTP only).
  final int period;

  /// The counter to start with (HOTP only, null for TOTP).
  final int? counter;

  /// Creates the parts of an `otpauth://` URI. Use [toString] to build it.
  ///
  /// [counter] defaults to 0 for HOTP and is ignored for TOTP. An empty
  /// [account] or [issuer] counts as none, and spaces around them are removed.
  ///
  /// Throws a [FormatException] when [secret] is not Base32, and an
  /// [ArgumentError] when another value cannot work.
  OTPUri({
    required this.type,
    required String secret,
    String? account,
    String? issuer,
    this.algorithm = OTPAlgorithm.sha1,
    this.digits = 6,
    this.period = 30,
    int? counter,
  })  : secret = normalizeSecret(secret),
        account = _textOrNull(account),
        issuer = _textOrNull(issuer),
        counter = type == 'hotp' ? counter ?? 0 : null {
    if (type != 'totp' && type != 'hotp') {
      throw ArgumentError.value(type, 'type', 'Must be "totp" or "hotp"');
    }
    RangeError.checkValueInInterval(digits, 1, 8, 'digits');
    if (period <= 0) {
      throw ArgumentError.value(period, 'period', 'Must be positive');
    }
    RangeError.checkValueInInterval(
        this.counter ?? 0, 0, maxSafeInteger, 'counter');
  }

  /// Parses an `otpauth://` URI string.
  ///
  /// Supports format:
  /// `otpauth://totp/Issuer:account?secret=BASE32&issuer=Issuer&algorithm=SHA1&digits=6&period=30`
  ///
  /// Parameters that are missing or empty get the defaults of the format.
  /// A value that cannot be used throws a [FormatException], because a guess
  /// would produce wrong codes without any error. This covers an unknown
  /// algorithm, digits outside 1 to 8, a period or counter that is not a
  /// number, a period of more than a year, a parameter given twice with
  /// different values, more than one line of text, and links for Steam codes.
  /// The exception only names the parameter and never repeats the input, which
  /// contains the secret.
  static OTPUri parse(String uriString) {
    // The message of Uri.parse quotes the whole URI, with the secret in it.
    final text = uriString.trim();
    if (text.contains(RegExp(r'[\r\n]'))) {
      throw const FormatException('More than one line, expected one URI');
    }
    final uri = Uri.tryParse(text);
    if (uri == null || uri.scheme != 'otpauth') {
      throw const FormatException('Not an otpauth:// URI');
    }

    final type = uri.host;
    if (type != 'totp' && type != 'hotp') {
      throw const FormatException('Unknown OTP type, must be totp or hotp');
    }

    final params = _parseParameters(uri);
    final secret = params['secret'];
    if (secret == null) {
      throw const FormatException('Missing required "secret" parameter');
    }
    final key = _guard(
        () => Base32.decode(secret), 'The "secret" parameter is not Base32');
    if (key.isEmpty) {
      throw const FormatException('The "secret" parameter is too short');
    }
    if (params.containsKey('encoder')) {
      throw const FormatException('Steam codes are not supported');
    }

    var issuer = params['issuer'];
    final (labelIssuer, account) = _parseLabel(uri.path, issuer?.trim());

    // A query reads + as a space, so "Disney+" arrives there as "Disney ". A
    // space at the end or next to another one gives it away, and the label
    // still has the full name.
    if (issuer != null &&
        issuer != issuer.trim().replaceAll(RegExp(' +'), ' ') &&
        labelIssuer?.replaceAll('+', ' ') == issuer) {
      issuer = labelIssuer;
    }
    issuer ??= labelIssuer;

    return OTPUri(
      type: type,
      secret: secret,
      account: account,
      // Issuer in query overrides label prefix
      issuer: issuer,
      algorithm: _parseAlgorithm(params['algorithm']),
      digits: _parseInt(params, 'digits', min: 1, max: 8) ?? 6,
      // Each of these belongs to one type and is ignored for the other.
      period: type == 'totp'
          ? _parseInt(params, 'period', min: 1, max: _maxPeriod) ?? 30
          : 30,
      counter: type == 'hotp' ? _parseInt(params, 'counter', min: 0) : null,
    );
  }

  static const _parameterNames = {
    'secret',
    'issuer',
    'algorithm',
    'digits',
    'period',
    'counter',
    'encoder',
  };

  /// Returns the known parameters that have a value, by lower-case name.
  static Map<String, String> _parseParameters(Uri uri) {
    final result = <String, String>{};
    final all = _guard(() => uri.queryParametersAll, _badEncoding);

    for (final MapEntry(key: rawName, value: values) in all.entries) {
      final name = rawName.toLowerCase();
      if (!_parameterNames.contains(name)) continue;

      for (final raw in values) {
        // The issuer keeps its spaces, see parse.
        final value = name == 'issuer' ? raw : raw.trim();
        if (raw.trim().isEmpty) continue;
        if (result.putIfAbsent(name, () => value) != value) {
          throw FormatException('More than one "$name" parameter');
        }
      }
    }
    return result;
  }

  /// Splits the label `Issuer:account` or `account`.
  static (String? issuer, String account) _parseLabel(
      String path, String? issuer) {
    // A slash that belongs to the name is written as %2F.
    final label =
        path.replaceFirst(RegExp('^/'), '').replaceFirst(RegExp(r'/$'), '');
    final decoded = _guard(() => Uri.decodeComponent(label), _badEncoding);

    // Keeps an issuer that contains a colon in one piece.
    if (issuer != null && decoded.startsWith('$issuer:')) {
      return (issuer, decoded.substring(issuer.length + 1));
    }

    // The separator can be written as %3A too. When there is a plain colon,
    // an encoded one is part of a name.
    final source = label.contains(':') ? label : decoded;
    final colon = source.indexOf(':');
    if (colon < 0) return (null, decoded);

    final parts = [source.substring(0, colon), source.substring(colon + 1)];
    final [first, second] = identical(source, label)
        ? parts.map(Uri.decodeComponent).toList()
        : parts;
    return (first, second);
  }

  /// Reads `SHA256` and the other spellings in use, such as `SHA-256` and
  /// `HmacSHA256`.
  static OTPAlgorithm _parseAlgorithm(String? value) {
    final name = value?.toUpperCase().replaceAll(RegExp('[^A-Z0-9]|HMAC'), '');
    return switch (name) {
      null || 'SHA1' => OTPAlgorithm.sha1,
      'SHA256' => OTPAlgorithm.sha256,
      'SHA512' => OTPAlgorithm.sha512,
      _ => throw const FormatException('Unsupported "algorithm" parameter'),
    };
  }

  static int? _parseInt(
    Map<String, String> params,
    String name, {
    required int min,
    int max = maxSafeInteger,
  }) {
    final text = params[name];
    if (text == null) return null;

    // int.tryParse alone also reads signs and hexadecimal numbers.
    final value =
        RegExp(r'^[0-9]{1,16}$').hasMatch(text) ? int.parse(text) : -1;
    if (value < min || value > max) {
      throw FormatException('Invalid "$name" parameter');
    }
    return value;
  }

  /// One year in seconds. Longer periods are a mistake in the URI.
  static const _maxPeriod = 31536000;

  static const _badEncoding = 'Invalid percent encoding in the URI';

  /// Runs [decode] and replaces its [FormatException] with one that has only
  /// [message], because the original can quote the input.
  static T _guard<T>(T Function() decode, String message) {
    try {
      return decode();
    } on FormatException {
      throw FormatException(message);
    }
  }

  static String? _textOrNull(String? value) {
    final text = value?.trim() ?? '';
    return text.isEmpty ? null : text;
  }

  /// Extracts just the secret from an `otpauth://` URI.
  ///
  /// Convenience method when you only need the secret value.
  static String extractSecret(String uriString) {
    return parse(uriString).secret;
  }

  /// Creates a [TOTP] instance from this URI.
  ///
  /// Throws if [type] is not `'totp'`.
  TOTP toTOTP() {
    if (type != 'totp') {
      throw StateError('Cannot create TOTP from $type URI');
    }
    return TOTP(
      secret: secret,
      algorithm: algorithm,
      digits: digits,
      period: period,
    );
  }

  /// Creates an [HOTP] instance from this URI.
  ///
  /// The first code belongs to the [counter] of this URI:
  /// `uri.toHOTP().at(uri.counter!)`.
  ///
  /// Throws if [type] is not `'hotp'`.
  HOTP toHOTP() {
    if (type != 'hotp') {
      throw StateError('Cannot create HOTP from $type URI');
    }
    return HOTP(secret: secret, algorithm: algorithm, digits: digits);
  }

  /// Builds the `otpauth://` URI string.
  ///
  /// The result contains the secret, so do not log it.
  @override
  String toString() {
    // Apps split the label at its first colon, so an issuer that contains one
    // is only written as a parameter.
    final prefix = issuer != null &&
            account != null &&
            (!issuer!.contains(':') || account!.contains(':'))
        ? '${Uri.encodeComponent(issuer!)}:'
        : '';
    final label = '$prefix${Uri.encodeComponent(account ?? '')}';

    final params = <String, String>{
      'secret': secret,
      if (issuer != null) 'issuer': issuer!,
      if (algorithm != OTPAlgorithm.sha1)
        'algorithm': algorithm.name.toUpperCase(),
      if (digits != 6) 'digits': digits.toString(),
      if (type == 'totp' && period != 30) 'period': period.toString(),
      if (type == 'hotp') 'counter': counter.toString(),
    };

    final query = params.entries
        .map((e) =>
            '${Uri.encodeComponent(e.key)}=${Uri.encodeComponent(e.value)}')
        .join('&');
    return 'otpauth://$type/$label?$query';
  }

  @override
  bool operator ==(Object other) =>
      other is OTPUri && other.toString() == toString();

  @override
  int get hashCode => toString().hashCode;
}
