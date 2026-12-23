/// The largest integer that is exact on every platform, 2^53 - 1.
const maxSafeInteger = 9007199254740991;

/// Whether [codeUnit] only separates or decorates text that was typed or
/// pasted: spaces, hyphens and dashes, and invisible characters such as the
/// direction marks that come along with copied Persian or Arabic text.
bool isSeparator(int codeUnit) =>
    codeUnit == 0x20 ||
    codeUnit == 0x2d ||
    codeUnit >= 0x09 && codeUnit <= 0x0d ||
    codeUnit == 0xa0 ||
    codeUnit == 0xad ||
    codeUnit == 0x61c ||
    codeUnit >= 0x2000 && codeUnit <= 0x2015 ||
    codeUnit >= 0x2028 && codeUnit <= 0x202f ||
    codeUnit >= 0x205f && codeUnit <= 0x2069 ||
    codeUnit == 0x2212 ||
    codeUnit == 0x3000 ||
    codeUnit == 0xfeff;

/// Zero in each digit set a keyboard may produce: ASCII, Arabic, Persian and
/// full-width.
const _zeros = [0x30, 0x660, 0x6f0, 0xff10];

/// Far longer than any code with separators. Keeps huge input cheap to reject.
const _maxCodeLength = 64;

/// Returns the ASCII digits of a [code] as a person typed it, or null when it
/// holds anything besides digits and separators.
String? normalizeCode(String code) {
  if (code.length > _maxCodeLength) return null;

  final digits = StringBuffer();
  for (final codeUnit in code.codeUnits) {
    if (isSeparator(codeUnit)) continue;

    var digit = -1;
    for (final zero in _zeros) {
      if (codeUnit >= zero && codeUnit <= zero + 9) digit = codeUnit - zero;
    }
    if (digit < 0) return null;
    digits.write(digit);
  }
  return digits.toString();
}
