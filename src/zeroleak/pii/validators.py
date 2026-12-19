"""Deterministic mathematical checksum validators for official German PII identifiers.

Why checksums matter:
Regex alone causes false positives on random numbers (like order IDs or phone numbers).
Official German IDs (KVNR, Steuer-ID, DE-IBAN) all include mathematical check digits,
giving us near-100% precision with zero cloud calls.
"""

from collections import Counter
import re


def is_valid_kvnr(candidate: str) -> bool:
    """Validate a German Krankenversichertennummer (KVNR / eGK health insurance ID).

    Format: 1 uppercase letter [A-Z] + 9 digits = 10 characters.
    Algorithm:
      1. Convert leading letter to 2 digits (A=01 .. Z=26).
      2. Combine with first 8 digits -> 10 digits.
      3. Multiply by alternating weights [1, 2, 1, 2, ...]; take digit cross-sum if >= 10.
      4. Sum mod 10 must equal the 10th character (check digit).
    """
    value = candidate.strip().upper()
    if not re.fullmatch(r"[A-Z][0-9]{9}", value):
        return False

    letter_num = f"{ord(value[0]) - ord('A') + 1:02d}"
    digits = [int(ch) for ch in (letter_num + value[1:9])]
    check_digit = int(value[9])

    weights = [1, 2, 1, 2, 1, 2, 1, 2, 1, 2]
    total = 0
    for digit, weight in zip(digits, weights):
        prod = digit * weight
        total += (prod // 10) + (prod % 10) if prod >= 10 else prod

    return (total % 10) == check_digit


def is_valid_steuer_id(candidate: str) -> bool:
    """Validate a German Steueridentifikationsnummer (Steuer-ID, 11 digits).

    Algorithm (ISO/IEC 7064 Mod 11,10 + frequency rule):
      1. Must be 11 digits and not start with 0.
      2. In the first 10 digits, exactly one digit repeats (2 or 3 times); all others appear once.
      3. ISO/IEC 7064 Mod 11,10 check digit must match the 11th digit.
    """
    digits = re.sub(r"[\s\-]", "", candidate)
    if not re.fullmatch(r"[1-9][0-9]{10}", digits):
        return False

    first_ten = digits[:10]
    counts = Counter(first_ten)
    repeated = [count for count in counts.values() if count > 1]
    if len(repeated) != 1 or repeated[0] not in (2, 3):
        return False

    product = 10
    for ch in first_ten:
        total = (int(ch) + product) % 10
        if total == 0:
            total = 10
        product = (2 * total) % 11

    check = 11 - product
    if check == 10:
        check = 0

    return check == int(digits[10])


def is_valid_de_iban(candidate: str) -> bool:
    """Validate a German IBAN (22 chars: DE + 20 digits) using ISO 7064 Mod 97-10."""
    compact = re.sub(r"\s+", "", candidate).upper()
    if not re.fullmatch(r"DE[0-9]{20}", compact):
        return False

    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return (int(numeric) % 97) == 1


def is_valid_rvnr(candidate: str) -> bool:
    """Validate a German Rentenversichertennummer (RVNR / SVNR, 12 chars).

    Format: BB DDMMYY A SS P (2-digit area, 6-digit DOB, 1 letter, 2-digit serial, 1 check digit).
    Algorithm:
      1. Convert letter A..Z to 2 digits (A=01..Z=26), producing 12 digits before check digit.
      2. Multiply by weights [2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1].
      3. Take cross-sum of each product; sum mod 10 must equal check digit P.
    """
    compact = re.sub(r"\s+", "", candidate).upper()
    if not re.fullmatch(r"[0-9]{8}[A-Z][0-9]{3}", compact):
        return False

    day = int(compact[2:4])
    month = int(compact[4:6])
    if not (1 <= day <= 31 and 1 <= month <= 12):
        return False

    letter_num = f"{ord(compact[8]) - ord('A') + 1:02d}"
    digits = [int(ch) for ch in (compact[:8] + letter_num + compact[9:11])]
    check_digit = int(compact[11])

    weights = [2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1]
    total = 0
    for digit, weight in zip(digits, weights):
        prod = digit * weight
        total += (prod // 10) + (prod % 10) if prod >= 10 else prod

    return (total % 10) == check_digit

