"""Unit tests for deterministic German PII checksum validators."""

import pytest

from zeroleak.pii.validators import is_valid_de_iban, is_valid_kvnr, is_valid_rvnr, is_valid_steuer_id


@pytest.mark.parametrize(
    ("kvnr", "expected"),
    [
        ("A123456780", True),
        ("M012345673", True),
        ("A123456789", False),  # wrong check digit
        ("1234567890", False),  # missing leading letter
        ("A12345", False),      # too short
    ],
)
def test_kvnr_checksum(kvnr: str, expected: bool) -> None:
    assert is_valid_kvnr(kvnr) is expected


@pytest.mark.parametrize(
    ("steuer_id", "expected"),
    [
        ("86095742719", True),   # official BMF test Steuer-ID
        ("86095742718", False),  # wrong ISO 7064 Mod 11,10 check digit
        ("06095742719", False),  # cannot start with 0
        ("12345678901", False),  # invalid frequency/checksum
    ],
)
def test_steuer_id_checksum(steuer_id: str, expected: bool) -> None:
    assert is_valid_steuer_id(steuer_id) is expected


@pytest.mark.parametrize(
    ("iban", "expected"),
    [
        ("DE89370400440532013000", True),
        ("DE89 3704 0044 0532 0130 00", True),
        ("DE89370400440532013001", False),  # wrong Mod 97-10 check digit
        ("FR7630006000011234567890189", False),  # non-German IBAN
    ],
)
def test_de_iban_checksum(iban: str, expected: bool) -> None:
    assert is_valid_de_iban(iban) is expected


@pytest.mark.parametrize(
    ("rvnr", "expected"),
    [
        ("65170839J003", True),    # official Deutsche Rentenversicherung example
        ("65 170839 J 003", True),
        ("65170839J004", False),   # wrong weighted Mod-10 check digit
        ("65999939J003", False),   # impossible birth date
    ],
)
def test_rvnr_checksum(rvnr: str, expected: bool) -> None:
    assert is_valid_rvnr(rvnr) is expected
