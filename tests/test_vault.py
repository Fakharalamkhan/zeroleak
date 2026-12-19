"""Unit tests for AES-256-GCM Vault, Outbound Guard & DSGVO Art. 17 Crypto-Shredding."""

import pytest

from zeroleak.vault import EncryptedTokenVault, TenantShreddedError, ZeroLeakViolationError


def test_vault_consistent_placeholder_and_rehydration() -> None:
    vault = EncryptedTokenVault()
    p1 = vault.get_or_create_placeholder("tenant_a", "PERSON", "Max Müller")
    p2 = vault.get_or_create_placeholder("tenant_a", "PERSON", "max müller")

    assert p1 == "<PERSON_1>"
    assert p2 == p1  # deterministic coreference across Dehydrate #1 and Dehydrate #2

    safe_sentence = f"{p1} takes Ramipril 5mg."
    assert vault.rehydrate("tenant_a", safe_sentence) == "Max Müller takes Ramipril 5mg."


def test_outbound_zero_leak_guard_blocks_raw_secret() -> None:
    vault = EncryptedTokenVault()
    vault.get_or_create_placeholder("tenant_b", "DE_IBAN", "DE89370400440532013000")

    # Safe payload passes
    vault.assert_zero_leak("tenant_b", "Transfer to <DE_IBAN_1> completed.")

    # Raw secret in outbound payload immediately raises ZeroLeakViolationError
    with pytest.raises(ZeroLeakViolationError):
        vault.assert_zero_leak("tenant_b", "Oops leaked DE89370400440532013000")


def test_crypto_shredding_permanently_blocks_rehydration() -> None:
    vault = EncryptedTokenVault()
    placeholder = vault.get_or_create_placeholder("patient_42", "KVNR", "A123456780")
    assert vault.rehydrate("patient_42", f"ID: {placeholder}") == "ID: A123456780"

    # DSGVO Art. 17: Destroy tenant's AES-256 key
    assert vault.crypto_shred("patient_42") is True
    assert vault.is_shredded("patient_42") is True

    # Any future attempt to unlock or rehydrate fails permanently
    with pytest.raises(TenantShreddedError):
        vault.rehydrate("patient_42", f"ID: {placeholder}")
