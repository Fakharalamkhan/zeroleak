"""AES-256-GCM Encrypted Token Vault with DSGVO Art. 17 Crypto-Shredding.

How it works:
  - Each tenant (hospital / user / company) gets its own 256-bit AES-GCM key.
  - Real PII values (e.g. "Max Müller") are encrypted before being stored in the vault.
  - Consistent placeholders (<PERSON_1>, <KVNR_1>) are reused across both document
    upload (Dehydrate #1) and user queries (Dehydrate #2).
  - Calling crypto_shred(tenant_id) destroys the tenant's encryption key in <1ms,
    permanently severing linkability under DSGVO Art. 17 (Right to Erasure).
"""

from dataclasses import dataclass, field
import hashlib
import os
import re

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class ZeroLeakViolationError(RuntimeError):
    """Raised immediately if any raw secret tries to leave the local boundary."""


class TenantShreddedError(RuntimeError):
    """Raised when attempting to rehydrate a tenant whose key was crypto-shredded."""


@dataclass
class _EncryptedEntry:
    nonce: bytes
    ciphertext: bytes


@dataclass
class _TenantVault:
    key: bytes | None  # None once crypto-shredded!
    shredded: bool = False
    counters: dict[str, int] = field(default_factory=dict)
    # Maps HMAC-like hash(value) -> placeholder so Dehydrate #2 matches Dehydrate #1!
    value_hash_to_placeholder: dict[str, str] = field(default_factory=dict)
    # Maps placeholder -> AES-256-GCM encrypted real value
    placeholder_to_encrypted: dict[str, _EncryptedEntry] = field(default_factory=dict)


class EncryptedTokenVault:
    """Tenant-scoped AES-256-GCM vault supporting Dehydrate, Rehydrate & Crypto-Shredding."""

    def __init__(self) -> None:
        self._vaults: dict[str, _TenantVault] = {}

    def _get_or_create_vault(self, tenant_id: str) -> _TenantVault:
        if tenant_id not in self._vaults:
            self._vaults[tenant_id] = _TenantVault(key=AESGCM.generate_key(bit_length=256))
        vault = self._vaults[tenant_id]
        if vault.shredded or vault.key is None:
            raise TenantShreddedError(f"Tenant '{tenant_id}' was crypto-shredded under DSGVO Art. 17.")
        return vault

    @staticmethod
    def _fingerprint(key: bytes, normalized_value: str) -> str:
        """Keyed SHA-256 fingerprint so we can recognize repeat PII without storing plaintext."""
        return hashlib.sha256(key + normalized_value.encode("utf-8")).hexdigest()

    def get_or_create_placeholder(self, tenant_id: str, entity_type: str, raw_value: str) -> str:
        """Encrypt raw_value under tenant's AES-256-GCM key and return a deterministic placeholder."""
        vault = self._get_or_create_vault(tenant_id)
        assert vault.key is not None

        normalized = raw_value.strip()
        fp = self._fingerprint(vault.key, normalized.lower())

        # Reuse the exact same placeholder if we saw this secret before (Dehydrate #1 == Dehydrate #2)
        if fp in vault.value_hash_to_placeholder:
            return vault.value_hash_to_placeholder[fp]

        next_idx = vault.counters.get(entity_type, 0) + 1
        vault.counters[entity_type] = next_idx
        placeholder = f"<{entity_type}_{next_idx}>"

        nonce = os.urandom(12)
        ciphertext = AESGCM(vault.key).encrypt(nonce, normalized.encode("utf-8"), associated_data=tenant_id.encode())

        vault.value_hash_to_placeholder[fp] = placeholder
        vault.placeholder_to_encrypted[placeholder] = _EncryptedEntry(nonce=nonce, ciphertext=ciphertext)
        return placeholder

    def dehydrate_known_secrets(self, tenant_id: str, text: str) -> str:
        """Also replace any already-known vault secrets (e.g. 'Max Müller' without title in a query)."""
        vault = self._vaults.get(tenant_id)
        if not vault or vault.shredded or vault.key is None:
            return text

        aesgcm = AESGCM(vault.key)
        result = text
        # Sort longest secrets first to avoid partial replacements
        decrypted_pairs: list[tuple[str, str]] = []
        for placeholder, entry in vault.placeholder_to_encrypted.items():
            secret = aesgcm.decrypt(entry.nonce, entry.ciphertext, associated_data=tenant_id.encode()).decode("utf-8")
            decrypted_pairs.append((secret, placeholder))

        for secret, placeholder in sorted(decrypted_pairs, key=lambda pair: -len(pair[0])):
            result = re.sub(re.escape(secret), placeholder, result, flags=re.IGNORECASE)
        return result

    def rehydrate(self, tenant_id: str, safe_text: str) -> str:
        """Swap placeholders (<PERSON_1>) back to real values locally using the tenant's AES key."""
        vault = self._vaults.get(tenant_id)
        if not vault:
            return safe_text
        if vault.shredded or vault.key is None:
            raise TenantShreddedError(
                f"Cannot rehydrate tenant '{tenant_id}': encryption key was permanently destroyed (Crypto-Shredded)."
            )

        aesgcm = AESGCM(vault.key)
        restored = safe_text
        for placeholder, entry in vault.placeholder_to_encrypted.items():
            if placeholder in restored:
                plaintext = aesgcm.decrypt(
                    entry.nonce, entry.ciphertext, associated_data=tenant_id.encode()
                ).decode("utf-8")
                restored = restored.replace(placeholder, plaintext)
        return restored

    def assert_zero_leak(self, tenant_id: str, outbound_payload: str) -> None:
        """Hard outbound firewall guard: crash immediately if any raw vault secret appears in outbound text."""
        vault = self._vaults.get(tenant_id)
        if not vault or vault.shredded or vault.key is None:
            return

        aesgcm = AESGCM(vault.key)
        lower_payload = outbound_payload.lower()
        for placeholder, entry in vault.placeholder_to_encrypted.items():
            secret = aesgcm.decrypt(entry.nonce, entry.ciphertext, associated_data=tenant_id.encode()).decode("utf-8")
            if secret.lower() in lower_payload:
                raise ZeroLeakViolationError(
                    f"ZEROLEAK BLOCKED OUTBOUND CALL: Raw PII for {placeholder} detected in outbound payload!"
                )

    def crypto_shred(self, tenant_id: str) -> bool:
        """DSGVO Art. 17 Crypto-Shredding: destroy the tenant's AES-256 key in <1ms."""
        vault = self._vaults.get(tenant_id)
        if not vault:
            return False
        vault.key = None
        vault.shredded = True
        vault.value_hash_to_placeholder.clear()
        return True

    def is_shredded(self, tenant_id: str) -> bool:
        vault = self._vaults.get(tenant_id)
        return bool(vault and vault.shredded)
