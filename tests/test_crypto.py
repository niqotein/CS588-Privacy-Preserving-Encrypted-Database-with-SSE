"""
tests/test_crypto.py
--------------------
Unit tests for crypto_utils.py — covering all cryptographic operations.

These tests correspond to T-01 and T-08 from the SRS test plan:
    T-01: Encrypt a record and immediately decrypt it with the same key.
          Expected: recovered plaintext matches original.
    T-08: Verify HMAC key derivation produces different keys per column.
          Expected: distinct HMAC outputs for different column name inputs.

ALL TESTS ARE CURRENTLY SKIPPED (marked with @pytest.mark.skip).
Remove the skip decorator from each test as you implement the corresponding
function in crypto_utils.py during Phase 2.

Usage:
    pip install pytest
    python -m pytest tests/ -v

Expected output after Phase 2 is complete:
    PASSED tests/test_crypto.py::test_master_key_length
    PASSED tests/test_crypto.py::test_master_key_random
    PASSED tests/test_crypto.py::test_search_key_derivation
    PASSED tests/test_crypto.py::test_search_key_domain_separation
    PASSED tests/test_crypto.py::test_record_key_derivation
    PASSED tests/test_crypto.py::test_aes_round_trip
    PASSED tests/test_crypto.py::test_aes_different_iv_each_time
    PASSED tests/test_crypto.py::test_aes_wrong_key_fails
    PASSED tests/test_crypto.py::test_id_list_round_trip
    PASSED tests/test_crypto.py::test_trapdoor_deterministic
    PASSED tests/test_crypto.py::test_trapdoor_different_values
    PASSED tests/test_crypto.py::test_trapdoor_different_columns
    PASSED tests/test_crypto.py::test_pkcs7_padding
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import crypto_utils


# ══════════════════════════════════════════════════════════════════════════════
#  KEY GENERATION TESTS
# ══════════════════════════════════════════════════════════════════════════════

# @pytest.mark.skip(reason="Implement generate_master_key() in Phase 2 first")
def test_master_key_length():
    """Master key must be exactly 32 bytes (256 bits)."""
    key = crypto_utils.generate_master_key()
    assert len(key) == 32, f"Expected 32 bytes, got {len(key)}"


# @pytest.mark.skip(reason="Implement generate_master_key() in Phase 2 first")
def test_master_key_random():
    """Two master keys generated consecutively must not be equal."""
    k1 = crypto_utils.generate_master_key()
    k2 = crypto_utils.generate_master_key()
    assert k1 != k2, "Two master keys should never be identical (CSPRNG collision extremely unlikely)"


# ══════════════════════════════════════════════════════════════════════════════
#  KEY DERIVATION TESTS  (T-08)
# ══════════════════════════════════════════════════════════════════════════════

# @pytest.mark.skip(reason="Implement derive_search_key() in Phase 2 first")
def test_search_key_derivation():
    """Search key must be 32 bytes and deterministic for same inputs."""
    k = crypto_utils.generate_master_key()
    sk1 = crypto_utils.derive_search_key(k, "diagnosis")
    sk2 = crypto_utils.derive_search_key(k, "diagnosis")
    assert len(sk1) == 32
    assert sk1 == sk2, "Same master key + column should produce same search key"


# @pytest.mark.skip(reason="Implement derive_search_key() in Phase 2 first")
def test_search_key_domain_separation():
    """
    T-08: Different column names must produce different search keys.
    Also: search key must differ from record key even for same string input.
    """
    k = crypto_utils.generate_master_key()
    sk_diag = crypto_utils.derive_search_key(k, "diagnosis")
    sk_dept = crypto_utils.derive_search_key(k, "department")
    rk_diag = crypto_utils.derive_record_key(k, 0)   # record_id 0 as edge case

    assert sk_diag != sk_dept,  "Different columns must produce different search keys"
    assert sk_diag != rk_diag,  "Search key and record key must differ (domain separation)"


# @pytest.mark.skip(reason="Implement derive_record_key() in Phase 2 first")
def test_record_key_derivation():
    """Record keys must be 32 bytes, deterministic, and unique per record ID."""
    k = crypto_utils.generate_master_key()
    rk1 = crypto_utils.derive_record_key(k, 1)
    rk2 = crypto_utils.derive_record_key(k, 1)
    rk3 = crypto_utils.derive_record_key(k, 2)

    assert len(rk1) == 32
    assert rk1 == rk2,  "Same master key + record_id must give same key"
    assert rk1 != rk3,  "Different record IDs must give different keys"


# ══════════════════════════════════════════════════════════════════════════════
#  AES ROUND-TRIP TESTS  (T-01)
# ══════════════════════════════════════════════════════════════════════════════

# @pytest.mark.skip(reason="Implement encrypt_record() and decrypt_record() in Phase 2 first")
def test_aes_round_trip():
    """
    T-01: Encrypt a record then decrypt it — must recover the original dict exactly.
    Tests the full encrypt_record -> decrypt_record cycle.
    """
    master_key = crypto_utils.generate_master_key()
    record_key = crypto_utils.derive_record_key(master_key, 1)

    original = {
        "patient_id": "1",
        "name": "Alice Smith",
        "age": "34",
        "diagnosis": "diabetes",
        "department": "Endocrinology",
        "admitted": "2023-04-15",
    }

    ciphertext = crypto_utils.encrypt_record(record_key, original)
    recovered  = crypto_utils.decrypt_record(record_key, ciphertext)

    assert recovered == original, f"Round-trip failed:\nOriginal:  {original}\nRecovered: {recovered}"


# @pytest.mark.skip(reason="Implement encrypt_record() in Phase 2 first")
def test_aes_different_iv_each_time():
    """
    Encrypting the same plaintext twice must produce different ciphertexts
    (because a fresh random IV is used each time).
    """
    master_key = crypto_utils.generate_master_key()
    record_key = crypto_utils.derive_record_key(master_key, 1)
    record     = {"name": "Bob", "diagnosis": "asthma"}

    ct1 = crypto_utils.encrypt_record(record_key, record)
    ct2 = crypto_utils.encrypt_record(record_key, record)

    assert ct1 != ct2, "Two encryptions of the same plaintext must differ (IV randomness)"
    # But both must decrypt to the same thing:
    assert crypto_utils.decrypt_record(record_key, ct1) == record
    assert crypto_utils.decrypt_record(record_key, ct2) == record


# @pytest.mark.skip(reason="Implement decrypt_record() in Phase 2 first")
def test_aes_wrong_key_fails():
    """Decrypting with the wrong key must raise an exception, not silently return garbage."""
    master_key = crypto_utils.generate_master_key()
    rk_correct = crypto_utils.derive_record_key(master_key, 1)
    rk_wrong   = crypto_utils.derive_record_key(master_key, 2)  # different record ID

    record     = {"name": "Carol", "diagnosis": "hypertension"}
    ciphertext = crypto_utils.encrypt_record(rk_correct, record)

    with pytest.raises((ValueError, Exception)):
        crypto_utils.decrypt_record(rk_wrong, ciphertext)


# ══════════════════════════════════════════════════════════════════════════════
#  INDEX ENCRYPTION TESTS
# ══════════════════════════════════════════════════════════════════════════════

# @pytest.mark.skip(reason="Implement encrypt_id_list() and decrypt_id_list() in Phase 2 first")
def test_id_list_round_trip():
    """Encrypt a list of record IDs then decrypt — must recover the original list."""
    master_key = crypto_utils.generate_master_key()
    search_key = crypto_utils.derive_search_key(master_key, "diagnosis")
    trapdoor   = crypto_utils.generate_trapdoor(search_key, "diabetes")

    original_ids = [3, 17, 42, 88, 105]

    enc_ids      = crypto_utils.encrypt_id_list(search_key, trapdoor, original_ids)
    recovered    = crypto_utils.decrypt_id_list(search_key, trapdoor, enc_ids)

    assert recovered == original_ids, f"ID list round-trip failed: {recovered} != {original_ids}"


# ══════════════════════════════════════════════════════════════════════════════
#  TRAPDOOR TESTS  (T-08)
# ══════════════════════════════════════════════════════════════════════════════

# @pytest.mark.skip(reason="Implement generate_trapdoor() in Phase 2 first")
def test_trapdoor_deterministic():
    """Same search key + same value must always produce the same trapdoor."""
    master_key = crypto_utils.generate_master_key()
    search_key = crypto_utils.derive_search_key(master_key, "diagnosis")

    t1 = crypto_utils.generate_trapdoor(search_key, "diabetes")
    t2 = crypto_utils.generate_trapdoor(search_key, "diabetes")

    assert t1 == t2, "Trapdoor must be deterministic for repeated identical inputs"
    assert len(t1) == 32, f"Trapdoor must be 32 bytes, got {len(t1)}"


# @pytest.mark.skip(reason="Implement generate_trapdoor() in Phase 2 first")
def test_trapdoor_different_values():
    """Different query values must produce different trapdoors."""
    master_key = crypto_utils.generate_master_key()
    search_key = crypto_utils.derive_search_key(master_key, "diagnosis")

    t_diabetes = crypto_utils.generate_trapdoor(search_key, "diabetes")
    t_asthma   = crypto_utils.generate_trapdoor(search_key, "asthma")

    assert t_diabetes != t_asthma, "Different query values must produce different trapdoors"


#@pytest.mark.skip(reason="Implement generate_trapdoor() in Phase 2 first")
def test_trapdoor_different_columns():
    """
    T-08: Trapdoors for the same value on different columns must differ.
    This is guaranteed by column-specific search key derivation.
    """
    master_key   = crypto_utils.generate_master_key()
    sk_diagnosis = crypto_utils.derive_search_key(master_key, "diagnosis")
    sk_department = crypto_utils.derive_search_key(master_key, "department")

    t1 = crypto_utils.generate_trapdoor(sk_diagnosis,  "General")
    t2 = crypto_utils.generate_trapdoor(sk_department, "General")

    assert t1 != t2, "Same value on different columns must produce different trapdoors"


# ══════════════════════════════════════════════════════════════════════════════
#  PADDING TESTS  (internal helpers)
# ══════════════════════════════════════════════════════════════════════════════

# @pytest.mark.skip(reason="Implement _pkcs7_pad() and _pkcs7_unpad() in Phase 2 first")
def test_pkcs7_padding():
    """PKCS#7 pad and unpad must be inverse operations for various lengths."""
    for length in [1, 5, 15, 16, 17, 31, 32, 33, 100]:
        data    = os.urandom(length)
        padded  = crypto_utils._pkcs7_pad(data)
        assert len(padded) % 16 == 0, f"Padded length {len(padded)} not multiple of 16"
        unpadded = crypto_utils._pkcs7_unpad(padded)
        assert unpadded == data, f"Pad/unpad round-trip failed for length {length}"
