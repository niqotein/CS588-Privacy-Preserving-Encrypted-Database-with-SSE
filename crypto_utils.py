"""
crypto_utils.py
---------------
Cryptographic primitives for the SSE-2 linked-list construction.

Key hierarchy (unchanged from before):
    master_key  (32 bytes, os.urandom)
        ├── search_key  = HMAC(master_key, b"search:" + column_name)
        └── record_key  = HMAC(master_key, b"record:" + str(record_id))

New in this version:
    build_node_chain(search_key, record_ids)
        → trapdoor_payload : (K_1_hex, A_1_hex)   sent to server as trapdoor
        → nodes            : { address_hex : node_ciphertext_hex, ... }

Node format (plaintext before encryption):
    record_id   : 8 bytes, big-endian unsigned int
    next_key    : 32 bytes (KEY_SIZE), or 32 zero bytes if last node
    next_addr   : 32 bytes (ADDR_SIZE), or 32 zero bytes if last node
    ─────────────
    total       : 72 bytes  → padded to 80 bytes (next PKCS#7 block)

Dependencies:
    cryptography (PyCA) >= 3.0
"""

import os
import hmac as _hmac
import hashlib
import json
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


# ─── CONSTANTS ────────────────────────────────────────────────────────────────

KEY_SIZE   = 32   # 256-bit AES / HMAC keys
IV_SIZE    = 16   # AES-CBC IV length
BLOCK_SIZE = 16   # AES block size for PKCS#7
ADDR_SIZE  = 32   # random node address length (256-bit, collision-resistant)

# Sentinel values used in the last node of every chain
NULL_KEY  = b"\x00" * KEY_SIZE
NULL_ADDR = b"\x00" * ADDR_SIZE


# ══════════════════════════════════════════════════════════════════════════════
#  KEY GENERATION AND DERIVATION  (unchanged)
# ══════════════════════════════════════════════════════════════════════════════

def generate_master_key() -> bytes:
    """Generate a cryptographically secure 256-bit master secret key."""
    return os.urandom(KEY_SIZE)


def derive_search_key(master_key: bytes, column_name: str) -> bytes:
    """
    Derive a column-specific search key from the master key.

    HMAC-SHA256(master_key, b"search:" + column_name)

    The "search:" prefix is a domain separator ensuring independence
    from record keys even if inputs coincidentally collide.
    """
    return _hmac_sha256(master_key, b"search:" + column_name.encode())


def derive_record_key(master_key: bytes, record_id: int) -> bytes:
    """
    Derive a per-record AES encryption key from the master key.

    HMAC-SHA256(master_key, b"record:" + str(record_id))
    """
    return _hmac_sha256(master_key, b"record:" + str(record_id).encode())


# ══════════════════════════════════════════════════════════════════════════════
#  RECORD ENCRYPTION / DECRYPTION  (unchanged)
# ══════════════════════════════════════════════════════════════════════════════

def encrypt_record(record_key: bytes, plaintext: dict) -> bytes:
    """
    Encrypt a record dict using AES-256-CBC.

    Output format: iv (16 bytes) || AES-CBC(record_key, iv, pkcs7(json(row)))

    A fresh random IV is generated on every call so that encrypting the
    same record twice yields different ciphertexts (IND-CPA).
    """
    json_bytes = json.dumps(plaintext).encode("utf-8")
    padded = _pkcs7_pad(json_bytes)
    iv = os.urandom(IV_SIZE)
    cipher = Cipher(
        algorithms.AES(record_key), modes.CBC(iv), backend=default_backend()
    )
    enc = cipher.encryptor()
    return iv + enc.update(padded) + enc.finalize()


def decrypt_record(record_key: bytes, ciphertext: bytes) -> dict:
    """
    Decrypt a ciphertext produced by encrypt_record.

    Raises ValueError if PKCS#7 padding is invalid (wrong key or corruption).
    """
    iv = ciphertext[:IV_SIZE]
    ct = ciphertext[IV_SIZE:]
    cipher = Cipher(
        algorithms.AES(record_key), modes.CBC(iv), backend=default_backend()
    )
    dec = cipher.decryptor()
    padded = dec.update(ct) + dec.finalize()
    plain_json = _pkcs7_unpad(padded)
    return json.loads(plain_json.decode("utf-8"))


# ══════════════════════════════════════════════════════════════════════════════
#  TRAPDOOR GENERATION  (unchanged)
# ══════════════════════════════════════════════════════════════════════════════

def generate_trapdoor(search_key: bytes, query_value: str) -> bytes:
    """
    Generate a search trapdoor for a given query value.

    T = HMAC-SHA256(search_key, query_value.encode())

    Deterministic: same (search_key, query_value) always yields the same T.
    One-way: T reveals nothing about query_value to a party without search_key.
    This is the core of the SSE-2 security argument.
    """
    return _hmac_sha256(search_key, query_value.encode("utf-8"))


# ══════════════════════════════════════════════════════════════════════════════
#  LINKED-LIST NODE CHAIN  (new — SSE-2 construction)
# ══════════════════════════════════════════════════════════════════════════════

def build_node_chain(
    search_key: bytes,
    record_ids: list[int]
) -> tuple[tuple[bytes, bytes], dict[bytes, bytes]]:
    """
    Build an encrypted linked list for one keyword's record set.

    This implements the per-keyword chain from Figure 1 of Curtmola et al.
    (CCS 2006).  For keyword w with matching record IDs [r_1, ..., r_n]:

        Node i plaintext = record_id_i (8 bytes)
                         || K_{i+1}    (32 bytes)   ← key to decrypt next node
                         || A_{i+1}    (32 bytes)   ← address of next node

    The last node uses NULL_KEY and NULL_ADDR as sentinels so the server
    knows when to stop traversal.

    Each node is encrypted independently:
        node_ciphertext_i = iv_i || AES-CBC(K_i, iv_i, pkcs7(node_plaintext_i))

    The node keys K_i and addresses A_i are fresh random 32-byte values.
    They are NOT derived from the master key — they are ephemeral per-setup
    random values.  This prevents the server from linking nodes across
    different keywords even if it observed both chains.

    The trapdoor payload returned is (K_1, A_1): the key and address of the
    first node.  The server maps:
        trapdoor_bytes  →  (K_1, A_1)
    and uses (K_1, A_1) to begin autonomous chain traversal.

    Args:
        search_key  : 32-byte column-specific search key (used to derive
                      the trapdoor; NOT used to encrypt nodes).
        record_ids  : Ordered list of integer record IDs for this keyword.

    Returns:
        trapdoor_payload : (K_1 bytes, A_1 bytes) — stored in the index table.
        nodes            : { A_i bytes → node_ciphertext_i bytes }
                           Stored in the node_store table on the server.

    Security note:
        Addresses are 32 random bytes (256-bit).  The probability of any
        two nodes across all keywords sharing an address is negligible
        (birthday bound: 2^{-128} for a million nodes).  The server cannot
        link nodes of the same keyword without the corresponding K_i.
    """
    if not record_ids:
        # Empty chain — no nodes, trapdoor payload signals empty result
        return (NULL_KEY, NULL_ADDR), {}

    n = len(record_ids)

    # Generate a fresh random key and address for every node
    keys   = [os.urandom(KEY_SIZE) for _ in range(n)]
    addrs  = [os.urandom(ADDR_SIZE) for _ in range(n)]

    nodes: dict[bytes, bytes] = {}

    for i, rid in enumerate(record_ids):
        # Determine next key and address (sentinel on last node)
        if i < n - 1:
            next_key  = keys[i + 1]
            next_addr = addrs[i + 1]
        else:
            next_key  = NULL_KEY
            next_addr = NULL_ADDR

        # Build the 72-byte node plaintext
        node_plain = (
            rid.to_bytes(8, "big")   # 8 bytes: record id
            + next_key               # 32 bytes: key for next node
            + next_addr              # 32 bytes: address of next node
        )                            # total: 72 bytes

        # Encrypt the node under K_i with a fresh IV
        node_ct = _aes_cbc_encrypt(keys[i], node_plain)

        nodes[addrs[i]] = node_ct

    trapdoor_payload = (keys[0], addrs[0])
    return trapdoor_payload, nodes


def decrypt_node(node_key: bytes, node_ciphertext: bytes) -> tuple[int, bytes, bytes]:
    """
    Decrypt a single linked-list node and return its contents.

    Called exclusively by the server during chain traversal.

    Args:
        node_key        : 32-byte AES key for this node (K_i).
        node_ciphertext : iv || AES-CBC(K_i, iv, pkcs7(node_plaintext)).

    Returns:
        record_id  : int  — the record ID stored in this node.
        next_key   : bytes (32) — key to decrypt the next node,
                     or NULL_KEY if this is the last node.
        next_addr  : bytes (32) — address of the next node,
                     or NULL_ADDR if this is the last node.

    Raises:
        ValueError : If PKCS#7 padding is invalid (corrupt node or wrong key).
    """
    plain = _aes_cbc_decrypt(node_key, node_ciphertext)  # 72 bytes after unpad

    record_id  = int.from_bytes(plain[0:8],         "big")
    next_key   = plain[8:8 + KEY_SIZE]               # bytes 8–39
    next_addr  = plain[8 + KEY_SIZE:8 + KEY_SIZE + ADDR_SIZE]  # bytes 40–71

    return record_id, next_key, next_addr


# ══════════════════════════════════════════════════════════════════════════════
#  INTERNAL HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _aes_cbc_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """
    Encrypt arbitrary bytes with AES-256-CBC + PKCS#7 padding.

    Returns: iv (16 bytes) || ciphertext.
    A fresh random IV is generated on every call.
    """
    padded = _pkcs7_pad(plaintext)
    iv     = os.urandom(IV_SIZE)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    enc    = cipher.encryptor()
    return iv + enc.update(padded) + enc.finalize()


def _aes_cbc_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """
    Decrypt AES-256-CBC ciphertext (iv prepended) and strip PKCS#7 padding.

    Returns the original plaintext bytes.
    Raises ValueError on bad padding.
    """
    iv = ciphertext[:IV_SIZE]
    ct = ciphertext[IV_SIZE:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    dec    = cipher.decryptor()
    padded = dec.update(ct) + dec.finalize()
    return _pkcs7_unpad(padded)


def _hmac_sha256(key: bytes, message: bytes) -> bytes:
    """Compute HMAC-SHA256(key, message) and return the 32-byte digest."""
    return _hmac.new(key, message, hashlib.sha256).digest()


def _pkcs7_pad(data: bytes) -> bytes:
    """Apply PKCS#7 padding so len(result) is a multiple of BLOCK_SIZE."""
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len] * pad_len)


def _pkcs7_unpad(data: bytes) -> bytes:
    """
    Remove PKCS#7 padding.

    Raises ValueError if padding bytes are inconsistent (wrong key or corruption).
    """
    pad_len = data[-1]
    if pad_len == 0 or pad_len > BLOCK_SIZE:
        raise ValueError("Invalid PKCS#7 padding")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Padding bytes inconsistent — wrong key?")
    return data[:-pad_len]


def encrypt_id_list(search_key: bytes, trapdoor: bytes, record_ids: list[int]) -> bytes:
    """
    Legacy helper retained so test_crypto.py continues to pass unchanged.
    Not used by the new linked-list index construction.
    """
    enc_key = _hmac_sha256(search_key, b"idlist:" + trapdoor)
    payload = json.dumps(record_ids).encode("utf-8")
    return _aes_cbc_encrypt(enc_key, payload)


def decrypt_id_list(search_key: bytes, trapdoor: bytes, ciphertext: bytes) -> list[int]:
    """
    Legacy helper retained so test_crypto.py continues to pass unchanged.
    Not used by the new linked-list construction.
    """
    enc_key = _hmac_sha256(search_key, b"idlist:" + trapdoor)
    plain   = _aes_cbc_decrypt(enc_key, ciphertext)
    return json.loads(plain.decode("utf-8"))