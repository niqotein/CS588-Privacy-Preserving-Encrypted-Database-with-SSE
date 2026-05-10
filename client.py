"""
client.py
---------
Client-side operations for the SSE-2 linked-list encrypted database.

This implements the SSE-2 construction of Curtmola et al. (CCS 2006).


client sends trapdoor → server traverses the linked
    list autonomously → server returns final record
    ciphertexts in ONE response.
    (Server does the entire search — correct SSE.)

Setup workflow:
    1. Load CSV dataset.
    2. Generate master key.
    3. Encrypt all records with per-record AES keys.
    4. Build plaintext inverted index (keyword → [record_ids]).
    5. For each keyword, call build_node_chain() to produce:
           - trapdoor_payload (K_1, A_1) stored in the index table
           - encrypted nodes {address: node_ciphertext} stored in node_store
    6. Upload trapdoor entries, node store, and encrypted records to server.

Search workflow:
    1. Client computes trapdoor T = HMAC(search_key, query_value).
    2. Client sends T to the server. ONE message.
    3. Server looks up (K_1, A_1) by T, traverses the linked list
       autonomously, collects record IDs, fetches ciphertexts.
    4. Server sends back {record_id: ciphertext, ...}. ONE response.
    5. Client decrypts each record and displays plaintext.

Usage:
    python client.py setup  --input data/patients.csv --column diagnosis
    python client.py search --query diabetes --column diagnosis
"""

import argparse
import csv
import json
import socket
import os
from collections import defaultdict

import crypto_utils


# ─── CONFIGURATION ────────────────────────────────────────────────────────────

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9999
KEY_FILE    = "master.key"
BUFFER_SIZE = 65536


# ══════════════════════════════════════════════════════════════════════════════
#  SETUP — data loading
# ══════════════════════════════════════════════════════════════════════════════

def load_csv(filepath: str) -> list[dict]:
    """Load a CSV file and return its rows as a list of dicts."""
    with open(filepath, newline="") as f:
        return list(csv.DictReader(f))


def build_inverted_index(records: list[dict], column: str) -> dict[str, list[int]]:
    """
    Build a plaintext inverted index mapping column values to record IDs.

    This structure is built entirely in client memory and never transmitted
    to the server in plaintext form.

    Args:
        records : List of record dicts from load_csv.
        column  : Name of the searchable column (e.g., "diagnosis").

    Returns:
        { column_value (lower-stripped) -> [record_id_1, record_id_2, ...] }
    """
    index = defaultdict(list)
    for row in records:
        value = row[column].strip().lower()
        rid   = int(row["patient_id"])
        index[value].append(rid)
    return dict(index)


def encrypt_all_records(master_key: bytes, records: list[dict]) -> dict[int, bytes]:
    """
    Encrypt every record with its own AES-256-CBC key.

    key_i      = HMAC(master_key, b"record:" + str(record_id))
    ciphertext = iv || AES-CBC(key_i, iv, pkcs7(json(row)))

    Returns:
        { record_id (int) -> ciphertext (bytes) }
    """
    encrypted = {}
    for row in records:
        rid     = int(row["patient_id"])
        rec_key = crypto_utils.derive_record_key(master_key, rid)
        encrypted[rid] = crypto_utils.encrypt_record(rec_key, dict(row))
    return encrypted


# ══════════════════════════════════════════════════════════════════════════════
#  SETUP — linked-list index construction  (SSE-2)
# ══════════════════════════════════════════════════════════════════════════════

def build_linked_list_index(
    master_key: bytes,
    column: str,
    plain_index: dict[str, list[int]]
) -> tuple[dict[bytes, tuple[bytes, bytes]], dict[bytes, bytes]]:
    """
    Build the SSE-2 encrypted linked-list index for one column.

    For each keyword w with matching record IDs [r_1, ..., r_n]:
        1. Compute trapdoor T_w = HMAC(search_key, w).
        2. Call build_node_chain(search_key, [r_1,...,r_n]) to produce:
               trapdoor_payload = (K_1, A_1)
               nodes            = { A_i: encrypted_node_i, ... }
        3. Store T_w → (K_1, A_1) in the trapdoor index.
        4. Accumulate all nodes into the global node store.

    The server stores:
        - trapdoor_index: T_w  →  (K_1, A_1)   one row per keyword
        - node_store:     A_i  →  node_ct_i     one row per record-keyword pair

    Args:
        master_key  : 32-byte master secret.
        column      : Searchable column name.
        plain_index : Output of build_inverted_index.

    Returns:
        trapdoor_index : { T_w (bytes) -> (K_1 bytes, A_1 bytes) }
        node_store     : { address (bytes) -> node_ciphertext (bytes) }
    """
    search_key     = crypto_utils.derive_search_key(master_key, column)
    trapdoor_index : dict[bytes, tuple[bytes, bytes]] = {}
    node_store     : dict[bytes, bytes]               = {}

    for keyword, record_ids in plain_index.items():
        trapdoor         = crypto_utils.generate_trapdoor(search_key, keyword)
        payload, nodes   = crypto_utils.build_node_chain(search_key, record_ids)
        trapdoor_index[trapdoor] = payload   # (K_1, A_1)
        node_store.update(nodes)             # add this keyword's nodes

    return trapdoor_index, node_store


def run_setup(csv_path: str, column: str):
    """
    Full setup pipeline: load → encrypt → build linked-list index → upload.

    After this function completes the server holds:
        - All encrypted records (opaque blobs keyed by record_id)
        - Trapdoor index: T_w → (K_1, A_1) for each keyword w
        - Node store:     A_i → encrypted node for each chain node

    The master key is saved to master.key on the client.
    The server holds no plaintext at any point.
    """
    print(f"[setup] Loading {csv_path} ...")
    records    = load_csv(csv_path)
    master_key = crypto_utils.generate_master_key()

    print(f"[setup] Encrypting {len(records)} records ...")
    enc_records = encrypt_all_records(master_key, records)

    print(f"[setup] Building SSE-2 linked-list index on column '{column}' ...")
    plain_index                  = build_inverted_index(records, column)
    trapdoor_index, node_store   = build_linked_list_index(
        master_key, column, plain_index
    )

    total_nodes = len(node_store)
    print(f"[setup] Index built: {len(trapdoor_index)} keywords, "
          f"{total_nodes} chain nodes.")

    print(f"[setup] Uploading to server ...")
    _upload(enc_records, trapdoor_index, node_store)

    print(f"[setup] Done. {len(records)} records uploaded.")

    with open(KEY_FILE, "wb") as f:
        f.write(master_key)
    print(f"[setup] Master key saved to {KEY_FILE} — keep this file safe.")


# ══════════════════════════════════════════════════════════════════════════════
#  SEARCH — single-round, server-side traversal
# ══════════════════════════════════════════════════════════════════════════════

def run_search(master_key: bytes, column: str, query_value: str):
    """
    SSE-2 search: client sends ONE trapdoor, server does ALL the work.

    Protocol:
        1. Client computes T = HMAC(search_key, query_value).
        2. Client sends T to server.  [ONE socket message]
        3. Server looks up (K_1, A_1) by T.
        4. Server traverses the linked list:
               decrypt node with K_i → get (record_id, K_{i+1}, A_{i+1})
               → fetch next node → repeat until NULL_ADDR sentinel.
        5. Server fetches encrypted records for all collected record_ids.
        6. Server sends { record_id: ciphertext, ... } back to client.
           [ONE socket response]
        7. Client decrypts each record locally and displays it.

    The client does NO work between steps 2 and 6.
    This is the correct SSE-2 requirement: search is performed by the server.

    Args:
        master_key  : 32-byte master secret (from master.key).
        column      : Column that was indexed during setup.
        query_value : Plaintext keyword to search for.
    """
    search_key = crypto_utils.derive_search_key(master_key, column)
    trapdoor   = crypto_utils.generate_trapdoor(search_key, query_value)

    print(f"[search] Sending trapdoor to server for '{query_value}' ...")
    result = _send_search(trapdoor)

    if not result:
        print("[search] No matching records found.")
        return

    print(f"[search] Server returned {len(result)} encrypted record(s). "
          f"Decrypting ...")

    for rid_str, ct_hex in result.items():
        rid      = int(rid_str)
        rec_key  = crypto_utils.derive_record_key(master_key, rid)
        record   = crypto_utils.decrypt_record(rec_key, bytes.fromhex(ct_hex))
        print(json.dumps(record, indent=2))


# ══════════════════════════════════════════════════════════════════════════════
#  NETWORK HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _upload(
    enc_records    : dict[int, bytes],
    trapdoor_index : dict[bytes, tuple[bytes, bytes]],
    node_store     : dict[bytes, bytes]
):
    """
    Upload all server-side data in three separate socket messages:
        1. upload_records   — { record_id: hex_ciphertext }
        2. upload_trapdoors — { hex_trapdoor: [hex_K1, hex_A1] }
        3. upload_nodes     — { hex_address:  hex_node_ciphertext }

    All byte values are hex-encoded for JSON transport.
    """
    # 1. Encrypted records
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((SERVER_HOST, SERVER_PORT))
        _send(s, {
            "cmd":  "upload_records",
            "data": {str(rid): ct.hex() for rid, ct in enc_records.items()}
        })
        _assert_ok(_recv(s), "upload_records")

    # 2. Trapdoor index  (trapdoor → (K_1, A_1))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((SERVER_HOST, SERVER_PORT))
        _send(s, {
            "cmd":  "upload_trapdoors",
            "data": {
                t.hex(): [k1.hex(), a1.hex()]
                for t, (k1, a1) in trapdoor_index.items()
            }
        })
        _assert_ok(_recv(s), "upload_trapdoors")

    # 3. Node store  (address → encrypted node ciphertext)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((SERVER_HOST, SERVER_PORT))
        _send(s, {
            "cmd":  "upload_nodes",
            "data": {addr.hex(): ct.hex() for addr, ct in node_store.items()}
        })
        _assert_ok(_recv(s), "upload_nodes")


def _send_search(trapdoor: bytes) -> dict | None:
    """
    Send trapdoor to server and receive the final encrypted records.

    The server performs the entire linked-list traversal autonomously.
    This is a single send/receive — no second round.

    Returns:
        { record_id_str: hex_ciphertext } or None if no match.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((SERVER_HOST, SERVER_PORT))
        _send(s, {"cmd": "search", "trapdoor": trapdoor.hex()})
        resp = _recv(s)

    records = resp.get("records")
    if not records:
        return None
    return records


def _assert_ok(resp: dict, operation: str):
    """Raise an error if the server response is not OK."""
    if resp.get("status") != "ok":
        raise RuntimeError(f"{operation} failed: {resp}")


def _send(sock: socket.socket, message: dict):
    """Send a length-prefixed JSON message over a socket."""
    data   = json.dumps(message).encode("utf-8")
    length = len(data).to_bytes(4, "big")
    sock.sendall(length + data)


def _recv(sock: socket.socket) -> dict:
    """Receive a length-prefixed JSON message from a socket."""
    raw_len = _recv_exactly(sock, 4)
    length  = int.from_bytes(raw_len, "big")
    data    = _recv_exactly(sock, length)
    return json.loads(data.decode("utf-8"))


def _recv_exactly(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from a socket, blocking until complete."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed before all bytes received")
        buf += chunk
    return buf


# ══════════════════════════════════════════════════════════════════════════════
#  CLI ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def main():
    """
    Command-line interface.

    Examples:
        python client.py setup  --input data/patients.csv --column diagnosis
        python client.py search --query diabetes --column diagnosis
    """
    parser = argparse.ArgumentParser(
        description="SSE-2 Client — Privacy-Preserving Encrypted Database"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("setup",  help="Encrypt dataset and build linked-list index")
    sp.add_argument("--input",  required=True, help="Path to CSV file")
    sp.add_argument("--column", required=True, help="Column to make searchable")

    sr = sub.add_parser("search", help="Search via SSE-2 trapdoor")
    sr.add_argument("--query",  required=True, help="Keyword to search for")
    sr.add_argument("--column", required=True, help="Column that was indexed")

    args = parser.parse_args()

    if args.cmd == "setup":
        run_setup(args.input, args.column)

    elif args.cmd == "search":
        if not os.path.exists(KEY_FILE):
            print(f"[error] {KEY_FILE} not found. Run setup first.")
            return
        with open(KEY_FILE, "rb") as f:
            master_key = f.read()
        run_search(master_key, args.column, args.query)


if __name__ == "__main__":
    main()