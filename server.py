"""
server.py
---------
Server-side process for the SSE-2 linked-list encrypted database.

The server is an honest-but-curious (HBC) adversary: it follows the
protocol exactly but observes everything it stores and receives.

trapdoor_index stores    trapdoor → (K_1, A_1).
        node_store stores        address  → encrypted_node.
        On search, the server looks up (K_1, A_1), then autonomously
        traverses the linked list: decrypt node → get (record_id,
        K_{i+1}, A_{i+1}) → fetch next node → repeat until NULL_ADDR.
        Server collects all record_ids, fetches ciphertexts, returns
        everything.  Client is NOT in the loop.  Correct SSE-2.

sqlite3 schema:
    encrypted_records:  record_id INTEGER PK  →  ciphertext BLOB
    trapdoor_index:     trapdoor  BLOB PK      →  first_key BLOB, first_addr BLOB
    node_store:         address   BLOB PK      →  node_ciphertext BLOB

Usage:
    python server.py
    python server.py --port 9999 --db server_store.db
"""

import argparse
import json
import socket
import sqlite3
import os

import crypto_utils   # needed for decrypt_node and sentinel constants


# ─── CONFIGURATION ────────────────────────────────────────────────────────────

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9999
DEFAULT_DB   = "server_store.db"


# ══════════════════════════════════════════════════════════════════════════════
#  DATABASE LAYER
# ══════════════════════════════════════════════════════════════════════════════

def init_db(db_path: str) -> sqlite3.Connection:
    """
    Initialise the server-side sqlite3 database and create all tables.

    Three tables:
        encrypted_records — opaque record ciphertexts keyed by integer ID.
        trapdoor_index    — maps each trapdoor to the first (key, address)
                            of its keyword's linked list.
        node_store        — maps each node address to its encrypted node blob.

    The server never interprets any BLOB value.  Everything is stored and
    retrieved as raw bytes.
    """
    conn = sqlite3.connect(db_path)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS encrypted_records (
            record_id  INTEGER PRIMARY KEY,
            ciphertext BLOB NOT NULL
        )""")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS trapdoor_index (
            trapdoor   BLOB PRIMARY KEY,
            first_key  BLOB NOT NULL,
            first_addr BLOB NOT NULL
        )""")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS node_store (
            address          BLOB PRIMARY KEY,
            node_ciphertext  BLOB NOT NULL
        )""")

    conn.commit()
    return conn


# ── storage helpers ───────────────────────────────────────────────────────────

def store_records(conn: sqlite3.Connection, enc_records: dict[int, bytes]):
    """
    Store encrypted record ciphertexts.

    Args:
        enc_records : { record_id (int) -> ciphertext (bytes) }
    """
    conn.executemany(
        "INSERT OR REPLACE INTO encrypted_records (record_id, ciphertext) "
        "VALUES (?, ?)",
        enc_records.items()
    )
    conn.commit()


def store_trapdoors(
    conn: sqlite3.Connection,
    trapdoor_index: dict[bytes, tuple[bytes, bytes]]
):
    """
    Store the trapdoor index.

    Args:
        trapdoor_index : { trapdoor (bytes) -> (K_1 bytes, A_1 bytes) }
    """
    conn.executemany(
        "INSERT OR REPLACE INTO trapdoor_index "
        "(trapdoor, first_key, first_addr) VALUES (?, ?, ?)",
        [(t, k1, a1) for t, (k1, a1) in trapdoor_index.items()]
    )
    conn.commit()


def store_nodes(conn: sqlite3.Connection, node_store: dict[bytes, bytes]):
    """
    Store the encrypted linked-list nodes.

    Args:
        node_store : { address (bytes) -> node_ciphertext (bytes) }
    """
    conn.executemany(
        "INSERT OR REPLACE INTO node_store (address, node_ciphertext) "
        "VALUES (?, ?)",
        node_store.items()
    )
    conn.commit()


# ── retrieval helpers ─────────────────────────────────────────────────────────

def lookup_trapdoor(
    conn: sqlite3.Connection, trapdoor: bytes
) -> tuple[bytes, bytes] | None:
    """
    Look up the first (key, address) for a trapdoor.

    Returns (K_1, A_1) or None if the trapdoor is not in the index.
    The server learns the search pattern (whether this trapdoor was seen
    before) and nothing else at this step.
    """
    row = conn.execute(
        "SELECT first_key, first_addr FROM trapdoor_index WHERE trapdoor = ?",
        (trapdoor,)
    ).fetchone()
    return (row[0], row[1]) if row else None


def fetch_node(conn: sqlite3.Connection, address: bytes) -> bytes | None:
    """
    Fetch an encrypted node ciphertext by address.

    Returns the node ciphertext or None if not found.
    """
    row = conn.execute(
        "SELECT node_ciphertext FROM node_store WHERE address = ?",
        (address,)
    ).fetchone()
    return row[0] if row else None


def fetch_record(conn: sqlite3.Connection, record_id: int) -> bytes | None:
    """
    Fetch a single encrypted record ciphertext by record ID.

    Returns the ciphertext or None if not found.
    """
    row = conn.execute(
        "SELECT ciphertext FROM encrypted_records WHERE record_id = ?",
        (record_id,)
    ).fetchone()
    return row[0] if row else None


# ══════════════════════════════════════════════════════════════════════════════
#  LINKED-LIST TRAVERSAL  (server-side, autonomous)
# ══════════════════════════════════════════════════════════════════════════════

def traverse_chain(
    conn: sqlite3.Connection,
    first_key: bytes,
    first_addr: bytes
) -> dict[int, bytes]:
    """
    Traverse the encrypted linked list and return all matching records.

    This is the core of the SSE-2 server-side search.  The server starts
    with (K_1, A_1) from the trapdoor lookup, then:

        1. Fetch node at address A_i from node_store.
        2. Decrypt node with K_i  →  (record_id, K_{i+1}, A_{i+1}).
        3. Fetch the encrypted record for record_id from encrypted_records.
        4. If A_{i+1} == NULL_ADDR: stop.  Else set i = i+1 and repeat.

    The client is not contacted at any step.

    Args:
        conn        : Open sqlite3 connection.
        first_key   : K_1 — key to decrypt the first node.
        first_addr  : A_1 — address of the first node.

    Returns:
        { record_id (int) -> record_ciphertext (bytes) }
        Empty dict if the chain is empty (keyword matched nothing) or
        if first_addr is the null sentinel.
    """
    results: dict[int, bytes] = {}

    # An empty chain is signalled by first_addr == NULL_ADDR
    if first_addr == crypto_utils.NULL_ADDR:
        return results

    current_key  = first_key
    current_addr = first_addr

    while current_addr != crypto_utils.NULL_ADDR:
        # Step 1: fetch encrypted node
        node_ct = fetch_node(conn, current_addr)
        if node_ct is None:
            # Corrupt or incomplete upload — stop gracefully
            print(f"[server] WARNING: node at address "
                  f"{current_addr.hex()[:16]}... not found. "
                  f"Stopping traversal.")
            break

        # Step 2: decrypt node to get record_id and pointer to next
        record_id, next_key, next_addr = crypto_utils.decrypt_node(
            current_key, node_ct
        )

        # Step 3: fetch the encrypted record for this node's record_id
        rec_ct = fetch_record(conn, record_id)
        if rec_ct is not None:
            results[record_id] = rec_ct

        # Step 4: advance the pointer
        current_key  = next_key
        current_addr = next_addr

    return results


# ══════════════════════════════════════════════════════════════════════════════
#  SOCKET PROTOCOL HANDLER
# ══════════════════════════════════════════════════════════════════════════════

def _handle_client(conn_sock: socket.socket, db_conn: sqlite3.Connection):
    """
    Handle one client connection.

    Commands:
        upload_records   — store encrypted record blobs.
        upload_trapdoors — store trapdoor → (K_1, A_1) mapping.
        upload_nodes     — store encrypted linked-list nodes.
        search           — receive trapdoor, traverse linked list,
                           return record ciphertexts.  ONE round.
    """
    msg = _recv(conn_sock)
    cmd = msg.get("cmd")

    # ── setup commands ────────────────────────────────────────────────────────

    if cmd == "upload_records":
        enc_records = {
            int(k): bytes.fromhex(v)
            for k, v in msg["data"].items()
        }
        store_records(db_conn, enc_records)
        _send(conn_sock, {"status": "ok"})
        print(f"[server] Stored {len(enc_records)} encrypted records.")

    elif cmd == "upload_trapdoors":
        trapdoor_index = {
            bytes.fromhex(t): (bytes.fromhex(k1), bytes.fromhex(a1))
            for t, (k1, a1) in msg["data"].items()
        }
        store_trapdoors(db_conn, trapdoor_index)
        _send(conn_sock, {"status": "ok"})
        print(f"[server] Stored {len(trapdoor_index)} trapdoor entries.")

    elif cmd == "upload_nodes":
        node_store = {
            bytes.fromhex(addr): bytes.fromhex(ct)
            for addr, ct in msg["data"].items()
        }
        store_nodes(db_conn, node_store)
        _send(conn_sock, {"status": "ok"})
        print(f"[server] Stored {len(node_store)} chain nodes.")

    # ── search command ────────────────────────────────────────────────────────

    elif cmd == "search":
        trapdoor = bytes.fromhex(msg["trapdoor"])

        # Look up the entry point of the linked list for this trapdoor
        entry = lookup_trapdoor(db_conn, trapdoor)

        if entry is None:
            # Trapdoor not found — keyword is not in the index
            _send(conn_sock, {"status": "ok", "records": {}})
            print(f"[server] Search: trapdoor not found (no match).")
            return

        first_key, first_addr = entry

        # Traverse the linked list autonomously — NO client involvement
        print(f"[server] Traversing linked list ...")
        records = traverse_chain(db_conn, first_key, first_addr)

        print(f"[server] Traversal complete: {len(records)} record(s) found.")

        _send(conn_sock, {
            "status":  "ok",
            "records": {str(rid): ct.hex() for rid, ct in records.items()}
        })

    else:
        _send(conn_sock, {"status": "error", "msg": f"Unknown command: {cmd}"})


# ══════════════════════════════════════════════════════════════════════════════
#  SOCKET HELPERS
# ══════════════════════════════════════════════════════════════════════════════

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
#  MAIN SERVER LOOP
# ══════════════════════════════════════════════════════════════════════════════

def run_server(host: str, port: int, db_path: str):
    """
    Start the server: initialise DB, bind socket, accept connections.

    Single-threaded: handles one client connection at a time.
    Runs until Ctrl-C.
    """
    db_conn = init_db(db_path)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(1)
        print(f"[server] Listening on {host}:{port} | DB: {db_path}")
        try:
            while True:
                conn_sock, addr = s.accept()
                print(f"[server] Connection from {addr}")
                with conn_sock:
                    try:
                        _handle_client(conn_sock, db_conn)
                    except (ConnectionError, EOFError):
                        pass
        except KeyboardInterrupt:
            print("[server] Shutting down.")
    db_conn.close()


# ══════════════════════════════════════════════════════════════════════════════
#  CLI ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def main():
    """
    Start the SSE-2 server.

    Usage:
        python server.py
        python server.py --port 9999 --db server_store.db
    """
    parser = argparse.ArgumentParser(
        description="SSE-2 Server — Honest-But-Curious Encrypted Storage"
    )
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", default=DEFAULT_PORT, type=int)
    parser.add_argument("--db",   default=DEFAULT_DB)
    args = parser.parse_args()
    run_server(args.host, args.port, args.db)


if __name__ == "__main__":
    main()