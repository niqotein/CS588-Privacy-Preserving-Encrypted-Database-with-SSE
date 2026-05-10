# CS588: Privacy-Preserving Encrypted Database (SSE-2)

A toy implementation of Symmetric Searchable Encryption (SSE-2) applied to a
single-table database, based on the linked-list construction of Curtmola et al.

The client stores encrypted records on an untrusted server and can search them
by keyword — without the server ever learning the query content or record data.
The server performs the entire search autonomously from a single trapdoor token;
the client is not involved between sending the trapdoor and receiving results.

Based on: Curtmola et al., *Searchable Symmetric Encryption: Improved
Definitions and Efficient Constructions*, ACM CCS 2006 — Figure 1 (SSE-2).

---

## Project Structure

```
sse_project/
├── crypto_utils.py     # Crypto primitives: AES, HMAC, key derivation,
│                       # build_node_chain, decrypt_node
├── client.py           # Setup (linked-list index) and single-round search
├── server.py           # Autonomous chain traversal — the HBC server process
├── data/
│   └── patients.csv    # 500-row synthetic patient dataset
├── tests/
│   └── test_crypto.py  # 13 unit tests for crypto_utils.py
├── design.md           # Full data structure and protocol specification
└── README.md
```

---

## How SSE-2 Works (linked-list construction)

During **setup**, the client builds an encrypted linked list per keyword:

- Each node contains: `record_id || K_{next} || A_{next}` encrypted under a fresh key.
- The trapdoor for keyword `w` gives the server `(K_1, A_1)` — the key and
  address of the first node in the chain.
- The server stores three tables: `encrypted_records`, `trapdoor_index`, `node_store`.

During **search**, the client sends one trapdoor. The server:
1. Looks up `(K_1, A_1)` from `trapdoor_index`.
2. Decrypts the first node → gets `(record_id, K_2, A_2)`.
3. Fetches the next node, decrypts with `K_2` → repeat until null sentinel.
4. Returns all matching record ciphertexts in one response.

The client decrypts the results locally. **No client work happens mid-search.**

---

## Setup

```bash
# 1. Enter project directory
cd sse_project

# 2. Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate        # Linux/macOS
# venv\Scripts\activate         # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Verify crypto library
python3 -c "
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os; key = os.urandom(32); print('cryptography library: OK')
"

# 5. Generate sample dataset (if not already present)
python3 generate_data.py
```

---

## Usage

```bash
# Terminal 1 — start the server
python3 server.py
```

```bash
# Terminal 2 — run setup (encrypt records and build linked-list index)
python3 client.py setup --input data/patients.csv --column diagnosis

# Run searches — server traverses the chain autonomously
python3 client.py search --query diabetes --column diagnosis
python3 client.py search --query hypertension --column diagnosis
python3 client.py search --query cancer --column diagnosis   # not in dataset
```

```bash
# Terminal 3 — inspect what the server actually stores (all opaque bytes)
python3 -c "
import sqlite3
conn = sqlite3.connect('server_store.db')
print('Records:',   conn.execute('SELECT COUNT(*) FROM encrypted_records').fetchone()[0])
print('Trapdoors:', conn.execute('SELECT COUNT(*) FROM trapdoor_index').fetchone()[0])
print('Nodes:',     conn.execute('SELECT COUNT(*) FROM node_store').fetchone()[0])

row = conn.execute('SELECT * FROM trapdoor_index LIMIT 1').fetchone()
print('Sample trapdoor (hex):', row[0].hex()[:32], '...')
print('Sample K_1 (hex):',     row[1].hex()[:32], '...')
print('Sample A_1 (hex):',     row[2].hex()[:32], '...')

row = conn.execute('SELECT * FROM node_store LIMIT 1').fetchone()
print('Sample node addr (hex):', row[0].hex()[:32], '...')
print('Sample node ct   (hex):', row[1].hex()[:32], '...')
conn.close()
"
```

---

## Running Tests

```bash
python3 -m pytest tests/ -v
```

All 13 tests should pass. The test suite covers AES round-trip, key
derivation domain separation, trapdoor determinism, PKCS#7 padding,
and ID list encryption (legacy functions retained for test compatibility).

---

## Automated Run

```bash
chmod +x run_all.sh
./run_all.sh          # setup + searches + tests
./run_all.sh --bench  # also runs benchmark
```

---

## Security Model

- **Server threat model:** Honest-but-curious. Follows the protocol but
  observes all stored and transmitted data.
- **Leakage:** Search pattern (repeated trapdoors) + access pattern (chain
  length / number of results). Everything else is computationally hidden.
- **Server autonomy:** The server performs the entire search from a single
  trapdoor — no client involvement mid-search. This is the SSE-2 requirement.
- **NOT in scope:** Range queries, multi-table joins, dynamic updates,
  multi-user access control.

---

## Dependencies

- `cryptography` >= 3.0 (PyCA) — AES-256-CBC and HMAC-SHA256
- `pytest` — test runner
- `sqlite3`, `socket`, `json`, `csv` — Python stdlib
