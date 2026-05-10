# Manual Steps to Run the Project

## Option 1: Automated Script (Recommended)

```bash
chmod +x run_all.sh
./run_all.sh
```

Runs setup, searches, and unit tests in sequence. Add `--bench` for benchmarks:

```bash
./run_all.sh --bench
```

---

## Option 2: Manual Steps

### Step 1: Activate Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Or if venv already exists:

```bash
source venv/bin/activate
```

### Step 2: Clean any old state

If you have run a previous version of the project, delete the old database
and key — the schema has changed and they are incompatible:

```bash
rm -f server_store.db master.key server.log
```

### Step 3: Start the Server (separate terminal)

```bash
python3 server.py
```

Expected output:
```
[server] Listening on 127.0.0.1:9999 | DB: server_store.db
```

### Step 4: Run Setup (encrypt records and build linked-list index)

In another terminal:

```bash
source venv/bin/activate
python3 client.py setup --input data/patients.csv --column diagnosis
```

Expected output:
```
[setup] Loading data/patients.csv ...
[setup] Encrypting 500 records ...
[setup] Building SSE-2 linked-list index on column 'diagnosis' ...
[setup] Index built: 20 keywords, 500 chain nodes.
[setup] Uploading to server ...
[setup] Done. 500 records uploaded.
[setup] Master key saved to master.key — keep this file safe.
```

And in the server terminal:
```
[server] Stored 500 encrypted records.
[server] Stored 20 trapdoor entries.
[server] Stored 500 chain nodes.
```

### Step 5: Run Searches

```bash
python3 client.py search --query diabetes --column diagnosis
python3 client.py search --query hypertension --column diagnosis
python3 client.py search --query cancer --column diagnosis
```

For a successful search the server terminal will show:
```
[server] Traversing linked list ...
[server] Traversal complete: 36 record(s) found.
```

This confirms the server is performing the full traversal autonomously —
the client sends one trapdoor and receives final results in one response
with no involvement mid-search.

### Step 6: Inspect Server Storage

Verify the server holds only opaque bytes:

```bash
python3 -c "
import sqlite3
conn = sqlite3.connect('server_store.db')
print('Records:',   conn.execute('SELECT COUNT(*) FROM encrypted_records').fetchone()[0])
print('Trapdoors:', conn.execute('SELECT COUNT(*) FROM trapdoor_index').fetchone()[0])
print('Nodes:',     conn.execute('SELECT COUNT(*) FROM node_store').fetchone()[0])
row = conn.execute('SELECT * FROM node_store LIMIT 1').fetchone()
print('Sample node address:', row[0].hex()[:32], '...')
print('Sample node ct:',      row[1].hex()[:32], '...')
conn.close()
"
```

Expected: 500 records, 20 trapdoors, 500 nodes — all values opaque hex.

### Step 7: Run Unit Tests

```bash
python3 -m pytest tests/ -v
```

Expected: 13 tests passing, 0 failed.

### Step 8: Optional — Run Benchmark

Start a fresh server, then:

```bash
python3 benchmark.py
```

### Step 9: Cleanup

```bash
rm -f server_store.db master.key server.log
```

---

## File Inventory After Running

- `server_store.db` — SQLite database with encrypted records, trapdoor index, node store
- `master.key` — Master encryption key (client-side only, never sent to server)
- `server.log` — Server output log (only when using run_all.sh)

---

## Troubleshooting

**"Connection refused":**
Server is not running. Start it in Terminal 1 first.

**`OperationalError: no such table: trapdoor_index`:**
Old database from a previous version. Run `rm -f server_store.db` and restart the server.

**`KeyError` during traversal:**
File mismatch — ensure all three of `client.py`, `server.py`, `crypto_utils.py`
are the new linked-list versions. Verify with:
```bash
python3 -c "import crypto_utils; print(hasattr(crypto_utils, 'build_node_chain'))"
# should print: True
```

**"No matching records found" on diabetes:**
Setup was not run, or `master.key` is missing. Re-run setup.

**pytest not found:**
```bash
source venv/bin/activate
pip install pytest
```
