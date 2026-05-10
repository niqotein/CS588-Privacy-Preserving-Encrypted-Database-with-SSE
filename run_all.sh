#!/usr/bin/env bash
set -euo pipefail

PY=python3
VENV_DIR=venv
REQ=requirements.txt
DB=server_store.db
MASTER=master.key
LOG=server.log

# ── clean old state ────────────────────────────────────────────────────────────
# Important: old DB schema (encrypted_index) is incompatible with the new
# linked-list schema (trapdoor_index, node_store). Always start clean.
rm -f "$DB" "$MASTER" "$LOG"

# ── virtual environment ────────────────────────────────────────────────────────
if [ ! -d "$VENV_DIR" ]; then
  echo "[*] Creating venv..."
  $PY -m venv "$VENV_DIR"
fi

echo "[*] Activating venv and installing dependencies..."
# shellcheck source=/dev/null
source "$VENV_DIR/bin/activate"
pip install -q -r "$REQ"

# ── start server ───────────────────────────────────────────────────────────────
echo "[*] Starting server..."
"$PY" server.py --db "$DB" >"$LOG" 2>&1 &
SERVER_PID=$!
echo "    Server PID: $SERVER_PID"

# wait for server to accept connections
echo "[*] Waiting for server to be ready..."
for i in $(seq 1 30); do
  if $PY -c "import socket; s=socket.socket(); s.settimeout(1); s.connect(('127.0.0.1', 9999)); s.close()" 2>/dev/null; then
    sleep 0.5
    echo "    Server is ready."
    break
  fi
  if [ "$i" -eq 30 ]; then
    echo "[!] Server failed to start. Check $LOG"
    kill "$SERVER_PID" || true
    exit 1
  fi
  sleep 0.3
done

# ── setup ──────────────────────────────────────────────────────────────────────
echo "[*] Running setup (SSE-2 linked-list index build and upload)..."
"$PY" client.py setup --input data/patients.csv --column diagnosis

# confirm server stored what we expect
echo "[*] Verifying server storage..."
$PY -c "
import sqlite3, sys
conn = sqlite3.connect('$DB')
records   = conn.execute('SELECT COUNT(*) FROM encrypted_records').fetchone()[0]
trapdoors = conn.execute('SELECT COUNT(*) FROM trapdoor_index').fetchone()[0]
nodes     = conn.execute('SELECT COUNT(*) FROM node_store').fetchone()[0]
conn.close()
print(f'    encrypted_records : {records}')
print(f'    trapdoor_index    : {trapdoors}')
print(f'    node_store        : {nodes}')
if records == 0 or trapdoors == 0 or nodes == 0:
    print('[!] Storage verification failed.')
    sys.exit(1)
print('    Storage OK.')
"

# ── searches ───────────────────────────────────────────────────────────────────
echo "[*] Running sample searches..."

echo "--- search: diabetes ---"
"$PY" client.py search --query diabetes --column diagnosis | head -25
echo "    (showing first 25 lines)"

echo "--- search: hypertension ---"
"$PY" client.py search --query hypertension --column diagnosis | head -10
echo "    (showing first 10 lines)"

echo "--- search: cancer (not in dataset) ---"
"$PY" client.py search --query cancer --column diagnosis

# ── unit tests ─────────────────────────────────────────────────────────────────
echo "[*] Running unit tests..."
"$PY" -m pytest tests/ -q

# ── optional benchmark ─────────────────────────────────────────────────────────
if [ "${1:-}" = "--bench" ]; then
  echo "[*] Running benchmark..."
  "$PY" benchmark.py
fi

# ── shutdown ───────────────────────────────────────────────────────────────────
echo "[*] Shutting down server..."
kill "$SERVER_PID" || true
wait "$SERVER_PID" 2>/dev/null || true

echo ""
echo "[+] All done."
echo "    Server log : $LOG"
echo "    Database   : $DB  (delete before re-running setup)"
