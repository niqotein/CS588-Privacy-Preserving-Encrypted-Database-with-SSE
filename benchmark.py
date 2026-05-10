"""benchmark tools: measure setup and search latency (sample script)."""



import time
import csv
import socket
import json
import os
import crypto_utils
from client import (
    load_csv, build_inverted_index,
    encrypt_all_records, encrypt_index, _upload,
    _send_search, _send_fetch, _send, _recv
)
from server import init_db, store_index, store_records

SIZES = [100, 500, 1000, 5000, 10000]
DATA_FILE = "data/patients.csv"
COLUMN = "diagnosis"
SEARCH_TERM = "diabetes"
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9999


def reset_server_db():
    """Tell server to wipe its DB between benchmark runs."""
    # Simplest approach: directly reset via a fresh DB connection
    # Since server holds the DB open, we use a separate reset command
    # For benchmark purposes we restart with a clean DB each run
    pass


def generate_large_csv(n: int, source_file: str, out_file: str):
    """
    Generate a CSV of exactly n rows by cycling through the source data.
    Writes to out_file.
    """
    with open(source_file, newline="") as f:
        rows = list(csv.DictReader(f))

    fieldnames = list(rows[0].keys())
    with open(out_file, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for i in range(n):
            row = dict(rows[i % len(rows)])
            row["patient_id"] = str(i + 1)
            writer.writerow(row)


def run_benchmark(n: int) -> dict:
    csv_file = f"data/bench_{n}.csv"
    db_file  = f"bench_{n}.db"

    print(f"\n[bench] n={n}")

    # Generate data
    generate_large_csv(n, DATA_FILE, csv_file)
    records = load_csv(csv_file)
    mk = crypto_utils.generate_master_key()

    # --- Measure setup time ---
    t0 = time.perf_counter()
    enc_records  = encrypt_all_records(mk, records)
    plain_index  = build_inverted_index(records, COLUMN)
    enc_index    = encrypt_index(mk, COLUMN, plain_index)
    _upload(enc_records, enc_index)
    setup_time = time.perf_counter() - t0
    print(f"  Setup time : {setup_time:.3f}s  ({n} records, {len(enc_index)} index entries)")

    # --- Measure search latency (average of 5 runs) ---
    sk = crypto_utils.derive_search_key(mk, COLUMN)
    trapdoor = crypto_utils.generate_trapdoor(sk, SEARCH_TERM)
    latencies = []
    for _ in range(5):
        t0 = time.perf_counter()
        enc_ids = _send_search(trapdoor)
        if enc_ids:
            record_ids = crypto_utils.decrypt_id_list(sk, trapdoor, enc_ids)
            _send_fetch(record_ids)
        latencies.append(time.perf_counter() - t0)

    avg_latency = sum(latencies) / len(latencies)
    print(f"  Search latency (avg 5 runs): {avg_latency*1000:.1f}ms")

    # Cleanup
    os.remove(csv_file)

    return {
        "n": n,
        "setup_s": round(setup_time, 3),
        "search_ms": round(avg_latency * 1000, 1),
        "index_entries": len(enc_index),
    }


def print_results_table(results: list[dict]):
    print("\n" + "="*60)
    print(f"{'Records':>10} {'Index Entries':>15} {'Setup (s)':>12} {'Search (ms)':>13}")
    print("-"*60)
    for r in results:
        print(f"{r['n']:>10} {r['index_entries']:>15} {r['setup_s']:>12.3f} {r['search_ms']:>13.1f}")
    print("="*60)


if __name__ == "__main__":
    print("SSE Benchmark — ensure server.py is running first")
    print(f"Testing sizes: {SIZES}")
    results = []
    for n in SIZES:
        results.append(run_benchmark(n))
    print_results_table(results)
    print("\nBenchmark complete.")