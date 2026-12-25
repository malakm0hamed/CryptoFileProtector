"""
Measures protect / recover time for different file sizes (useful for the Results slides).
Usage:  python benchmark.py        -> prints a table and writes benchmark_results.csv
"""
import csv
import os
import tempfile
import time

from key_manager import generate_rsa_keys, generate_symmetric_keys
from main_controller import protect_file, recover_and_verify_file

SIZES = {"10 KB": 10 * 1024, "100 KB": 100 * 1024, "1 MB": 1024 * 1024, "10 MB": 10 * 1024 * 1024}


def main():
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        pub, priv = generate_rsa_keys(os.path.join(tmp, "Keys"))
        for label, size in SIZES.items():
            src = os.path.join(tmp, f"data_{size}.txt")
            with open(src, "wb") as f:
                f.write(os.urandom(size))
            sec = src + ".sec"

            t0 = time.perf_counter()
            protect_file(src, sec, pub, generate_symmetric_keys())
            t1 = time.perf_counter()
            result = recover_and_verify_file(sec, priv, output_dir=tmp)
            t2 = time.perf_counter()

            rows.append({
                "file_size": label,
                "protect_ms": round((t1 - t0) * 1000, 2),
                "recover_verify_ms": round((t2 - t1) * 1000, 2),
                "sec_size_kb": round(os.path.getsize(sec) / 1024, 1),
                "integrity": result["status"],
            })

    header = ["file_size", "protect_ms", "recover_verify_ms", "sec_size_kb", "integrity"]
    print(" | ".join(f"{h:>18}" for h in header))
    for r in rows:
        print(" | ".join(f"{str(r[h]):>18}" for h in header))

    with open("benchmark_results.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)
    print("\nSaved: benchmark_results.csv")


if __name__ == "__main__":
    main()
