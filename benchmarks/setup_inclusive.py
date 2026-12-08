#!/usr/bin/env python3
"""Validate measured payloads, report DHPVSS crossovers, and export paper data."""
import argparse
import csv
import hashlib
import json
from pathlib import Path

SCHEMES = ("I", "II", "DHPVSS", "Illusi")
FIELDS = ("scheme,n,slots,t,committee,setup_public_bytes,setup_private_bytes,"
          "ceremony_extra_bytes,setup_total_bytes,share_bytes,reconstruction_bytes,"
          "e2e_instance_bytes,checked_instances").split(",")


def load(paths):
    cases = {}
    for path in paths:
        with path.open(newline="") as handle:
            for item in csv.DictReader(handle):
                row = {key: item[key] if key == "scheme" else int(item[key]) for key in FIELDS}
                name, n, t = row["scheme"], row["n"], row["t"]
                assert n >= 3 and t == n // 2 + 1 and row["checked_instances"] > 0
                slots = 1 << n.bit_length() if name == "II" else n
                assert row["slots"] == slots
                committee = row["committee"]
                assert committee > 0 if name == "I" else committee == 0
                expected = {
                    "I": (committee * (48 * t + 48 * n) + 48 * n, 32 * committee * n, 0, 288, 208 * t),
                    "II": (96 * n * (slots + 4) + 96 * slots + 48 * (slots + 1) + 576, 0, 400, 2464, 48 * t),
                    "DHPVSS": (160 * n + 48, 0, 0, 48 * n + 160, 208 * t),
                    "Illusi": (48 * (n + 3), 0, 0, 288 * n + 48, 144 * t),
                }[name]
                actual = tuple(row[key] for key in ("setup_public_bytes", "setup_private_bytes",
                               "ceremony_extra_bytes", "share_bytes", "reconstruction_bytes"))
                assert actual == expected, (name, n, actual, expected)
                assert row["setup_total_bytes"] == sum(actual[:3])
                assert row["e2e_instance_bytes"] == sum(actual[3:])
                key = (n, name)
                assert key not in cases, f"duplicate case: {key}"
                cases[key] = row
    assert cases, "empty measurements"
    for n, _ in cases:
        assert all((n, name) in cases for name in ("DHPVSS", "I", "II")), f"incomplete run at n={n}"
    return cases


def crossover(row, baseline, instance_key):
    """First positive integer M that offsets the extra setup; None if it cannot."""
    saving = baseline[instance_key] - row[instance_key]
    if saving <= 0:
        return None
    extra = row["setup_total_bytes"] - baseline["setup_total_bytes"]
    first = max(1, -(-extra // saving))
    assert extra <= first * saving
    assert first == 1 or extra > (first - 1) * saving
    return first


def export_paper(cases, paths, output):
    selected = {name: cases[(256, name)] for name in SCHEMES}
    counts = [2**power for power in range(1, 16, 2)]
    points = []
    for count in counts:
        point = {"instances": count}
        for name, row in selected.items():
            total = row["setup_total_bytes"] + count * row["e2e_instance_bytes"]
            point[name + "_bytes"] = total
            point[name + "_MiB"] = f"{total / 2**20:.12f}"
        points.append(point)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=points[0])
        writer.writeheader()
        writer.writerows(points)
    metadata = {
        "n": 256, "t": selected["I"]["t"],
        "committee_size": selected["I"]["committee"],
        "silent_domain_slots": selected["II"]["slots"],
        "instance_counts": counts,
        "model": "One setup plus M sharing-and-reconstruction payloads; public data once, private deliveries individually.",
        "exclusions": "identities, framing, signatures, secure-channel overhead, retries, broadcast replication, consensus",
        "setup_note": "I includes Feldman encoded-share publications; II includes the CRS and one 400-byte ceremony evidence record; Illusi includes three bases and n public keys.",
        "sources": {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths},
        "payload_bytes": {name: {"setup": row["setup_total_bytes"], "complete_instance": row["e2e_instance_bytes"]}
                          for name, row in selected.items()},
        "checked_instances": {name: row["checked_instances"] for name, row in selected.items()},
    }
    output.with_suffix(".json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(f"Wrote {len(points)} cumulative points to {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path, help="measurement CSV files")
    parser.add_argument("--paper-data", type=Path, help="export the four-scheme n=256 CSV and provenance JSON")
    args = parser.parse_args()
    cases = load(args.inputs)
    print("n  scheme  setup_KiB  instance_KiB  full_crossover  sharing_crossover")
    for (n, name), row in sorted(cases.items()):
        if name == "DHPVSS":
            continue
        base = cases[(n, "DHPVSS")]
        full = crossover(row, base, "e2e_instance_bytes")
        sharing = crossover(row, base, "share_bytes")
        print(f"{n:3d}  {name:>6s}  {row['setup_total_bytes']/1024:10.3f}  "
              f"{row['e2e_instance_bytes']/1024:12.3f}  "
              f"{str(full) if full is not None else 'never':>14s}  "
              f"{str(sharing) if sharing is not None else 'never':>17s}")
    if args.paper_data:
        export_paper(cases, args.inputs, args.paper_data)
    print("PASS: payload formulas and crossover boundaries checked at M-1 and M.")


if __name__ == "__main__":
    main()
