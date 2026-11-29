import argparse
import csv
import math
import statistics
from pathlib import Path


METRICS = (
    "handshake_ns",
    "sent_bytes",
    "received_bytes",
    "total_bytes",
)

ENV_FIELDS = (
    "go_version",
    "goos",
    "goarch",
)

NS_PER_MS = 1_000_000


def load_batch(path, expected_group):
    with path.open(newline="", encoding="utf-8") as source:
        rows = list(csv.DictReader(source))

    if not rows:
        raise ValueError(f"{path}: no observations")

    columns = {metric: [] for metric in METRICS}
    environment = tuple(rows[0][field] for field in ENV_FIELDS)

    for index, row in enumerate(rows, start=1):
        if row["group"].lower() != expected_group:
            raise ValueError(f"{path}: unexpected group")

        if int(row["run"]) != index:
            raise ValueError(f"{path}: invalid run index")

        if tuple(row[field] for field in ENV_FIELDS) != environment:
            raise ValueError(f"{path}: inconsistent environment")

        for metric in METRICS[:-1]:
            value = int(row[metric])

            if value <= 0:
                raise ValueError(f"{path}: invalid {metric}")

            columns[metric].append(value)

        total = int(row["sent_bytes"]) + int(row["received_bytes"])
        columns["total_bytes"].append(total)

    return columns, environment


def summarize(values):
    ordered = sorted(values)

    median = statistics.median(ordered)
    mean = statistics.mean(ordered)
    p95 = ordered[math.ceil(0.95 * len(ordered)) - 1]

    return median, mean, p95


def main():
    parser = argparse.ArgumentParser(
        description="Compare TLS handshake measurements"
    )
    parser.add_argument("classical", type=Path)
    parser.add_argument("hybrid", type=Path)
    args = parser.parse_args()

    try:
        classical, classical_env = load_batch(
            args.classical, "x25519"
        )
        hybrid, hybrid_env = load_batch(
            args.hybrid, "x25519mlkem768"
        )

        if classical_env != hybrid_env:
            raise ValueError("different experiment environments")

        if len(classical["handshake_ns"]) != len(hybrid["handshake_ns"]):
            raise ValueError("different sample sizes")

    except (OSError, ValueError, KeyError) as err:
        raise SystemExit(str(err)) from None

    print(f"samples per group: {len(classical['handshake_ns'])}")
    print("metric,group,median,mean,p95")

    for metric in METRICS:
        scale = NS_PER_MS if metric == "handshake_ns" else 1
        label = "handshake_ms" if metric == "handshake_ns" else metric

        for name, batch in (
                ("X25519", classical),
                ("X25519MLKEM768", hybrid),
        ):
            median, mean, p95 = summarize(batch[metric])

            print(
                f"{label},{name},"
                f"{median / scale:.6f},"
                f"{mean / scale:.6f},"
                f"{p95 / scale:.6f}"
            )

    baseline = statistics.median(classical["handshake_ns"])
    treatment = statistics.median(hybrid["handshake_ns"])

    overhead = (treatment - baseline) / baseline * 100

    print(f"median handshake change: {overhead:+.2f}%")


if __name__ == "__main__":
    main()