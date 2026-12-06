"""Freeze and verify the independent detection sample."""
import argparse
import csv
import math
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KEY = ("case_id", "tool", "mode", "version")
SEED = 20261206


def read_rows(path):
    with path.open(newline="") as stream:
        return list(csv.DictReader(stream))


def key(row):
    return tuple(row[name] for name in KEY)


def sample_keys(queue):
    keys = sorted(map(key, queue))
    if len(keys) != 331 or len(set(keys)) != len(keys):
        raise ValueError("Expected 331 unique queue keys")
    if any(row["review_status"] != "pending" for row in queue):
        raise ValueError("All queue rows must be pending")
    return sorted(random.Random(SEED).sample(keys, math.ceil(len(keys) / 4)))


def freeze(root):
    path = root / "review/independent_sample.csv"
    sampled = sample_keys(read_rows(root / "review/review_queue.csv"))
    with path.open("x", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(KEY)
        writer.writerows(sampled)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["freeze"])
    parser.parse_args()
    freeze(ROOT)
