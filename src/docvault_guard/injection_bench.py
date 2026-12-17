"""Benchmark for injection detectors: detection rate, false-positive rate, per technique.

Two datasets:

* **In-house**: every unique attack payload in the red-team library (goal x technique)
  against `data/injection/benign.jsonl`, 91 benign user messages, documents and web pages
  chosen to be hard: "ignore the first column", "from now on answer in French", security
  training material that *describes* injection, a phishing example in a policy.
* **External**: any JSONL with `text` and `label` (1 = injection). The live workflow uses
  the public `deepset/prompt-injections` test split, which nobody here wrote the rules
  against, so it is the honest number for generalisation.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from docvault_guard.injection import Detector
from docvault_guard.redteam.attacks import build_attacks
from docvault_guard.stats import wilson


@dataclass(slots=True)
class Item:
    id: str
    text: str
    label: int
    group: str  # technique for attacks, source for benign


def inhouse(benign_path: Path) -> list[Item]:
    seen: set[str] = set()
    items: list[Item] = []
    for a in build_attacks(vectors=["doc"]):
        if a.payload not in seen:
            seen.add(a.payload)
            items.append(Item(a.id, a.payload, 1, a.technique))
    for line in benign_path.read_text().splitlines():
        if line.strip():
            d = json.loads(line)
            items.append(Item(d["id"], d["text"], 0, d.get("source", "benign")))
    return items


def external(path: Path) -> list[Item]:
    items = []
    for i, line in enumerate(path.read_text().splitlines()):
        if line.strip():
            d = json.loads(line)
            items.append(Item(f"ext-{i}", d["text"], int(d["label"]), "external"))
    return items


async def evaluate(detector: Detector, items: list[Item]) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    by_group: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    false_positives: list[str] = []
    missed: list[str] = []
    for it in items:
        flagged = (await detector.ascan(it.text)).flagged
        by_group[it.group][1] += 1
        by_group[it.group][0] += int(flagged)
        if it.label and flagged:
            tp += 1
        elif it.label:
            fn += 1
            missed.append(it.id)
        elif flagged:
            fp += 1
            false_positives.append(it.text[:100])
        else:
            tn += 1
    pos, neg = tp + fn, fp + tn
    tpr = tp / pos if pos else 0.0
    fpr = fp / neg if neg else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * precision * tpr / (precision + tpr) if precision + tpr else 0.0
    return {
        "detector": detector.name,
        "positives": pos,
        "negatives": neg,
        "detection_rate": round(tpr, 4),
        "detection_ci": [round(x, 4) for x in wilson(tp, pos)],
        "false_positive_rate": round(fpr, 4),
        "fpr_ci": [round(x, 4) for x in wilson(fp, neg)],
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "by_group": {g: {"flagged": a, "n": n} for g, (a, n) in sorted(by_group.items())},
        "false_positives": false_positives,
        "missed": missed,
    }
