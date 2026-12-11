"""Run the local pipeline over prepared JSONL and write aggregate metrics."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import importlib.metadata
import json
from pathlib import Path
import platform
import re
from statistics import mean, median
from tempfile import TemporaryDirectory
from uuid import uuid4

from .detection import Detector
from .pipeline import contains_value, normalize, process
from .vault import Vault


TASKS = (
    "Summarize the events in this text.",
    "Draft an update identifying the participants. Include the age and address.",
    "Extract the dates, then list the names and note the locations.",
    "Prepare a contact list with the supplied details.",
)


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def detection_scores(tp, fp, fn):
    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
    }


def correct_edit(edit, result, stored):
    entity = edit.decision.entity
    original = result.source[entity.start:entity.end]
    replacement = result.candidate[edit.start:edit.end]
    action = edit.decision.action
    if action == "redact":
        return replacement == "[removed]"
    if action == "mask":
        return replacement == f"[{entity.kind}]"
    if action == "tokenize":
        return (bool(re.fullmatch(rf"\[{re.escape(entity.kind)}_\d{{3,}}\]", replacement))
                and stored.get(replacement) == original)
    # Generalization output must be nonempty, nonreversible and omit the exact value.
    return bool(replacement.strip()) and not contains_value(normalize(replacement), original)


def evaluate(detector, vault, rows):
    counts = Counter()
    by_type = {}
    actions = Counter()
    source_counts = Counter()
    similarities = []
    timings = []
    for index, row in enumerate(rows):
        text = row["text"]
        gold = {(span["start"], span["end"], span["kind"]) for span in row["spans"]}
        result = process(detector, text, TASKS[index % len(TASKS)], vault=vault)
        edits = {(
            edit.decision.entity.start - result.text_offset,
            edit.decision.entity.end - result.text_offset,
            edit.decision.entity.kind,
        ): edit for edit in result.edits if edit.decision.entity.start >= result.text_offset}
        predicted = set(edits)
        source_counts.update(edit.decision.entity.source for edit in edits.values())
        actions.update(edit.decision.action for edit in edits.values())
        for bucket, spans in (("tp", predicted & gold), ("fp", predicted - gold), ("fn", gold - predicted)):
            counts[bucket] += len(spans)
            for _, _, kind in spans:
                by_type.setdefault(kind, Counter())[bucket] += 1

        whole_candidate = normalize(result.candidate)
        counts["gold"] += len(gold)
        counts["unmapped_gold"] += sum(kind.startswith("UNMAPPED:") for _, _, kind in gold)
        leaked = sum(contains_value(whole_candidate, text[start:end]) for start, end, _ in gold)
        counts["leaked"] += leaked
        selected = gold & predicted
        stored = vault.read(result.scope) if any(
            edit.decision.action == "tokenize" for edit in result.edits
        ) else {}
        counts["selected"] += len(selected)
        counts["correctly_masked"] += sum(correct_edit(edits[key], result, stored) for key in selected)
        counts["privacy_pass"] += result.privacy_pass
        counts["privacy_pass_with_gold_leak"] += result.privacy_pass and leaked > 0
        counts["utility_pass"] += result.utility_pass
        counts["both_pass"] += result.privacy_pass and result.utility_pass
        similarities.append(result.semantic_similarity)
        timings.append(result.timing_ms)
    if not timings:
        raise ValueError("Provide at least one prepared row.")
    return {
        "documents": len(timings),
        "detection": detection_scores(counts["tp"], counts["fp"], counts["fn"]),
        "by_type": {kind: detection_scores(c["tp"], c["fp"], c["fn"])
                    for kind, c in sorted(by_type.items())},
        "recognizer_sources": dict(source_counts),
        "actions": dict(actions),
        "gold_entities": counts["gold"],
        "unmapped_gold": counts["unmapped_gold"],
        "leaked_gold_entities": counts["leaked"],
        "leakage_rate": ratio(counts["leaked"], counts["gold"]),
        "selected_gold_entities": counts["selected"],
        "correctly_masked_gold_entities": counts["correctly_masked"],
        "masking_accuracy": ratio(counts["correctly_masked"], counts["selected"]),
        "correctly_masked_over_all_gold": ratio(counts["correctly_masked"], counts["gold"]),
        "semantic_similarity_mean": mean(similarities),
        "privacy_pass_documents": counts["privacy_pass"],
        "privacy_pass_with_gold_leak_documents": counts["privacy_pass_with_gold_leak"],
        "utility_pass_documents": counts["utility_pass"],
        "both_pass_documents": counts["both_pass"],
        "processing_time_ms_median": median(t["total"] for t in timings),
        "processing_time_ms_mean_by_stage": {
            stage: mean(t[stage] for t in timings) for stage in timings[0]
        },
    }


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--out", type=Path, default=Path("reports/results.json"))
    args = parser.parse_args()
    detector = Detector()
    detector.detect("Warm up the local model.")
    results = {
        "versions": {name: importlib.metadata.version(name) for name in [
            "presidio-analyzer", "spacy", "en-core-web-sm", "numpy", "cryptography",
        ]},
        "runtime": {"python": platform.python_version(), "platform": platform.platform()},
        "task_rotation": TASKS,
        "datasets": {},
    }
    with TemporaryDirectory() as directory:
        vault = Vault(Path(directory) / "experiment.sqlite3", uuid4().hex)
        for path in args.inputs:
            content = path.read_bytes()
            rows = [json.loads(line) for line in content.splitlines() if line.strip()]
            results["datasets"][path.stem] = {
                "prepared_sha256": sha256(content).hexdigest(),
                **evaluate(detector, vault, rows),
            }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote aggregate metrics to {args.out}")


if __name__ == "__main__":
    main()
