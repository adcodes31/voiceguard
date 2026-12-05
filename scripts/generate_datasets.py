"""Generate static sample JSON and CSV datasets in datasets/ for batch evaluation & demos."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from src.benchmarks.dataset_generator import generate_synthetic_corpus, get_curated_demo_cases


def main() -> None:
    out_dir = Path(__file__).resolve().parents[1] / "datasets"
    out_dir.mkdir(parents=True, exist_ok=True)

    demo_cases = get_curated_demo_cases()
    (out_dir / "sample_transcripts.json").write_text(
        json.dumps([c.payload for c in demo_cases], indent=2),
        encoding="utf-8",
    )

    labelled = [
        {
            "case_id": c.case_id,
            "scenario": c.scenario,
            "expected_confirmed_policies": c.expected_confirmed_policies,
            "expected_compliant": c.expected_compliant,
            "transcript": c.payload,
        }
        for c in demo_cases
    ]
    (out_dir / "labelled_ground_truth.json").write_text(
        json.dumps(labelled, indent=2),
        encoding="utf-8",
    )

    # Also export a CSV batch dataset of 28 transcripts for UI CSV upload testing
    csv_cases = generate_synthetic_corpus(28)
    with (out_dir / "sample_batch.csv").open("w", newline="", encoding="utf-8") as fp:
        writer = csv.writer(fp)
        writer.writerow(["call_id", "industry", "channel", "language", "speaker", "text"])
        for case in csv_cases:
            p = case.payload
            for turn in p["turns"]:
                writer.writerow(
                    [
                        p["external_call_id"],
                        p["industry"],
                        p.get("channel", "voice"),
                        p.get("language", "en"),
                        turn["speaker"],
                        turn["text"],
                    ]
                )


if __name__ == "__main__":
    main()
