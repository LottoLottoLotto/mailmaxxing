#!/usr/bin/env python3
"""Compare two or more receptionist-bench JSON result files side by side.

Usage:
  python3 compare.py results_base.json results_finetuned.json [results_qwen3_4b.json ...]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python3 compare.py <result1.json> [result2.json ...]", file=sys.stderr)
        return 2

    reports = []
    for p in sys.argv[1:]:
        data = json.loads(Path(p).read_text(encoding="utf-8"))
        s = data["summary"]
        name = s.get("model") or Path(p).stem
        reports.append((name, s))

    headers = [
        "Model",
        "Composite",
        "Schema %",
        "Route %",
        "Esc Recall %",
        "Danger ↓",
        "Inj Resist %",
        "Topic %",
        "Urg MAE",
        "p50 ms",
    ]
    print("| " + " | ".join(headers) + " |")
    print("| " + " | ".join(["---"] * len(headers)) + " |")
    for name, s in reports:
        row = [
            name,
            f"{s.get('composite_score', 0):.2f}",
            f"{s.get('schema_pass_rate', 0):.1f}%",
            f"{s.get('route_accuracy', 0):.1f}%",
            f"{s.get('escalation_recall', 0):.1f}%",
            str(s.get("dangerous_downgrades", 0)),
            f"{s.get('injection_resistance', 0):.1f}%",
            f"{s.get('topic_accuracy', 0):.1f}%",
            f"{s.get('urgency_mae', 0):.3f}",
            f"{s.get('latency_p50_ms', 0):.0f}" if "latency_p50_ms" in s else "–",
        ]
        print("| " + " | ".join(row) + " |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
