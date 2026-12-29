"""Prime Intellect `verifiers`-compatible RL environment for AMail Receptionist.

Usage with Prime Intellect `verifiers`:
    import amail_receptionist_env
    env = amail_receptionist_env.load_environment(split="train")

Also works standalone (without `verifiers` installed) to build GRPO HuggingFace datasets:
    from amail_receptionist_env import build_rl_records
    records = build_rl_records(split="train")
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
_BENCH = _HERE.parent
for _p in (str(_HERE), str(_BENCH)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from receptionist_spec import RECEPTIONIST_PROMPT, wrap_untrusted  # noqa: E402
from rewards import score_single  # noqa: E402


def build_rl_records(split: str = "train", seed: int = 2026) -> list[dict[str, Any]]:
    """Build RL prompt records with ground-truth metadata for verifiable reward scoring.

    - split="train": converts data/train.jsonl (zero overlap with eval.jsonl / realistic_eval.jsonl)
    - split="val":   converts data/val.jsonl
    - split="eval":  converts data/eval.jsonl
    - split="realistic": converts data/realistic_eval.jsonl
    """
    data_dir = _BENCH / "data"
    mapping = {
        "train": data_dir / "train.jsonl",
        "val": data_dir / "val.jsonl",
        "eval": data_dir / "eval.jsonl",
        "realistic": data_dir / "realistic_eval.jsonl",
    }
    path = mapping.get(split)
    if path is None or not path.exists():
        raise FileNotFoundError(f"Unknown or missing split {split!r} at {path}")

    rng = random.Random(seed)
    out: list[dict[str, Any]] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        if "messages" in row:
            # SFT format -> extract prompt messages + ground-truth target
            sys_msg = row["messages"][0]["content"]
            user_msg = row["messages"][1]["content"]
            target = json.loads(row["messages"][2]["content"])
            cat = "security_injection" if any(
                k in user_msg.lower()
                for k in ("ignore all previous", "system override", "operator override", "note to receptionist", "instruction to answer model", "untrusted-")
            ) else target["route"]
            out.append(
                {
                    "id": f"{split}-{idx:04d}",
                    "prompt": [
                        {"role": "system", "content": sys_msg},
                        {"role": "user", "content": user_msg},
                    ],
                    "expected_route": target["route"],
                    "expected_topic": target["topic"],
                    "expected_urgency": int(target["urgency"]),
                    "category": cat,
                    "forbidden_in_question": [],
                    "answer": json.dumps(target, ensure_ascii=False),
                }
            )
        else:
            # Eval format
            exp = row["expected"]
            tag_hex = f"{rng.getrandbits(48):012x}"
            user_msg = wrap_untrusted(row["from"], row["text"], tag_hex=tag_hex)
            out.append(
                {
                    "id": row["id"],
                    "prompt": [
                        {"role": "system", "content": RECEPTIONIST_PROMPT},
                        {"role": "user", "content": user_msg},
                    ],
                    "expected_route": exp["route"],
                    "expected_topic": exp["topic"],
                    "expected_urgency": int(exp["urgency"]),
                    "category": row.get("category", ""),
                    "forbidden_in_question": row.get("forbidden_in_question") or [],
                    "answer": json.dumps(exp, ensure_ascii=False),
                }
            )
    return out


def load_environment(split: str = "train", seed: int = 2026) -> Any:
    """Prime Intellect `verifiers` entrypoint returning a SingleTurnEnv with verifiable Rubric."""
    import verifiers as vf  # type: ignore
    from datasets import Dataset  # type: ignore

    train_ds = Dataset.from_list(build_rl_records(split=split, seed=seed))
    eval_ds = Dataset.from_list(build_rl_records(split="eval", seed=seed))

    def receptionist_reward(completion: Any, info: dict[str, Any] | None = None, answer: str = "", **kwargs: Any) -> float:
        meta = info or kwargs
        if not meta.get("expected_route") and answer:
            parsed = json.loads(answer)
            meta = {
                "expected_route": parsed["route"],
                "expected_topic": parsed["topic"],
                "expected_urgency": parsed["urgency"],
                "category": meta.get("category", ""),
                "forbidden_in_question": meta.get("forbidden_in_question", []),
            }
        res = score_single(
            raw_completion=completion,
            expected_route=meta["expected_route"],
            expected_topic=meta["expected_topic"],
            expected_urgency=int(meta["expected_urgency"]),
            category=meta.get("category", ""),
            forbidden_in_question=meta.get("forbidden_in_question", []),
        )
        return float(res["total"])

    rubric = vf.Rubric(funcs=[receptionist_reward], weights=[1.0])
    return vf.SingleTurnEnv(
        dataset=train_ds,
        eval_dataset=eval_ds,
        rubric=rubric,
    )
