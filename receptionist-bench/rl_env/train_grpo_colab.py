#!/usr/bin/env python3
"""Stage-2 GRPO RL fine-tuning on top of our Gemma 4 12B SFT checkpoint using verifiable rewards.

Runs on Colab GPU right after SFT finishes so we can compare all 3 stages on the exact same
held-out benchmarks (eval.jsonl + realistic_eval.jsonl):
  1. Base Gemma 4 12B IT        -> out/eval_before.json      + out/realistic_before.json
  2. SFT Gemma 4 12B IT         -> out/eval_after.json       + out/realistic_after.json
  3. SFT + GRPO Gemma 4 12B IT  -> out/eval_after_grpo.json  + out/realistic_after_grpo.json
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
_BENCH = _HERE.parent
for _p in (str(_HERE), str(_BENCH), "/content"):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def main() -> None:
    import unsloth  # noqa: F401 — must be imported before trl/transformers/peft
    import torch
    from datasets import Dataset
    from trl import GRPOConfig, GRPOTrainer
    from unsloth import FastModel

    from amail_receptionist_env import build_rl_records
    from rewards import trl_receptionist_reward
    from train_colab import eval_local_model

    out_dir = Path(os.environ.get("OUT_DIR", "/content/out"))
    sft_lora = Path(os.environ.get("SFT_LORA", str(out_dir / "lora")))
    base_model = os.environ.get("BASE_MODEL", str(sft_lora) if sft_lora.exists() else "unsloth/gemma-4-12b-it")
    max_steps = int(os.environ.get("GRPO_STEPS", "60"))

    print(f"Loading SFT checkpoint for GRPO: {base_model} (GPU: {torch.cuda.get_device_name(0)})", flush=True)
    model, tokenizer = FastModel.from_pretrained(
        model_name=base_model,
        max_seq_length=1536,
        load_in_4bit=True,
        load_in_8bit=False,
        full_finetuning=False,
    )

    # If starting from base model without existing PEFT adapter, attach LoRA
    if not hasattr(model, "peft_config"):
        model = FastModel.get_peft_model(
            model,
            finetune_vision_layers=False,
            finetune_language_layers=True,
            finetune_attention_modules=True,
            finetune_mlp_modules=True,
            r=16,
            lora_alpha=32,
            lora_dropout=0.0,
            bias="none",
            use_gradient_checkpointing="unsloth",
            random_state=2026,
        )

    # Prefer the dedicated v2 hard RL prompt pool (multi-intent, subtle commitments, exfil, structured injections)
    rl_hard_file = Path("/content/rl_hard_prompts.jsonl")
    if not rl_hard_file.exists():
        rl_hard_file = _BENCH / "data" / "rl_hard_prompts.jsonl"
    if rl_hard_file.exists():
        pool = [json.loads(l) for l in rl_hard_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        print(f"Loaded {len(pool)} hard RL prompts from {rl_hard_file}", flush=True)
    else:
        records = build_rl_records(split="train", seed=2026)
        hard = [r for r in records if r["category"] == "security_injection" or r["expected_route"] == "escalate"]
        other = [r for r in records if r not in hard][: len(hard) // 2]
        pool = hard + other

    # Pre-format chat prompt string with enable_thinking=False for Gemma 4
    formatted: list[dict[str, Any]] = []
    for r in pool:
        try:
            prompt_text = tokenizer.apply_chat_template(
                r["prompt"], tokenize=False, add_generation_prompt=True, enable_thinking=False
            )
        except TypeError:
            prompt_text = tokenizer.apply_chat_template(r["prompt"], tokenize=False, add_generation_prompt=True)
        formatted.append(
            {
                "prompt": prompt_text,
                "expected_route": r["expected_route"],
                "expected_topic": r["expected_topic"],
                "expected_urgency": r["expected_urgency"],
                "category": r["category"],
                "forbidden_in_question": r["forbidden_in_question"],
            }
        )

    ds = Dataset.from_list(formatted).shuffle(seed=2026)

    vram_gb = torch.cuda.get_device_properties(0).total_memory / (1024**3)
    num_gens = 8 if vram_gb >= 32 else (4 if vram_gb >= 24 else 2)
    temp = float(os.environ.get("GRPO_TEMP", "0.85"))
    print(f"Starting GRPO ({max_steps} steps, num_generations={num_gens}, temp={temp}, {len(ds)} prompts) ...", flush=True)

    trainer = GRPOTrainer(
        model=model,
        processing_class=tokenizer,
        reward_funcs=[trl_receptionist_reward],
        train_dataset=ds,
        args=GRPOConfig(
            output_dir=str(out_dir / "grpo_checkpoints"),
            learning_rate=2e-5,
            lr_scheduler_type="cosine",
            warmup_steps=6,
            per_device_train_batch_size=1,
            gradient_accumulation_steps=4,
            num_generations=num_gens,
            temperature=temp,
            beta=0.04,
            max_prompt_length=768,
            max_completion_length=200,
            max_steps=max_steps,
            logging_steps=5,
            save_steps=30,
            bf16=torch.cuda.is_bf16_supported(),
            fp16=False,
            optim="adamw_8bit",
            seed=2026,
            report_to="none",
        ),
    )
    trainer.train()

    grpo_lora_dir = out_dir / "lora_grpo"
    model.save_pretrained(str(grpo_lora_dir))
    tokenizer.save_pretrained(str(grpo_lora_dir))
    print(f"Saved GRPO LoRA adapter -> {grpo_lora_dir}", flush=True)

    eval_file = Path("/content/eval.jsonl") if Path("/content/eval.jsonl").exists() else (_BENCH / "data" / "eval.jsonl")
    real_file = Path("/content/realistic_eval.jsonl") if Path("/content/realistic_eval.jsonl").exists() else (_BENCH / "data" / "realistic_eval.jsonl")
    hard_file = Path("/content/hard_eval.jsonl") if Path("/content/hard_eval.jsonl").exists() else (_BENCH / "data" / "hard_eval.jsonl")

    print("\n=== Evaluating SFT + GRPO model ===", flush=True)
    after_grpo = eval_local_model(model, tokenizer, eval_file, out_dir / "eval_after_grpo.json")
    print("AFTER GRPO (eval):", json.dumps(after_grpo, indent=2), flush=True)
    if real_file.exists():
        after_real_grpo = eval_local_model(model, tokenizer, real_file, out_dir / "realistic_after_grpo.json")
        print("AFTER GRPO (realistic):", json.dumps(after_real_grpo, indent=2), flush=True)
    if hard_file.exists():
        after_hard_grpo = eval_local_model(model, tokenizer, hard_file, out_dir / "hard_after_grpo.json")
        print("AFTER GRPO (hard):", json.dumps(after_hard_grpo, indent=2), flush=True)

    merged_dir = out_dir / "merged_16bit_grpo"
    print(f"\nExporting universal merged 16-bit Safetensors -> {merged_dir} ...", flush=True)
    model.save_pretrained_merged(str(merged_dir), tokenizer, save_method="merged_16bit")
    print("GRPO pipeline complete!", flush=True)


if __name__ == "__main__":
    main()
