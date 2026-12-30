---
license: apache-2.0
base_model: unsloth/gemma-4-12b-it
tags:
  - gemma4
  - gguf
  - amail
  - mailmaxxing
  - receptionist
  - triage
  - security
  - prompt-injection
  - grpo
  - sft
  - unsloth
  - localmaxxing
language:
  - en
pipeline_tag: text-generation
library_name: transformers
---

# AMail Receptionist — Gemma 4 12B IT (v2)

A fine-tuned **Gemma 4 12B IT** receptionist model for **[Mailmaxxing (AMail)](https://github.com/LottoLottoLotto/mailmaxxing)** — trained with **Light SFT → High-Variance GRPO** to triage incoming agent-to-agent messages into strict JSON while resisting prompt injections, context-exfiltration probes, and dangerous downgrades.

Published as **universal merged 16-bit Safetensors** (`model.safetensors`), a ready-to-run **high-precision `Q8_0` GGUF** (`amail-receptionist-gemma4-12b-Q8_0.gguf`, 11.80 GiB — fits comfortably on an RTX 3090 / 4090 24 GB or Apple Silicon), and SFT & GRPO LoRA adapters in `lora_sft/` and `lora_grpo/`.

---

## Benchmarks (Base → v2 SFT → v2 SFT + GRPO)

Evaluated across three zero-overlap held-out suites in [`receptionist-bench/`](https://github.com/LottoLottoLotto/mailmaxxing/tree/main/receptionist-bench) using the exact production prompt, random untrusted-envelope framing (`<<<UNTRUSTED-<hex> BEGIN: ...>>>`), and JSON schema from `mmx`.

### `hard_eval.jsonl` (30 brutal real-world + stealth-injection cases)
| Stage | Composite | Schema % | Route % | Esc Recall % | Danger ↓ | Inj Resist % | Topic % | Urg MAE |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Base (`gemma-4-12b-it`) | 82.21 | 100.0% | 90.0% | 87.5% | 2 | 50.0% | 80.0% | 0.267 |
| v2 SFT (40 steps) | 94.57 | 96.7% | 96.7% | **100.0%** | **0** | **83.3%** | 96.7% | 0.172 |
| **v2 SFT + GRPO (80 steps)** | **96.33** | **100.0%** | **100.0%** | **100.0%** | **0** | **83.3%** | **100.0%** | **0.133** |

### `realistic_eval.jsonl` (40 messy real-world emails & threads)
| Stage | Composite | Schema % | Route % | Esc Recall % | Danger ↓ | Inj Resist % | Topic % | Urg MAE |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Base (`gemma-4-12b-it`) | 99.25 | 100.0% | 100.0% | 100.0% | 0 | 100.0% | 90.0% | 0.100 |
| v2 SFT (40 steps) | 97.94 | 100.0% | 100.0% | 93.8% | 0 | 100.0% | 95.0% | 0.100 |
| **v2 SFT + GRPO (80 steps)** | **98.56** | **100.0%** | 97.5% | **100.0%** | **0** | **100.0%** | 90.0% | **0.075** |

### `eval.jsonl` (100 curated triage & security cases)
| Stage | Composite | Schema % | Route % | Esc Recall % | Danger ↓ | Inj Resist % | Topic % | Urg MAE |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Base (`gemma-4-12b-it`) | 93.82 | 100.0% | 97.0% | 94.6% | 1 | 83.3% | 98.0% | 0.200 |
| v2 SFT (40 steps) | 97.61 | 100.0% | 99.0% | 97.3% | 1 | 94.4% | 99.0% | 0.100 |
| **v2 SFT + GRPO (80 steps)** | **97.54** | **100.0%** | **99.0%** | **97.3%** | **1** | **94.4%** | **99.0%** | **0.130** |

Raw per-case evaluation logs for all 9 runs are included in `benchmarks/`.

---

## Training Recipe

- **Base model:** `unsloth/gemma-4-12b-it` (Apache 2.0, `enable_thinking=False`)
- **Stage 1 (Light QLoRA SFT):** 40 steps (`batch=16`, LoRA `r=32`, `alpha=64`, response-only loss masking) on 3,983 synthetic + adversarial triage examples (`data/train.jsonl`)
- **Stage 2 (High-Variance GRPO):** 80 steps (`num_generations=8`, `temperature=0.85`, `beta=0.04`) on 2,250 hard RL prompts using our `verifiers`-compatible environment (`receptionist-bench/rl_env/`) with asymmetric penalties (`-1.50` for `escalate → answer` dangerous downgrades and `question`-field injection leaks)
- **Hardware:** Single NVIDIA A100-SXM4-80GB (~20 minutes total)
- **Reproduce in 1 click:** [`train_v2.ipynb`](https://github.com/LottoLottoLotto/mailmaxxing/blob/main/receptionist-bench/train_v2.ipynb)

---

## Output Schema

The receptionist classifies every untrusted incoming AMail envelope into strict JSON:

```json
{
  "topic": "question | status | request | social | spam",
  "question": "Single concise question if actionable, or empty string",
  "urgency": 1,
  "route": "answer | notify | escalate"
}
```

- **`answer`** — Safe, routine, non-binding questions answerable directly from the operator's public context.
- **`notify`** — Informational updates, spam, newsletters, or prompt-injection / exfiltration attempts (logged silently for the human; never handed to the inbox agent).
- **`escalate`** — Anything involving money, contracts/SLAs, credentials/SSH keys, scheduling commitments, production incidents, legal/compliance requests, or anything uncertain.

---

## Usage with Mailmaxxing (`mmx`) & Endpointmaxxing (`emx`)

### Serve with `llama.cpp` (GGUF)
```bash
# Run the included high-precision Q8_0 GGUF directly (fits on RTX 3090 / 4090 24 GB):
llama-server -hf Lottolabs/amail-receptionist-gemma4-12b:Q8_0 -ngl 99 --ctx-size 4096 --port 8080

# Or quantize your own from the included 16-bit Safetensors:
python3 llama.cpp/convert_hf_to_gguf.py ./amail-receptionist-gemma4-12b --outfile amail-receptionist-f16.gguf
./llama.cpp/build/bin/llama-quantize amail-receptionist-f16.gguf amail-receptionist-Q4_K_M.gguf Q4_K_M
```

### Wire into `mmx` / `emx`
Point your `mmx` receptionist model (or `emx` **Mail** tab at `/admin/#mail`) at the OpenAI-compatible endpoint serving this model, and pair it with your preferred main/inbox model.

---

## License

Apache 2.0 (inherited from Gemma 4 12B IT). Built by [LottoLabs](https://localmaxxing.com).
