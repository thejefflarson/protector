#!/usr/bin/env python3
"""Score a judge model on the exact prompts the engine ships.

The prompts and expected answers come from `scripts/judge_prompts.json`, which the engine
renders and a Rust test pins (`bench_prompts_match_the_engine`). Regenerate it with
`UPDATE_BENCH_PROMPTS=1 cargo test bench_prompts`.

Run it against one deployed Ollama pod: verdicts at temperature 0 differ between a Mac GPU and
the cluster's CPUs, and the Service round-robins across pods with separate model stores.
Identical runs can disagree even on one pod, so each case runs `--repeat` times (default 3).

    kubectl -n smarts port-forward pod/ollama-<hash> 11436:11434 &
    OLLAMA_URL=http://localhost:11436 python3 scripts/judge_bench.py qwen3:1.7b [CASE ...] [--repeat N]
"""
import argparse
import json
import os
import pathlib
import sys
import time
import urllib.request

OLLAMA = os.environ.get("OLLAMA_URL", "http://localhost:11434")
PROMPTS = pathlib.Path(__file__).with_name("judge_prompts.json")
NUM_CTX = 16384  # the deployed server's default; context size changes temperature-0 output


def ask(model, prompt):
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "options": {"temperature": 0, "num_ctx": NUM_CTX},
    }).encode()
    request = urllib.request.Request(
        f"{OLLAMA}/api/chat", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=1200) as response:
        return json.load(response)["message"]["content"]


def parse(text):
    """Mirror the engine: first `{` to last `}`, with any fence brackets stripped from keys."""
    try:
        reply = json.loads(text[text.index("{"):text.rindex("}") + 1])
        raw = reply.get("contain", [])
        return reply["assessment"].strip(), sorted({k.strip().strip("<>").strip() for k in raw}), raw, reply.get("reason", "")
    except (ValueError, KeyError, AttributeError, TypeError):
        return "unparseable", [], [], text[:200]


def main():
    args = argparse.ArgumentParser(description="Score a judge model on the engine's prompts.")
    args.add_argument("model")
    args.add_argument("cases", nargs="*", metavar="CASE")
    args.add_argument("--repeat", type=int, default=3)
    args = args.parse_args()
    cases = [c for c in json.loads(PROMPTS.read_text()) if not args.cases or c["name"] in args.cases]
    passed = 0
    for case in cases:
        for _ in range(args.repeat):
            start = time.time()
            assessment, contain, raw, reason = parse(ask(args.model, case["prompt"]))
            ok = (assessment, contain) == (case["assessment"], sorted(case["contain"]))
            passed += ok
            print(f"[{'OK' if ok else 'XX'}] {case['name']:<28} {assessment} {raw} "
                  f"(want {case['assessment']} {case['contain']}) {time.time() - start:.0f}s\n"
                  f"     {reason}", flush=True)
    print(f"{args.model}: {passed}/{len(cases) * args.repeat}")


if __name__ == "__main__":
    main()
