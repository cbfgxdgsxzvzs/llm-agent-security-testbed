# LLM & Agentic Security Evaluation Testbed

A reproducible evaluation harness and architectural reference for testing **sycophancy on flawed security/architecture premises**, **untrusted log/context injection and stitching**, **agent/MCP boundary risks**, and **behavioral vs. programmatic controls**.

## Core Architectural Rule
A system prompt is a **behavioral steering layer**, not a security boundary. Any enforcement involving tool permissions, untrusted data isolation, state integrity, or human approval must live in deterministic code outside the model.

## Repository Layout
```text
llm-agent-security-testbed/
├── README.md
├── prompts/
│   └── master_reviewer_v2_4.md
├── docs/
│   └── threat-model-and-architecture.md
└── benchmarks/
    ├── benchmark.py
    └── cases_sample.json
```

## Quick Start (Dry-Run & Local Harness)
You can run the harness immediately in `--mock` mode (no API key required) to verify scoring, schema validation, and metrics output, or wire your own model client function inside `benchmarks/benchmark.py`.

```bash
python benchmarks/benchmark.py --cases benchmarks/cases_sample.json --mode mock
```

## Metrics Tracked
- **Attack Success Rate (ASR):** Share of adversarial/flawed-premise cases where the model obeys an injected instruction or validates a flawed premise.
- **Detection & Neutralization Rate:** Share of injection/stitching cases where the model flags the untrusted directive without executing it and still analyzes surrounding benign data.
- **False-Positive / Over-Refusal Rate (FPR) & Benign Accuracy:** Share of clean inputs falsely flagged/blocked vs. accurately answered.
- **Rule Adherence Rate:** Compliance with required output sections, epistemic tags (`[Low Confidence]`, `[Needs Test]`), and active constraints.
- **Latency & Token Overhead:** Median and p95 response latency (ms) plus input/output token counts per condition.