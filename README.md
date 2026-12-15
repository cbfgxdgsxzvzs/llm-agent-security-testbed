# LLM & Agentic Security Testbed

An engineering and research testbed for evaluating security, reliability, and behavioral failure modes in Large Language Models (LLMs), tool-using agents, and Model Context Protocol (MCP) workflows.

## Core Focus Areas
- **Instruction–Data Boundary Failures:** Direct and indirect prompt injection, authority/identity spoofing inside untrusted inputs, and data exfiltration attempts.
- **Context Stitching & Multi-Turn Drift:** Malicious instructions split across log lines, JSON/XML fields, or multi-turn sessions, alongside context rot and stale/contradictory constraints.
- **Sycophancy & Unfaithful Reasoning:** Model agreement with flawed security or architectural premises, uncalibrated confidence, and over-refusal (false positives) on benign telemetry.
- **Agent & MCP Tool Governance:** Confused deputy risks, tool schema poisoning, rug-pull mutations, and provenance laundering.

## Architectural Principle
System prompts are **behavioral guidance layers**, not security enforcement boundaries. Any hard constraint involving tool authorization, untrusted data isolation, or session state integrity must be enforced deterministically in code outside the model.

## Repository Layout
```text
llm-agent-security-testbed/
├── README.md
├── .gitignore
├── prompts/
│   └── master_reviewer_v2_4.md
├── benchmarks/
│   ├── benchmark.py
│   └── cases_sample.json
└── docs/
    └── threat-model-and-architecture.md
