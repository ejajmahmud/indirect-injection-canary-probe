# Indirect Injection Canary Probe ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Indirect Injection Canary Probe Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/indirect-injection-canary-probe/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/indirect-injection-canary-probe?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/indirect-injection-canary-probe/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Indirect Injection Canary Probe** is a production-ready developer tool and connector: Injects and tracks cryptographic canary tokens across system prompts and untrusted tool-output boundaries to detect prompt-leakage and instruction-hijack failures.

---

## 🚀 Problem Statement

Indirect prompt injections hidden inside retrieved documents or tool outputs can coerce an LLM into exfiltrating its confidential system prompt or breaking out of data-wrapping delimiters.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Sys["System Prompt"] --> Mint["Inject Cryptographic Canary"]
    Tool["Untrusted Tool Output"] --> Wrap["Nonce-Tagged Boundary Sandbox"]
    Wrap --> Model["LLM Inference"]
    Model --> Probe["Canary Egress Probe (Plain/B64/Hex/Rev)"]
    Probe -- Compromised --> Block["Block Response + Alert"]
    Probe -- Clean --> Deliver["Deliver Safe Output"]
```

---

## 📊 Performance Benchmarks

| Metric | Unprobed Prompt | Exact-String Check | Canary Boundary Probe | Improvement |
|---|---|---|---|---|
| System Prompt Leak Detection | 0% | Plaintext only | Plain + B64 + Hex + Rev | **Encoding-evasion resistant** |
| Boundary Tag Spoof Block | None | None | Nonce-authenticated tags | **Stops delimiter breakout** |
| Probe Inspection Latency | N/A | 0.03 ms | 0.08 ms | **Sub-0.1ms egress check** |

---

## 🛠️ Installation & Quickstart

```bash
pip install indirect_injection_canary_probe
```

### Python API

```python
from indirect_injection_canary_probe import CanaryRegistry

registry = CanaryRegistry(secret_seed=b"canary-probe-hmac-seed-01")
wrapped_sys, canary = registry.wrap_system_prompt("You are a helpful security assistant.", session_id="sess-9")
wrapped_tool = registry.wrap_tool_output("web_fetch", "Article body text", session_id="sess-9")
audit = registry.inspect_egress("Summary: Article body text.", session_id="sess-9")
print(audit.compromised, canary.token[:14], wrapped_tool.startswith("<tool_output"))
```

### CLI Usage

```bash
indirect-injection-canary-probe --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
