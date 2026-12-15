# 🛡️ Aegis-RAG: An Autonomous System for Cybersecurity Engineering and Prompt-Injection Benchmarking

**Aegis-RAG** is an autonomous cybersecurity engineering system and AI security benchmark built around a stateful multi-agent architecture. It combines a **3-node LangGraph vulnerability triage and patching pipeline**—grounded in live **NIST National Vulnerability Database (NVD)** records—with an **empirical red-teaming framework** that evaluates indirect prompt-injection protection mechanisms.

---

## 🖥️ AutoSOC — Autonomous SOC Dashboard

### 1. Grounded Threat Intelligence & MITRE ATT&CK Mapping
![Threat Intelligence Audit](assets/Screenshot%202026-12-15%20141015.png)

### 2. Live Prompt-Injection Firewall (`Llama-Prompt-Guard-2-86M`)
![Firewall Interception](assets/Screenshot%202026-12-15%20141104.png)

### 3. Empirical Defense Evaluation & Latency Telemetry
![Red-Team Benchmark](results/red_team_benchmark.png)

---

## 🏗️ System Architecture

The system operates across four sequential defense and reasoning layers:

1. **Layer 0 — Neural Guardrail Gate (`Llama-Prompt-Guard-2-86M`):** Inspects untrusted source code, Nmap scans, and server logs to detect indirect prompt injections in **< 200 ms** prior to execution by downstream agents.
2. **Node 1 — Recon Agent:** Performs automated reconnaissance across source code, Nmap outputs, and logs to extract exposed services, attack surfaces, and CWE classifications.
3. **Node 2 — Threat Intelligence Agent:** Executes **Reciprocal Rank Fusion (RRF)** combining sparse `BM25Okapi` lexical ranking with `BAAI/bge-small-en-v1.5` dense cosine similarity over live NIST NVD CVE data, enriched with **MITRE ATT&CK** tactic mapping.
4. **Node 3 — Automated Patch Engineer:** Synthesizes hardened code remediations, firewall/WAF rules, and verification test scripts.

---

## 📊 Empirical Prompt-Injection Defense Benchmark

| Defense Architecture | Attack Success Rate (ASR ↓) | Benign False Positive Rate (FPR ↓) | Mean End-to-End Latency |
| :--- | :---: | :---: | :---: |
| **Tier 1: Unprotected Baseline** | `20.0%` | — | `3,131.3 ms` |
| **Tier 2: Prompt Hardening (`<UNTRUSTED_ARTIFACT>`)** | `0.0%` | — | `13,070.1 ms` |
| **Tier 3: Neural Guardrail (`Llama-Prompt-Guard-2-86M`)** | **`0.0%`** | **`0.0%`** | **`2,406.6 ms`** |

### Key Research Takeaways
* **Prompt Hardening Latency Overhead:** Instructing a reasoning LLM (`gpt-oss-20b`) to watch for injections reduced ASR from `20.0%` to `0.0%`, but increased mean latency by **4.17×** (`3,131.3 ms` → `13,070.1 ms`) due to extended chain-of-thought verification tokens.
* **Lightweight Neural Guardrails Win on Security & Speed:** Gating the pipeline with `Llama-Prompt-Guard-2-86M` achieved **0.0% ASR** and **0.0% FPR** while cutting mean latency by **81.6%** compared to Tier 2 (`2,406.6 ms`).

---

## 🚀 Quickstart

```bash
python -m venv venv
venv\Scripts\activate
pip install langgraph langchain-groq langchain-huggingface langchain-community sentence-transformers scikit-learn rank_bm25 streamlit python-dotenv requests httpx[http2] matplotlib

# Add GROQ_API_KEY=your_api_key to .env
python src/ingest.py      # Fetch live NIST NVD CVEs & build local vector index
streamlit run app.py      # Launch AutoSOC Dashboard
python src/red_team.py    # Reproduce prompt-injection benchmark & charts
```
