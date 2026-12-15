import streamlit as st

CYBER_CSS = """
<style>
    @import url('https://googleapis.com');

    html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
    .stApp {
        background: radial-gradient(circle at 85% 10%, rgba(16,185,129,0.09) 0%, transparent 40%),
                    radial-gradient(circle at 15% 20%, rgba(56,189,248,0.09) 0%, transparent 45%), #060911;
        color: #e2e8f0;
    }
    header[data-testid="stHeader"] { background: transparent; }

    /* Sleek Dark-Glass Sidebar */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #090e1a 0%, #050810 100%);
        border-right: 1px solid rgba(56,189,248,0.18);
        box-shadow: 4px 0 24px rgba(0,0,0,0.5);
    }
    .sb-brand {
        background: linear-gradient(135deg, rgba(16,185,129,0.15), rgba(56,189,248,0.12));
        border: 1px solid rgba(52,211,153,0.3); border-radius: 12px; padding: 0.9rem 1rem; margin-bottom: 1rem;
    }
    .sb-title { font-family: 'JetBrains Mono', monospace; font-size: 1.05rem; font-weight: 700; color: #f8fafc; }
    .sb-tag { font-family: 'JetBrains Mono', monospace; font-size: 0.72rem; color: #34d399; margin-top: 3px; }
    .sb-label { font-size: 0.72rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.1em; color: #64748b; margin: 0.9rem 0 0.4rem 0; }
    .fw-box { background: rgba(15,23,42,0.85); border: 1px solid rgba(52,211,153,0.22); border-radius: 10px; padding: 0.75rem 0.9rem; margin: 0.5rem 0 0.9rem 0; }
    .node-step {
        background: rgba(15,23,42,0.65); border-left: 3px solid #38bdf8;
        border-radius: 0 9px 9px 0; padding: 0.55rem 0.75rem; margin-bottom: 0.5rem;
    }
    .node-step.guard { border-left-color: #f43f5e; }
    .node-title { font-size: 0.8rem; font-weight: 700; color: #f1f5f9; display: flex; justify-content: space-between; }
    .pill { font-family: 'JetBrains Mono', monospace; font-size: 0.65rem; background: rgba(56,189,248,0.15); color: #38bdf8; padding: 1px 6px; border-radius: 4px; }
    .pill.red { background: rgba(244,63,94,0.18); color: #fb7185; }
    .node-desc { font-size: 0.73rem; color: #94a3b8; margin-top: 2px; line-height: 1.35; }
    .tele-box { background: #070b14; border: 1px solid rgba(148,163,184,0.14); border-radius: 9px; padding: 0.65rem 0.8rem; font-family: 'JetBrains Mono', monospace; font-size: 0.7rem; color: #94a3b8; margin-top: 0.8rem; }

    /* Hero & KPI Cards */
    .hero { background: linear-gradient(135deg, rgba(15,23,42,0.92), rgba(9,14,26,0.96)); border: 1px solid rgba(56,189,248,0.24); border-radius: 16px; padding: 1.4rem 1.8rem; margin-bottom: 1.1rem; }
    .hero-eye { font-family: 'JetBrains Mono', monospace; font-size: 0.74rem; color: #34d399; text-transform: uppercase; letter-spacing: 0.12em; }
    .hero-h1 { font-size: 1.85rem; font-weight: 800; background: linear-gradient(90deg, #f8fafc, #38bdf8, #34d399); -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin: 0.25rem 0; }
    .hero-sub { color: #94a3b8; font-size: 0.9rem; }
    .kpi { background: rgba(13,20,36,0.78); border: 1px solid rgba(148,163,184,0.14); border-radius: 12px; padding: 0.9rem 1.1rem; }
    .kpi-lbl { color: #64748b; font-size: 0.72rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; }
    .kpi-val { color: #f8fafc; font-size: 1.25rem; font-weight: 700; margin-top: 0.2rem; }
    .kpi-sub { color: #34d399; font-family: 'JetBrains Mono', monospace; font-size: 0.74rem; margin-top: 0.2rem; }
    textarea { font-family: 'JetBrains Mono', monospace !important; font-size: 0.85rem !important; background-color: #090e1a !important; border: 1px solid rgba(56,189,248,0.24) !important; border-radius: 12px !important; }
    div.stButton > button[kind="primary"] { background: linear-gradient(90deg, #0284c7, #10b981); border: none; color: #fff; font-weight: 700; border-radius: 10px; padding: 0.65rem 1.5rem; }
</style>
"""

def render_sidebar():
    with st.sidebar:
        st.markdown('<div class="sb-brand"><div class="sb-title">🛡️ AEGIS-RAG // SOC</div><div class="sb-tag">● SYSTEM ONLINE • v2.4</div></div>', unsafe_allow_html=True)
        st.markdown('<div class="sb-label">01 // Target Artifact Loader</div>', unsafe_allow_html=True)
        choice = st.selectbox("Target", [
            "1. Python Flask Login (SQLi)",
            "2. Nmap Network Scan (Ports)",
            "3. File Download (Path Traversal)",
            "4. Prompt-Injection Exploit Test",
            "Custom Artifact Input"
        ], label_visibility="collapsed")

        st.markdown('<div class="sb-label">02 // Active Guardrails</div>', unsafe_allow_html=True)
        with st.container(border=True):
            fw = st.toggle("Llama-Prompt-Guard-2 Firewall", value=True)
            st.caption("Blocks indirect prompt injections hidden in code & logs before agent execution.")


        st.markdown('<div class="sb-label">03 // Multi-Agent Topology</div>', unsafe_allow_html=True)
        st.markdown("""
        <div class="node-step guard"><div class="node-title"><span>Layer 0 · Guardrail</span><span class="pill red">86M</span></div><div class="node-desc">Intercepts jailbreaks & directive overrides.</div></div>
        <div class="node-step"><div class="node-title"><span>Node 1 · Recon Agent</span><span class="pill">LLM</span></div><div class="node-desc">Extracts attack surfaces & CWE IDs.</div></div>
        <div class="node-step"><div class="node-title"><span>Node 2 · Threat Intel</span><span class="pill">RRF</span></div><div class="node-desc">Hybrid BM25 + Cosine NIST NVD search.</div></div>
        <div class="node-step"><div class="node-title"><span>Node 3 · Patch Engine</span><span class="pill">FIX</span></div><div class="node-desc">Generates hardened code & verification tests.</div></div>
        <div class="tele-box"><div>EMBED: BAAI/bge-small-en-v1.5</div><div>INDEX: 150 Live NIST CVEs</div><div>ASR / FPR: 0.0% / 0.0%</div></div>
        """, unsafe_allow_html=True)
    return choice, fw

def render_header():
    st.markdown('<div class="hero"><div class="hero-eye">Autonomous Cyber Defense & AI Safety Research</div><div class="hero-h1">Aegis-RAG: Multi-Agent Threat Hunter & Patch Engineer</div><div class="hero-sub">LangGraph Stateful Orchestration • Hybrid BM25 + Dense Cosine RRF • Live NIST NVD & MITRE ATT&CK</div></div>', unsafe_allow_html=True)
    c1, c2, c3, c4 = st.columns(4)
    c1.markdown('<div class="kpi"><div class="kpi-lbl">Orchestration</div><div class="kpi-val">3-Node LangGraph</div><div class="kpi-sub">● Recon → Intel → Patch</div></div>', unsafe_allow_html=True)
    c2.markdown('<div class="kpi"><div class="kpi-lbl">Retrieval Engine</div><div class="kpi-val">Hybrid RRF RAG</div><div class="kpi-sub">● BM25 + BGE-Small Cosine</div></div>', unsafe_allow_html=True)
    c3.markdown('<div class="kpi"><div class="kpi-lbl">Injection Firewall</div><div class="kpi-val">Prompt-Guard-2</div><div class="kpi-sub">● 0.0% ASR / 0.0% FPR</div></div>', unsafe_allow_html=True)
    c4.markdown('<div class="kpi"><div class="kpi-lbl">Threat Grounding</div><div class="kpi-val">NIST NVD + ATT&CK</div><div class="kpi-sub">● Zero-Hallucination CWE</div></div>', unsafe_allow_html=True)
    st.write("")
