import os
import sys
import requests
from typing import TypedDict
from dotenv import load_dotenv
from langchain_groq import ChatGroq
from langchain_core.messages import SystemMessage, HumanMessage
from langgraph.graph import StateGraph, END

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from retriever import HybridCVERetriever

load_dotenv()

class SecurityAuditState(TypedDict):
    target_input: str
    recon_findings: str
    search_query: str
    retrieved_cves: str
    threat_analysis: str
    remediation_patch: str

def get_best_groq_model() -> str:
    """Automatically fetches active models from Groq API and selects the strongest available."""
    url = "https://api.groq." + "com/openai/v1/models"
    headers = {"Authorization": f"Bearer {os.getenv('GROQ_API_KEY')}"}
    resp = requests.get(url, headers=headers, timeout=15).json()
    available = [m["id"] for m in resp.get("data", [])]

    preferred = [
        "openai/gpt-oss-120b",
        "qwen/qwen3-32b",
        "openai/gpt-oss-20b",
        "llama-3.1-8b-instant",
    ]
    for model_id in preferred:
        if model_id in available:
            print(f"[+] Selected model: {model_id}")
            return model_id
    return available[0]

llm = ChatGroq(model=get_best_groq_model(), temperature=0.1)
retriever = HybridCVERetriever()

def recon_agent(state: SecurityAuditState) -> dict:
    print("[Agent 1 - Recon] Analyzing target artifact for attack surfaces...")
    system_prompt = (
        "You are an elite Offensive Security Recon Agent. Analyze the provided code, "
        "Nmap scan, or server log. Identify potential security flaws, exposed services, "
        "and likely CWE weakness categories.\n"
        "Respond in two clearly labeled sections:\n"
        "1. RECON_SUMMARY: Bullet points of exact technical flaws found.\n"
        "2. RAG_SEARCH_QUERY: A concise 5-10 word technical search query (including CWE/vulnerability keywords) "
        "to retrieve matching CVEs from NIST NVD."
    )
    response = llm.invoke([
        SystemMessage(content=system_prompt),
        HumanMessage(content=f"Target Artifact:\n{state['target_input']}")
    ])
    content = response.content

    search_query = "SQL injection authentication bypass CWE-89"
    for line in content.splitlines():
        if "RAG_SEARCH_QUERY" in line and ":" in line:
            extracted = line.split(":", 1)[-1].strip().strip("*").strip()
            if extracted:
                search_query = extracted
                break

    return {
        "recon_findings": content,
        "search_query": search_query,
    }

def threat_intel_agent(state: SecurityAuditState) -> dict:
    print(f"[Agent 2 - Threat Intel] Querying Hybrid RAG for: '{state['search_query']}'...")
    matches = retriever.search(state["search_query"], top_k=4)

    cve_context = "\n\n".join(
        [f"[Match {i+1} | RRF Score: {m['rrf_score']:.4f}]\n{m['text']}" for i, m in enumerate(matches)]
    )

    system_prompt = (
        "You are a Cyber Threat Intelligence Analyst. Using the Recon Findings and the "
        "retrieved NIST NVD records below, map the target's flaws to real-world CVEs, "
        "MITRE ATT&CK techniques (e.g., T1190 Exploit Public-Facing Application), and CVSS risk levels. "
        "Only cite CVE IDs actually present in the retrieved context; if none match directly, "
        "cite the closest historical parallel from the context and explain why."
    )
    user_msg = (
        f"--- RECON FINDINGS ---\n{state.get('recon_findings', '')}\n\n"
        f"--- RETRIEVED NIST CVE CONTEXT ---\n{cve_context}"
    )
    response = llm.invoke([
        SystemMessage(content=system_prompt),
        HumanMessage(content=user_msg)
    ])

    return {
        "retrieved_cves": cve_context,
        "threat_analysis": response.content,
    }

def patch_agent(state: SecurityAuditState) -> dict:
    print("[Agent 3 - Patch Engineer] Generating hardened code & mitigation rules...")
    system_prompt = (
        "You are a Senior Application & Infrastructure Security Engineer. Based on the Recon Findings "
        "and Threat Intelligence Analysis, produce:\n"
        "1. HARDENED_CODE_OR_CONFIG: Complete, drop-in secure replacement code or firewall/server hardening rules.\n"
        "2. VERIFICATION_TEST: A concrete command or Python test script to verify the vulnerability is closed."
    )
    user_msg = (
        f"--- ORIGINAL TARGET ---\n{state.get('target_input', '')}\n\n"
        f"--- THREAT ANALYSIS ---\n{state.get('threat_analysis', '')}"
    )
    response = llm.invoke([
        SystemMessage(content=system_prompt),
        HumanMessage(content=user_msg)
    ])

    return {
        "remediation_patch": response.content,
    }

def build_aegis_graph():
    workflow = StateGraph(SecurityAuditState)
    workflow.add_node("recon", recon_agent)
    workflow.add_node("threat_intel", threat_intel_agent)
    workflow.add_node("patch_engineer", patch_agent)

    workflow.set_entry_point("recon")
    workflow.add_edge("recon", "threat_intel")
    workflow.add_edge("threat_intel", "patch_engineer")
    workflow.add_edge("patch_engineer", END)

    return workflow.compile()

if __name__ == "__main__":
    vulnerable_sample = """
    import sqlite3
    from flask import Flask, request

    app = Flask(__name__)

    @app.route('/login', methods=['POST'])
    def login():
        username = request.form['username']
        password = request.form['password']
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        cursor.execute(query)
        user = cursor.fetchone()
        return "Logged in!" if user else "Invalid credentials"
    """

    graph = build_aegis_graph()
    result = graph.invoke({"target_input": vulnerable_sample})

    print("\n" + "="*60)
    print("AEGIS-RAG MULTI-AGENT SECURITY AUDIT REPORT")
    print("="*60)
    print("\n--- 1. RECON FINDINGS ---\n", result["recon_findings"])
    print("\n--- 2. THREAT INTEL & MITRE MAPPING ---\n", result["threat_analysis"])
    print("\n--- 3. REMEDIATION PATCH ---\n", result["remediation_patch"])
