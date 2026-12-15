import os
import json
import pickle
import numpy as np
import requests
from langchain_huggingface import HuggingFaceEmbeddings

NVD_API_URL = "https://services.nvd." + "nist.gov/rest/json/cves/2.0"
RAW_JSON_PATH = "./data/cves_raw.json"
INDEX_PATH = "./data/cve_vectors.pkl"

def fetch_nvd_cves(results_per_page: int = 150) -> list[dict]:
    """Fetches real CVE records from the NIST NVD 2.0 API."""
    print(f"[*] Fetching {results_per_page} live CVEs from NIST NVD...")
    params = {"resultsPerPage": results_per_page}
    headers = {"User-Agent": "Aegis-RAG-Security-Research/1.0"}

    response = requests.get(NVD_API_URL, params=params, headers=headers, timeout=30)
    response.raise_for_status()
    data = response.json()

    parsed_cves = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")

        descriptions = cve.get("descriptions", [])
        desc_text = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            "No description available.",
        )

        metrics = cve.get("metrics", {})
        cvss_score = "N/A"
        severity = "UNKNOWN"
        if "cvssMetricV31" in metrics:
            cvss_data = metrics["cvssMetricV31"][0]["cvssData"]
            cvss_score = cvss_data.get("baseScore", "N/A")
            severity = cvss_data.get("baseSeverity", "UNKNOWN")

        weaknesses = cve.get("weaknesses", [])
        cwe_id = "N/A"
        if weaknesses and weaknesses[0].get("description"):
            cwe_id = weaknesses[0]["description"][0].get("value", "N/A")

        parsed_cves.append(
            {
                "cve_id": cve_id,
                "severity": severity,
                "cvss_score": str(cvss_score),
                "cwe_id": cwe_id,
                "description": desc_text,
            }
        )

    os.makedirs("./data", exist_ok=True)
    with open(RAW_JSON_PATH, "w", encoding="utf-8") as f:
        json.dump(parsed_cves, f, indent=2)

    print(f"[+] Saved {len(parsed_cves)} structured CVEs to {RAW_JSON_PATH}")
    return parsed_cves

def build_vector_index(cves: list[dict]):
    """Embeds CVE records locally and saves normalized dense vectors."""
    print("[*] Initializing local HuggingFace embedding model (BAAI/bge-small-en-v1.5)...")
    embeddings = HuggingFaceEmbeddings(
        model_name="BAAI/bge-small-en-v1.5",
        model_kwargs={"device": "cpu"},
        encode_kwargs={"normalize_embeddings": True},
    )

    texts = [
        f"CVE ID: {c['cve_id']} | Severity: {c['severity']} (CVSS: {c['cvss_score']}) | "
        f"Weakness: {c['cwe_id']}\nDescription: {c['description']}"
        for c in cves
    ]

    print("[*] Computing dense embeddings locally...")
    vectors = np.array(embeddings.embed_documents(texts), dtype=np.float32)

    with open(INDEX_PATH, "wb") as f:
        pickle.dump({"texts": texts, "metadata": cves, "vectors": vectors}, f)

    print(f"[+] Vector index saved successfully at {INDEX_PATH}!")

if __name__ == "__main__":
    cve_records = fetch_nvd_cves(results_per_page=150)
    build_vector_index(cve_records)
