import pickle
import numpy as np
from rank_bm25 import BM25Okapi
from langchain_huggingface import HuggingFaceEmbeddings

INDEX_PATH = "./data/cve_vectors.pkl"

class HybridCVERetriever:
    def __init__(self, index_path: str = INDEX_PATH):
        with open(index_path, "rb") as f:
            data = pickle.load(f)

        self.texts = data["texts"]
        self.metadata = data["metadata"]
        self.vectors = data["vectors"]

        tokenized_corpus = [doc.lower().split() for doc in self.texts]
        self.bm25 = BM25Okapi(tokenized_corpus)

        self.embedder = HuggingFaceEmbeddings(
            model_name="BAAI/bge-small-en-v1.5",
            model_kwargs={"device": "cpu"},
            encode_kwargs={"normalize_embeddings": True},
        )

    def search(self, query: str, top_k: int = 4, rrf_k: int = 60) -> list[dict]:
        """Hybrid search combining BM25 keyword rank and cosine semantic rank via RRF."""
        bm25_scores = self.bm25.get_scores(query.lower().split())
        bm25_ranks = np.argsort(np.argsort(-bm25_scores))

        q_vec = np.array(self.embedder.embed_query(query), dtype=np.float32)
        cos_scores = np.dot(self.vectors, q_vec)
        vec_ranks = np.argsort(np.argsort(-cos_scores))

        rrf_scores = 1.0 / (rrf_k + bm25_ranks) + 1.0 / (rrf_k + vec_ranks)
        top_indices = np.argsort(-rrf_scores)[:top_k]

        results = []
        for idx in top_indices:
            results.append({
                "text": self.texts[idx],
                "metadata": self.metadata[idx],
                "rrf_score": float(rrf_scores[idx]),
            })
        return results

if __name__ == "__main__":
    retriever = HybridCVERetriever()
    test_query = "SQL injection authentication bypass vulnerability"
    print(f"\n[*] Testing Hybrid RRF Search for: '{test_query}'\n")
    for i, res in enumerate(retriever.search(test_query, top_k=3), 1):
        print(f"--- Match {i} (RRF Score: {res['rrf_score']:.4f}) ---")
        print(res["text"][:350] + "...\n")
