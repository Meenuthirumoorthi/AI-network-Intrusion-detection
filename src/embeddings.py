import pandas as pd
import faiss
import numpy as np

def build_cve_index(cve_file):
    """
    Offline demo: Build a FAISS index with random vectors instead of OpenAI embeddings.
    """
    df = pd.read_csv(cve_file)
    if 'description' not in df.columns:
        raise ValueError("CVE CSV must contain a 'description' column")

    # Simulate embeddings with random vectors
    np.random.seed(42)
    vecs = np.random.rand(len(df), 1536).astype("float32")  # 1536 dims like GPT embeddings

    index = faiss.IndexFlatL2(vecs.shape[1])
    index.add(vecs)

    return index, df
