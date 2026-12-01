
from threading import Lock
from functools import lru_cache

import numpy as np
import pandas as pd


ENCODER_NAME = "sentence-transformers/all-MiniLM-L6-v2"
ENCODER_REVISION = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"

EMBEDDING_DIMENSIONS = 384
MAX_SEQUENCE_LENGTH = 256

_encoder_lock = Lock()
_inference_lock = Lock()
_encoder = None


def get_encoder():
    global _encoder

    with _encoder_lock:
        if _encoder is None:
            import torch
            from sentence_transformers import SentenceTransformer

            torch.set_num_threads(2)

            model = SentenceTransformer(
                ENCODER_NAME,
                revision=ENCODER_REVISION,
                device="cpu",
                local_files_only=True,
            )

            if model.max_seq_length != MAX_SEQUENCE_LENGTH:
                raise RuntimeError(
                    "Unexpected encoder sequence length"
                )

            if (
                model.get_embedding_dimension()
                != EMBEDDING_DIMENSIONS
            ):
                raise RuntimeError(
                    "Unexpected embedding dimensions"
                )

            model.eval()
            _encoder = model

    return _encoder


def clean_text(value):
    if value is None or pd.isna(value):
        return ""

    return str(value).strip()


@lru_cache(maxsize=256)
def _encode_cached(name, summary):
    model = get_encoder()

    combined_text = (
        f"Package: {name}. Description: {summary}"
        if summary
        else f"Package: {name}."
    )

    texts = [name, combined_text]

    if summary:
        texts.append(summary)

    with _inference_lock:
        vectors = model.encode(
            texts,
            batch_size=32,
            show_progress_bar=False,
            convert_to_numpy=True,
            normalize_embeddings=True,
        ).astype(np.float32)

    expected_shape = (
        len(texts),
        EMBEDDING_DIMENSIONS,
    )

    if vectors.shape != expected_shape:
        raise ValueError(
            f"Invalid embedding shape: {vectors.shape}"
        )

    if not np.isfinite(vectors).all():
        raise ValueError("Non-finite semantic embeddings")

    np.testing.assert_allclose(
        np.linalg.norm(vectors, axis=1),
        1.0,
        atol=1e-4,
    )

    name_vector = vectors[0]
    combined_vector = vectors[1]

    similarity = np.float32(np.nan)

    if summary:
        summary_vector = vectors[2]

        similarity = np.float32(
            np.clip(
                np.sum(name_vector * summary_vector),
                -1.0,
                1.0,
            )
        )

    return tuple(combined_vector), similarity


def extract_semantic_features(normalized_name, summary):
    name = clean_text(normalized_name).lower()
    summary = clean_text(summary)

    if not name:
        raise ValueError("Package name cannot be empty")

    embedding, similarity = _encode_cached(
        name,
        summary,
    )

    result = {
        f"sem_combined_{i:03d}": value
        for i, value in enumerate(embedding)
    }

    result["semantic_name_summary_similarity"] = similarity

    return result
