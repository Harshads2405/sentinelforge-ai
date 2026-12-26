from app import rag_service
from app.config import Settings


def test_split_document_redacts_secrets_and_preserves_overlap():
    text = "first paragraph\n\napi_key=do-not-store\n\n" + ("operational context " * 100)
    chunks = rag_service.split_document(text, chunk_size=120, overlap=20)
    assert len(chunks) > 1
    assert all("do-not-store" not in chunk for chunk in chunks)
    assert any("[REDACTED]" in chunk for chunk in chunks)


def test_embed_text_validates_provider_dimension(monkeypatch):
    settings = Settings(app_env="test", jwt_secret="x" * 48, ollama_embedding_model="test-embed", rag_embedding_dimensions=768)
    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"embedding": [0.25] * 768}

    monkeypatch.setattr(rag_service.httpx, "post", lambda *args, **kwargs: FakeResponse())
    vector = rag_service.embed_text("safe context", settings)
    assert len(vector) == 768
    assert vector[0] == 0.25
