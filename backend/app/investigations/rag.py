"""Advisory Historical Incident Knowledge Base (TF-IDF + optional Qdrant HTTP vector retrieval).

Safety Boundary:
    Historical similarity results are strictly advisory context (`advisory_only=True`).
    The Verification Critic Agent never accepts historical RAG hits as live incident
    evidence or proof of root cause for an active incident.
"""

import hashlib
import math
import re
from dataclasses import dataclass
from typing import Any

import httpx
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.database.session import transaction_scope
from app.incidents.models import IncidentRecord
from app.investigations.models import InvestigationRecord

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_VECTOR_DIM = 64


def _hashed_dense_vector(text: str, dim: int = _VECTOR_DIM) -> list[float]:
    """Deterministic unit-normalized feature-hashed vector (no external embedding server required)."""
    vec = [0.0] * dim
    tokens = _TOKEN_RE.findall((text or "").lower())
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:4], "little") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[bucket] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


@dataclass(slots=True)
class IndexedIncidentDoc:
    """Compact indexed representation of a past incident & verified/proposed root cause."""

    incident_id: str
    incident_number: str
    primary_service: str
    status: str
    severity: str
    symptom_family: str
    summary_text: str
    root_cause_classification: str
    historical_finding: str | None


class IncidentKnowledgeBase:
    """Indexes historical incidents for similarity search via Qdrant HTTP API or local TF-IDF fallback."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        qdrant_url: str | None = None,
        qdrant_collection: str = "sentinelops_incidents",
        http_client: httpx.Client | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.qdrant_url = qdrant_url.rstrip("/") if qdrant_url else None
        self.qdrant_collection = qdrant_collection
        self._http_client = http_client

    def load_indexable_documents(
        self, *, exclude_incident_id: str | None = None, limit: int = 250
    ) -> list[IndexedIncidentDoc]:
        """Collect compact historical incident records cleanly without scanning raw telemetry."""
        docs: list[IndexedIncidentDoc] = []
        with transaction_scope(self.session_factory) as session:
            stmt = select(IncidentRecord).order_by(IncidentRecord.last_seen_at.desc()).limit(limit)
            rows = list(session.scalars(stmt).all())
            for row in rows:
                if exclude_incident_id and row.id == exclude_incident_id:
                    continue
                inv = session.scalar(
                    select(InvestigationRecord)
                    .where(InvestigationRecord.incident_id == row.id, InvestigationRecord.status == "ACCEPTED")
                    .order_by(InvestigationRecord.created_at.desc())
                )
                meta = row.metadata_json or {}
                verified = meta.get("verified_root_cause")
                if verified:
                    cls_label = "VERIFIED_HISTORICAL_ROOT_CAUSE"
                    finding = str(verified)
                elif inv and inv.selected_root_cause:
                    cls_label = "AI_HYPOTHESIS_ACCEPTED"
                    finding = str(inv.selected_root_cause.get("root_cause_description", ""))
                else:
                    cls_label = "RECORD_ONLY"
                    finding = None
                symptom_family = str(meta.get("symptom_family") or "unknown")
                symptoms = " ".join(str(x) for x in meta.get("probable_symptoms", []))
                text_blob = (
                    f"{row.primary_service} {' '.join(row.affected_services or [])} "
                    f"{symptom_family} {symptoms} {row.title} {row.description} {finding or ''}"
                ).strip()
                docs.append(
                    IndexedIncidentDoc(
                        incident_id=row.id,
                        incident_number=row.incident_number,
                        primary_service=row.primary_service,
                        status=row.status,
                        severity=row.severity,
                        symptom_family=symptom_family,
                        summary_text=text_blob[:1200],
                        root_cause_classification=cls_label,
                        historical_finding=finding,
                    )
                )
        return docs

    def _qdrant_upsert(self, client: httpx.Client, docs: list[IndexedIncidentDoc]) -> bool:
        if not self.qdrant_url or not docs:
            return False
        coll_url = f"{self.qdrant_url}/collections/{self.qdrant_collection}"
        client.put(coll_url, json={"vectors": {"size": _VECTOR_DIM, "distance": "Cosine"}}).raise_for_status()
        points = [
            {
                "id": abs(hash(d.incident_id)) % (2**31 - 1),
                "vector": _hashed_dense_vector(d.summary_text),
                "payload": {
                    "incident_id": d.incident_id,
                    "incident_number": d.incident_number,
                    "primary_service": d.primary_service,
                    "status": d.status,
                    "severity": d.severity,
                    "symptom_family": d.symptom_family,
                    "root_cause_classification": d.root_cause_classification,
                    "historical_finding": d.historical_finding,
                },
            }
            for d in docs
        ]
        client.put(f"{coll_url}/points?wait=true", json={"points": points}).raise_for_status()
        return True

    def _qdrant_search(
        self, query_text: str, *, docs: list[IndexedIncidentDoc], limit: int
    ) -> list[dict[str, Any]] | None:
        if not self.qdrant_url:
            return None
        owns_client = self._http_client is None
        client = self._http_client or httpx.Client(timeout=2.0)
        try:
            self._qdrant_upsert(client, docs)
            search_url = f"{self.qdrant_url}/collections/{self.qdrant_collection}/points/search"
            resp = client.post(
                search_url,
                json={"vector": _hashed_dense_vector(query_text), "limit": limit, "with_payload": True},
            )
            resp.raise_for_status()
            hits = resp.json().get("result", [])
            results: list[dict[str, Any]] = []
            for h in hits:
                pl = h.get("payload") or {}
                results.append(
                    {
                        "incident_id": pl.get("incident_id"),
                        "incident_number": pl.get("incident_number"),
                        "primary_service": pl.get("primary_service"),
                        "status": pl.get("status"),
                        "severity": pl.get("severity"),
                        "symptom_family": pl.get("symptom_family"),
                        "root_cause_classification": pl.get("root_cause_classification"),
                        "historical_finding": pl.get("historical_finding"),
                        "similarity_score": round(float(h.get("score", 0.0)), 4),
                        "backend": "qdrant",
                        "advisory_only": True,
                    }
                )
            return results
        except Exception:
            return None
        finally:
            if owns_client:
                client.close()

    def search_similar(
        self,
        *,
        query_text: str,
        exclude_incident_id: str | None = None,
        limit: int = 5,
    ) -> dict[str, Any]:
        """Return top-k historically similar incidents with strict advisory-only provenance tagging."""
        capped = max(1, min(limit, 15))
        docs = self.load_indexable_documents(exclude_incident_id=exclude_incident_id)
        if not docs or not query_text.strip():
            return {
                "available": False,
                "count": 0,
                "backend": "local_tfidf",
                "advisory_only": True,
                "provenance_warning": "Historical RAG results are advisory context only; never cite as live evidence.",
                "items": [],
            }

        qdrant_hits = self._qdrant_search(query_text, docs=docs, limit=capped)
        if qdrant_hits is not None:
            return {
                "available": bool(qdrant_hits),
                "count": len(qdrant_hits),
                "backend": "qdrant",
                "advisory_only": True,
                "provenance_warning": "Historical RAG results are advisory context only; never cite as live evidence.",
                "items": qdrant_hits,
            }

        corpus = [d.summary_text for d in docs] + [query_text]
        vec = TfidfVectorizer(ngram_range=(1, 2), max_features=2048)
        mat = vec.fit_transform(corpus)
        sims = cosine_similarity(mat[-1], mat[:-1]).flatten()
        ranked_indices = sorted(range(len(docs)), key=lambda i: float(sims[i]), reverse=True)[:capped]

        items: list[dict[str, Any]] = []
        for idx in ranked_indices:
            score = round(float(sims[idx]), 4)
            if score <= 0.0:
                continue
            d = docs[idx]
            items.append(
                {
                    "incident_id": d.incident_id,
                    "incident_number": d.incident_number,
                    "primary_service": d.primary_service,
                    "status": d.status,
                    "severity": d.severity,
                    "symptom_family": d.symptom_family,
                    "root_cause_classification": d.root_cause_classification,
                    "historical_finding": d.historical_finding,
                    "similarity_score": score,
                    "backend": "local_tfidf",
                    "advisory_only": True,
                }
            )
        return {
            "available": bool(items),
            "count": len(items),
            "backend": "local_tfidf",
            "advisory_only": True,
            "provenance_warning": "Historical RAG results are advisory context only; never cite as live evidence.",
            "items": items,
        }
