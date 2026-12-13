"""Bounded candidate lifecycle state independent of NATS 120s dedup window."""

from collections import OrderedDict
from datetime import datetime

from app.detection.schemas.candidate import CorrelatedIncidentCandidate


class CandidateLifecycleStore:
    """Maintains active and recently expired incident candidates with bounded memory."""

    def __init__(
        self,
        *,
        window_seconds: int = 180,
        cooldown_seconds: int = 300,
        max_candidates: int = 500,
    ) -> None:
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self.max_candidates = max_candidates
        self._candidates: OrderedDict[str, CorrelatedIncidentCandidate] = OrderedDict()
        self._last_published_signature: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {}

    def expire_stale(self, now: datetime) -> None:
        """Mark stale candidates EXPIRED once past window + cooldown."""
        ttl = self.window_seconds + self.cooldown_seconds
        for cid, cand in list(self._candidates.items()):
            if (now - cand.last_seen).total_seconds() > ttl and cand.status in {"OPEN", "UPDATED"}:
                self._candidates[cid] = cand.model_copy(update={"status": "EXPIRED"})

    def active_candidates(self, now: datetime) -> list[CorrelatedIncidentCandidate]:
        """Return currently active (OPEN or UPDATED) candidates."""
        self.expire_stale(now)
        return [c for c in self._candidates.values() if c.status in {"OPEN", "UPDATED"}]

    def upsert(self, candidate: CorrelatedIncidentCandidate) -> bool:
        """Insert or update candidate; returns True only if materially new/changed for publishing."""
        cid = candidate.candidate_id
        self._candidates[cid] = candidate
        self._candidates.move_to_end(cid)
        while len(self._candidates) > self.max_candidates:
            old_id, _ = self._candidates.popitem(last=False)
            self._last_published_signature.pop(old_id, None)

        sig = (
            candidate.severity,
            tuple(sorted(candidate.affected_services)),
            tuple(sorted(candidate.probable_symptoms)),
        )
        prev = self._last_published_signature.get(cid)
        if prev == sig:
            return False
        self._last_published_signature[cid] = sig
        return True

    def list_all(self) -> list[CorrelatedIncidentCandidate]:
        """Return all stored candidates newest-first."""
        return list(reversed(self._candidates.values()))
