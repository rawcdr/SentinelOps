"""Lightweight deterministic log template extraction and unseen-template tracking."""

import re
from collections import Counter

from app.data.normalization.log_normalizer import normalize_log_message
from app.data.normalization.timestamps import build_deterministic_id

_NUM_RE = re.compile(r"\b\d+\b")


def extract_template(message: str, *, normalized_message: str | None = None) -> tuple[str, str]:
    """Return (template_id, template_text) from a raw or normalized log message."""
    base = normalized_message or normalize_log_message(message)
    templated = _NUM_RE.sub("<NUM>", base)
    tid = "T_" + build_deterministic_id(templated, length=10)
    return tid, templated


class TemplateTracker:
    """Bounded tracker counting template frequencies and flagging unseen templates."""

    def __init__(self, *, max_templates: int = 5000, warm_up_events: int = 20) -> None:
        self.max_templates = max_templates
        self.warm_up_events = warm_up_events
        self.counts: Counter[str] = Counter()
        self.total_seen = 0

    def observe(self, template_id: str) -> tuple[int, bool]:
        """Record ``template_id`` and return (count, is_unseen_after_warmup)."""
        was_unseen = template_id not in self.counts
        is_novel = was_unseen and self.total_seen >= self.warm_up_events
        if was_unseen and len(self.counts) >= self.max_templates:
            least_common, _ = self.counts.most_common()[-1]
            del self.counts[least_common]
        self.counts[template_id] += 1
        self.total_seen += 1
        return self.counts[template_id], is_novel
