"""PostgreSQL/SQLite SQLAlchemy-backed LangGraph BaseCheckpointSaver."""

import asyncio
from collections.abc import AsyncIterator, Iterator, Sequence
from datetime import UTC, datetime
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import (
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    get_checkpoint_id,
)
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from sqlalchemy import Select, delete, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.database.session import transaction_scope
from app.investigations.models import LangGraphCheckpointRecord, LangGraphWriteRecord

_SENSITIVE_KEYS = frozenset({"api_key", "password", "secret", "token", "authorization", "x-api-key"})


def sanitize_checkpoint_state(obj: Any) -> Any:
    """Recursively strip any accidental secret-bearing keys before storing JSON snapshots."""
    if isinstance(obj, dict):
        return {
            k: ("[REDACTED]" if str(k).lower() in _SENSITIVE_KEYS else sanitize_checkpoint_state(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [sanitize_checkpoint_state(item) for item in obj]
    return obj


class SqlAlchemyCheckpointSaver(BaseCheckpointSaver[str]):
    """Persist LangGraph checkpoints & pending channel writes inside PostgreSQL or SQLite."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        super().__init__(serde=JsonPlusSerializer())
        self.session_factory = session_factory

    def get_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        """Load the latest or requested checkpoint tuple for ``thread_id``."""
        configurable = config.get("configurable", {})
        thread_id = str(configurable["thread_id"])
        checkpoint_ns = str(configurable.get("checkpoint_ns", ""))
        checkpoint_id = get_checkpoint_id(config)

        with transaction_scope(self.session_factory) as session:
            stmt: Select[tuple[LangGraphCheckpointRecord]] = select(LangGraphCheckpointRecord).where(
                LangGraphCheckpointRecord.thread_id == thread_id,
                LangGraphCheckpointRecord.checkpoint_ns == checkpoint_ns,
            )
            if checkpoint_id:
                stmt = stmt.where(LangGraphCheckpointRecord.checkpoint_id == checkpoint_id)
            else:
                stmt = stmt.order_by(LangGraphCheckpointRecord.checkpoint_id.desc()).limit(1)
            row = session.scalar(stmt)
            if row is None:
                return None

            writes_rows = list(
                session.scalars(
                    select(LangGraphWriteRecord)
                    .where(
                        LangGraphWriteRecord.thread_id == thread_id,
                        LangGraphWriteRecord.checkpoint_ns == checkpoint_ns,
                        LangGraphWriteRecord.checkpoint_id == row.checkpoint_id,
                    )
                    .order_by(LangGraphWriteRecord.idx.asc())
                ).all()
            )
            cp_tag, meta_tag = row.type_tag.split("|", 1) if "|" in row.type_tag else (row.type_tag, "json")
            checkpoint: Checkpoint = self.serde.loads_typed((cp_tag, row.checkpoint_blob))
            metadata: CheckpointMetadata = self.serde.loads_typed((meta_tag, row.metadata_blob))
            pending_writes = [
                (w.task_id, w.channel, self.serde.loads_typed((w.type_tag, w.value_blob))) for w in writes_rows
            ]
            parent_config: RunnableConfig | None = (
                {
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": row.parent_checkpoint_id,
                    }
                }
                if row.parent_checkpoint_id
                else None
            )
            return CheckpointTuple(
                config={
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": row.checkpoint_id,
                    }
                },
                checkpoint=checkpoint,
                metadata=metadata,
                parent_config=parent_config,
                pending_writes=pending_writes,
            )

    def list(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> Iterator[CheckpointTuple]:
        """Yield stored checkpoints matching optional config filters."""
        del filter
        stmt: Select[tuple[LangGraphCheckpointRecord]] = select(LangGraphCheckpointRecord)
        if config:
            conf = config.get("configurable", {})
            if "thread_id" in conf:
                stmt = stmt.where(LangGraphCheckpointRecord.thread_id == str(conf["thread_id"]))
            if "checkpoint_ns" in conf:
                stmt = stmt.where(LangGraphCheckpointRecord.checkpoint_ns == str(conf["checkpoint_ns"]))
        if before:
            b_id = get_checkpoint_id(before)
            if b_id:
                stmt = stmt.where(LangGraphCheckpointRecord.checkpoint_id < b_id)
        stmt = stmt.order_by(LangGraphCheckpointRecord.checkpoint_id.desc())
        if limit is not None:
            stmt = stmt.limit(limit)

        with transaction_scope(self.session_factory) as session:
            rows = list(session.scalars(stmt).all())
        for row in rows:
            cp_tag, meta_tag = row.type_tag.split("|", 1) if "|" in row.type_tag else (row.type_tag, "json")
            checkpoint = self.serde.loads_typed((cp_tag, row.checkpoint_blob))
            metadata = self.serde.loads_typed((meta_tag, row.metadata_blob))
            yield CheckpointTuple(
                config={
                    "configurable": {
                        "thread_id": row.thread_id,
                        "checkpoint_ns": row.checkpoint_ns,
                        "checkpoint_id": row.checkpoint_id,
                    }
                },
                checkpoint=checkpoint,
                metadata=metadata,
            )

    def put(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        """Persist a LangGraph checkpoint snapshot atomically."""
        del new_versions
        conf = config.get("configurable", {})
        thread_id = str(conf["thread_id"])
        checkpoint_ns = str(conf.get("checkpoint_ns", ""))
        parent_id = conf.get("checkpoint_id")
        checkpoint_id = str(checkpoint["id"])

        type_tag, cp_blob = self.serde.dumps_typed(checkpoint)
        meta_tag, meta_blob = self.serde.dumps_typed(metadata)
        stored_tag = f"{type_tag}|{meta_tag}"

        with transaction_scope(self.session_factory) as session:
            existing = session.get(LangGraphCheckpointRecord, (thread_id, checkpoint_ns, checkpoint_id))
            if existing is None:
                session.add(
                    LangGraphCheckpointRecord(
                        thread_id=thread_id,
                        checkpoint_ns=checkpoint_ns,
                        checkpoint_id=checkpoint_id,
                        parent_checkpoint_id=str(parent_id) if parent_id else None,
                        type_tag=stored_tag,
                        checkpoint_blob=cp_blob,
                        metadata_blob=meta_blob,
                        created_at=datetime.now(UTC),
                    )
                )
            else:
                existing.type_tag = stored_tag
                existing.checkpoint_blob = cp_blob
                existing.metadata_blob = meta_blob

        return {
            "configurable": {
                "thread_id": thread_id,
                "checkpoint_ns": checkpoint_ns,
                "checkpoint_id": checkpoint_id,
            }
        }

    def put_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        """Persist intermediate channel writes for fault recovery."""
        del task_path
        conf = config.get("configurable", {})
        thread_id = str(conf["thread_id"])
        checkpoint_ns = str(conf.get("checkpoint_ns", ""))
        checkpoint_id = str(conf["checkpoint_id"])

        with transaction_scope(self.session_factory) as session:
            for idx, (channel, value) in enumerate(writes):
                val_tag, val_blob = self.serde.dumps_typed(value)
                existing = session.get(LangGraphWriteRecord, (thread_id, checkpoint_ns, checkpoint_id, task_id, idx))
                if existing is None:
                    session.add(
                        LangGraphWriteRecord(
                            thread_id=thread_id,
                            checkpoint_ns=checkpoint_ns,
                            checkpoint_id=checkpoint_id,
                            task_id=task_id,
                            idx=idx,
                            channel=channel,
                            type_tag=val_tag,
                            value_blob=val_blob,
                        )
                    )

    def delete_thread(self, thread_id: str) -> None:
        with transaction_scope(self.session_factory) as session:
            session.execute(delete(LangGraphWriteRecord).where(LangGraphWriteRecord.thread_id == thread_id))
            session.execute(delete(LangGraphCheckpointRecord).where(LangGraphCheckpointRecord.thread_id == thread_id))

    def count_checkpoints(self, thread_id: str) -> int:
        with transaction_scope(self.session_factory) as session:
            return int(
                session.scalar(
                    select(func.count(LangGraphCheckpointRecord.checkpoint_id)).where(
                        LangGraphCheckpointRecord.thread_id == thread_id
                    )
                )
                or 0
            )

    async def aget_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        return await asyncio.to_thread(self.get_tuple, config)

    async def alist(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> AsyncIterator[CheckpointTuple]:
        items = await asyncio.to_thread(lambda: list(self.list(config, filter=filter, before=before, limit=limit)))
        for item in items:
            yield item

    async def aput(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        return await asyncio.to_thread(self.put, config, checkpoint, metadata, new_versions)

    async def aput_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        await asyncio.to_thread(self.put_writes, config, writes, task_id, task_path)
