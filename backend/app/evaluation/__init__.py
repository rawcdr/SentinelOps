"""End-to-End Evaluation, Benchmarking & Performance Optimization Framework."""

from app.evaluation.schemas import (
    BootstrapCI,
    CorrelationBenchmarkRecord,
    DatasetInventoryEntry,
    DetectionBenchmarkRecord,
    E2EScenarioDefinition,
    E2EScenarioOutcome,
    EvaluationCategory,
    EvaluationSuiteName,
    EvaluationSuiteReport,
    EvidenceGroundingRecord,
    ExperimentMetadata,
    FailureInjectionOutcome,
    InvestigationBenchmarkRecord,
    PerformanceBenchmarkRecord,
    RecoveryBenchmarkRecord,
    RemediationSafetyCaseResult,
    RemediationSafetySummary,
)
from app.evaluation.service import EvaluationSuiteService

__all__ = [
    "BootstrapCI",
    "CorrelationBenchmarkRecord",
    "DatasetInventoryEntry",
    "DetectionBenchmarkRecord",
    "E2EScenarioDefinition",
    "E2EScenarioOutcome",
    "EvaluationCategory",
    "EvaluationSuiteName",
    "EvaluationSuiteReport",
    "EvaluationSuiteService",
    "EvidenceGroundingRecord",
    "ExperimentMetadata",
    "FailureInjectionOutcome",
    "InvestigationBenchmarkRecord",
    "PerformanceBenchmarkRecord",
    "RecoveryBenchmarkRecord",
    "RemediationSafetyCaseResult",
    "RemediationSafetySummary",
]
