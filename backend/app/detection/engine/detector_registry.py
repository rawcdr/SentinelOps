"""Registry coordinating rule, statistical, log, trace, and optional ML detectors."""

from app.detection.log_analysis.pattern_detector import LogPatternDetector
from app.detection.ml.model_registry import MLModelRegistry
from app.detection.rules.rule_registry import RuleRegistry, load_detector_suite_config
from app.detection.schemas.config import DetectorSuiteConfig
from app.detection.statistical.change_detection import PageHinkleyDetector
from app.detection.statistical.ewma import EWMADetector
from app.detection.statistical.zscore import RollingZScoreDetector
from app.detection.trace_analysis.latency_detector import TraceLatencyDetector


class DetectorRegistry:
    """Instantiates and exposes all deterministic and optional ML detectors."""

    def __init__(
        self,
        *,
        config: DetectorSuiteConfig | None = None,
        ml_registry: MLModelRegistry | None = None,
        enable_statistical: bool = True,
        enable_ml: bool = True,
    ) -> None:
        self.config = config or load_detector_suite_config()
        self.rule_registry = RuleRegistry(self.config)
        self.ml_registry = ml_registry or MLModelRegistry()
        self.enable_statistical = enable_statistical
        self.enable_ml = enable_ml

        self.zscore = RollingZScoreDetector(
            window_size=self.config.zscore_window_size,
            min_observations=self.config.zscore_min_observations,
            z_threshold=self.config.zscore_threshold,
        )
        self.ewma = EWMADetector(
            alpha=self.config.ewma_alpha,
            min_observations=self.config.ewma_min_observations,
            deviation_sigma=self.config.ewma_deviation_sigma,
        )
        self.page_hinkley = PageHinkleyDetector(
            delta=self.config.page_hinkley_delta,
            lambda_threshold=self.config.page_hinkley_lambda,
            min_observations=self.config.page_hinkley_min_observations,
        )
        self.log_detector = LogPatternDetector(
            window_seconds=self.config.log_window_seconds,
            burst_threshold=self.config.log_error_burst_threshold,
            template_repeat_threshold=self.config.log_template_repeat_threshold,
        )
        self.trace_detector = TraceLatencyDetector(
            slow_span_ms=self.config.trace_slow_span_ms,
            baseline_multiplier=self.config.trace_baseline_multiplier,
        )
