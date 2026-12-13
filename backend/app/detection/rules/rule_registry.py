"""Rule registry loading validated YAML rule configs into runnable rule evaluators."""

from pathlib import Path

import yaml

from app.detection.rules.base_rule import BaseDetectionRule
from app.detection.rules.duration_rules import DurationAndHealthRule
from app.detection.rules.rate_rules import ErrorRateRule
from app.detection.rules.threshold_rules import ThresholdAndTrendRule
from app.detection.schemas.config import DetectionRuleConfig, DetectorSuiteConfig


def default_rules_yaml_path() -> Path:
    """Return path to default_rules.yaml."""
    return Path(__file__).resolve().parents[1] / "config" / "default_rules.yaml"


def load_detector_suite_config(path: Path | None = None) -> DetectorSuiteConfig:
    """Load and validate DetectorSuiteConfig from YAML."""
    cfg_path = path or default_rules_yaml_path()
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    return DetectorSuiteConfig.model_validate(raw)


class RuleRegistry:
    """Instantiates and manages configured deterministic detection rules."""

    def __init__(self, config: DetectorSuiteConfig | None = None) -> None:
        self.suite_config = config or load_detector_suite_config()
        self._rules: dict[str, BaseDetectionRule] = {}
        for rule_cfg in self.suite_config.rules:
            self._rules[rule_cfg.rule_id] = self._build_rule(rule_cfg)

    @staticmethod
    def _build_rule(cfg: DetectionRuleConfig) -> BaseDetectionRule:
        if cfg.rule_kind in {"threshold", "trend"}:
            return ThresholdAndTrendRule(cfg)
        if cfg.rule_kind == "rate":
            return ErrorRateRule(cfg)
        return DurationAndHealthRule(cfg)

    def list_configs(self) -> list[DetectionRuleConfig]:
        """Return configurations for all registered rules."""
        return [r.config for r in self._rules.values()]

    def list_enabled_rules(self) -> list[BaseDetectionRule]:
        """Return currently enabled rule evaluators."""
        return [r for r in self._rules.values() if r.config.enabled]

    def set_enabled(self, rule_id: str, enabled: bool) -> DetectionRuleConfig:
        """Enable or disable a rule safely by ID."""
        if rule_id not in self._rules:
            raise KeyError(f"Unknown rule_id: {rule_id}")
        rule = self._rules[rule_id]
        rule.config = rule.config.model_copy(update={"enabled": enabled})
        return rule.config
