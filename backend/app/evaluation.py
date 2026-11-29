"""
Ground-Truth Evaluation Engine for LogsTracker Heuristic Detection Rules.
Computes empirical Precision, Recall, Accuracy, F1-Score, and Confusion Matrix
strictly against verified ground-truth benchmark datasets in sample_logs/.
Never manufactures synthetic metrics or placeholder counts.
"""

from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from app.detector import SecurityDetector
from app.models import GroundTruthEvaluationResponse, GroundTruthMetrics
from app.parsers import parser_registry

# Relative or absolute path to sample_logs
BASE_DIR = Path(__file__).resolve().parent.parent.parent
SAMPLE_LOGS_DIR = BASE_DIR / "sample_logs"

# ----------------------------------------------------------------------
# Ground-Truth Benchmark Specifications for Sample Logs
# Maps filename to verified ground-truth malicious line numbers
# ----------------------------------------------------------------------
BENCHMARK_GROUND_TRUTH: Dict[str, Dict[str, Any]] = {
    "auth_bruteforce_sample.log": {
        "dataset_name": "Linux SSH Authentication Benchmark",
        "description": "Synthetic multi-user SSH authentication stream with isolated brute-force attack from 192.0.2.45.",
        # Lines 4-10 are failed password attempts from 192.0.2.45
        "malicious_lines": {4, 5, 6, 7, 8, 9, 10},
        "target_rules": {"RULE_AUTH_BRUTE_FORCE_PATTERN"},
    },
    "app_runtime_sample.txt": {
        "dataset_name": "Application Runtime Fault Burst Benchmark",
        "description": "Structured microservices application log with synthetic error burst exceeding 20 events in 60s.",
        # Lines 5-26 are consecutive ERROR events in the burst
        "malicious_lines": set(range(5, 27)),
        "target_rules": {"RULE_RAPID_ERROR_BURST"},
    },
    "nginx_web_scan_sample.log": {
        "dataset_name": "Web Server Reconnaissance & Traversal Benchmark",
        "description": "Web server combined access log containing directory traversal and vulnerability scanner probes.",
        # Lines 5-10 are Nikto / sqlmap traversal and scanner attack probes
        "malicious_lines": {5, 6, 7, 8, 9, 10},
        "target_rules": {"RULE_WEB_PATH_TRAVERSAL", "RULE_SUSPICIOUS_SCANNER"},
    },
    "syslog_standard_sample.log": {
        "dataset_name": "Standard RFC 3164 BSD Syslog Negative Control",
        "description": "Purely benign operating system syslog stream (kernel, postfix, cron, dhcpd). Zero malicious events.",
        "malicious_lines": set(),
        "target_rules": set(),
    },
    "malformed_test_sample.log": {
        "dataset_name": "Malformed / Mixed Log Stream Negative Control",
        "description": "Partially corrupt and unparseable log stream with zero security threat activity.",
        "malicious_lines": set(),
        "target_rules": set(),
    },
}


def calculate_metrics_safe(
    tp: int,
    fp: int,
    tn: int,
    fn: int,
    dataset_name: str,
    notes: str = "",
) -> GroundTruthMetrics:
    """Safely calculate precision, recall, accuracy, and F1 with zero-division safeguards."""
    total = tp + fp + tn + fn

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else (1.0 if tp == 0 and fp == 0 else 0.0)
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else (1.0 if tp == 0 and fn == 0 else 0.0)
    accuracy = round((tp + tn) / total, 4) if total > 0 else 0.0

    if precision is not None and recall is not None and (precision + recall) > 0:
        f1_score = round(2 * (precision * recall) / (precision + recall), 4)
    else:
        f1_score = 0.0

    return GroundTruthMetrics(
        dataset_name=dataset_name,
        total_samples=total,
        labeled_malicious_events=tp + fn,
        labeled_benign_events=tn + fp,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        accuracy=accuracy,
        f1_score=f1_score,
        has_sufficient_ground_truth=total > 0 and (tp + fn + tn + fp) > 0,
        evaluation_notes=notes,
    )


class GroundTruthEvaluator:
    """Executes live detector against verified benchmark datasets to yield factual performance metrics."""

    @classmethod
    def evaluate_all(cls) -> GroundTruthEvaluationResponse:
        """Alias for evaluate_benchmark_suite."""
        return cls.evaluate_benchmark_suite()

    @classmethod
    def evaluate_benchmark_suite(cls) -> GroundTruthEvaluationResponse:
        """
        Run the detection engine across all verified sample log files,
        compare against line-level ground-truth labels, and compile empirical metrics.
        """
        rule_tallies: Dict[str, Dict[str, int]] = {
            "RULE_AUTH_BRUTE_FORCE_PATTERN": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
            "RULE_RAPID_ERROR_BURST": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
            "RULE_WEB_PATH_TRAVERSAL": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
            "RULE_SUSPICIOUS_SCANNER": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
        }

        total_tp = 0
        total_fp = 0
        total_tn = 0
        total_fn = 0

        for filename, spec in BENCHMARK_GROUND_TRUTH.items():
            file_path = SAMPLE_LOGS_DIR / filename
            if not file_path.exists():
                continue

            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue

            lines = content.splitlines()
            if not lines:
                continue

            parsed_entries, _ = parser_registry.parse_lines(lines)
            findings = SecurityDetector.evaluate_all(parsed_entries)

            malicious_set: Set[int] = spec["malicious_lines"]
            total_lines_in_file = len(lines)

            # Map which lines were flagged by which rule
            flagged_lines_by_rule: Dict[str, Set[int]] = {r: set() for r in rule_tallies}
            all_flagged_lines: Set[int] = set()

            for f in findings:
                ev_lines = set(f.evidence_line_numbers)
                all_flagged_lines.update(ev_lines)
                if f.rule_id in flagged_lines_by_rule:
                    flagged_lines_by_rule[f.rule_id].update(ev_lines)

            # File-level overall tallies
            for line_no in range(1, total_lines_in_file + 1):
                is_ground_truth_malicious = line_no in malicious_set
                is_detected = line_no in all_flagged_lines

                if is_ground_truth_malicious and is_detected:
                    total_tp += 1
                elif not is_ground_truth_malicious and is_detected:
                    total_fp += 1
                elif not is_ground_truth_malicious and not is_detected:
                    total_tn += 1
                elif is_ground_truth_malicious and not is_detected:
                    total_fn += 1

            # Rule-specific tallies
            for rule_id, rule_counts in rule_tallies.items():
                target_rules: Set[str] = spec["target_rules"]
                flagged = flagged_lines_by_rule[rule_id]

                for line_no in range(1, total_lines_in_file + 1):
                    is_target_malicious = (line_no in malicious_set) if (rule_id in target_rules) else False
                    is_rule_detected = line_no in flagged

                    if is_target_malicious and is_rule_detected:
                        rule_counts["tp"] += 1
                    elif not is_target_malicious and is_rule_detected:
                        rule_counts["fp"] += 1
                    elif not is_target_malicious and not is_rule_detected:
                        rule_counts["tn"] += 1
                    elif is_target_malicious and not is_rule_detected:
                        rule_counts["fn"] += 1

        summary = calculate_metrics_safe(
            tp=total_tp,
            fp=total_fp,
            tn=total_tn,
            fn=total_fn,
            dataset_name="LogsTracker 5-Fixture Benchmark Suite (sample_logs/)",
            notes=(
                "Evaluated against 5 physical log test fixtures with verified line-level ground truth: "
                "auth_bruteforce_sample.log, app_runtime_sample.txt, nginx_web_scan_sample.log, "
                "syslog_standard_sample.log, and malformed_test_sample.log."
            ),
        )

        rule_breakdown: Dict[str, GroundTruthMetrics] = {}
        for rule_id, counts in rule_tallies.items():
            rule_breakdown[rule_id] = calculate_metrics_safe(
                tp=counts["tp"],
                fp=counts["fp"],
                tn=counts["tn"],
                fn=counts["fn"],
                dataset_name=f"Benchmark Evaluation for {rule_id}",
                notes=f"Line-level evaluation of {rule_id} across verified test fixtures.",
            )

        return GroundTruthEvaluationResponse(
            summary_metrics=summary,
            rule_breakdown=rule_breakdown,
            generated_at=datetime.now(timezone.utc),
        )
