"""Official GitHub Actions per-minute runner pricing and runaway cost estimator."""

import math
from typing import Iterable, Tuple

# Official GitHub-hosted runner per-minute USD rates (rounded up per minute, matching GitHub billing)
RUNNER_RATES_USD_PER_MIN = {
    # Standard Linux
    "ubuntu-latest": 0.008,
    "ubuntu-24.04": 0.008,
    "ubuntu-22.04": 0.008,
    "ubuntu-20.04": 0.008,
    "ubuntu-slim": 0.004,
    # Larger Linux runners
    "ubuntu-latest-4-cores": 0.016,
    "ubuntu-4-core": 0.016,
    "ubuntu-latest-8-cores": 0.032,
    "ubuntu-8-core": 0.032,
    "ubuntu-latest-16-cores": 0.064,
    "ubuntu-16-core": 0.064,
    "ubuntu-latest-32-cores": 0.128,
    "ubuntu-32-core": 0.128,
    "ubuntu-latest-64-cores": 0.256,
    "ubuntu-64-core": 0.256,
    # Windows
    "windows-latest": 0.016,
    "windows-2025": 0.016,
    "windows-2022": 0.016,
    "windows-2019": 0.016,
    "windows-latest-8-cores": 0.064,
    "windows-8-core": 0.064,
    "windows-latest-16-cores": 0.128,
    "windows-16-core": 0.128,
    "windows-latest-32-cores": 0.256,
    "windows-32-core": 0.256,
    # macOS (10x-20x Linux!)
    "macos-latest": 0.08,
    "macos-15": 0.08,
    "macos-14": 0.08,
    "macos-13": 0.08,
    "macos-12": 0.08,
    "macos-latest-large": 0.12,
    "macos-15-large": 0.12,
    "macos-14-large": 0.12,
    "macos-13-large": 0.12,
    "macos-latest-xlarge": 0.16,
    "macos-15-xlarge": 0.16,
    "macos-14-xlarge": 0.16,
    "macos-13-xlarge": 0.16,
    # GPU runners
    "ubuntu-gpu": 0.07,
    "gpu-t4": 0.07,
    "gpu-a100": 0.50,
}

DEFAULT_RATE_USD_PER_MIN = 0.008


def resolve_runner_rate(runner_label: str) -> Tuple[float, str]:
    """Return (usd_per_minute, normalized_tier) for a GitHub Actions runner label."""
    if not runner_label:
        return DEFAULT_RATE_USD_PER_MIN, "ubuntu-standard"

    label = runner_label.strip().lower().strip("\"'[]")
    if label in RUNNER_RATES_USD_PER_MIN:
        return RUNNER_RATES_USD_PER_MIN[label], label

    if "self-hosted" in label:
        return 0.0, "self-hosted"
    if "a100" in label or "h100" in label:
        return 0.50, "gpu-high"
    if "gpu" in label or "t4" in label:
        return 0.07, "gpu-standard"
    if "macos" in label:
        if "xlarge" in label:
            return 0.16, "macos-xlarge"
        if "large" in label:
            return 0.12, "macos-large"
        return 0.08, "macos-standard"
    if "windows" in label:
        if "64" in label:
            return 0.512, "windows-64-core"
        if "32" in label:
            return 0.256, "windows-32-core"
        if "16" in label:
            return 0.128, "windows-16-core"
        if "8" in label:
            return 0.064, "windows-8-core"
        return 0.016, "windows-standard"
    if "ubuntu" in label or "linux" in label:
        if "64" in label:
            return 0.256, "ubuntu-64-core"
        if "32" in label:
            return 0.128, "ubuntu-32-core"
        if "16" in label:
            return 0.064, "ubuntu-16-core"
        if "8" in label:
            return 0.032, "ubuntu-8-core"
        if "4" in label and "24.04" not in label:
            return 0.016, "ubuntu-4-core"
        return 0.008, "ubuntu-standard"

    # Matrix expression fallback (e.g., ${{ matrix.os }}) -> conservative blended estimate
    if "matrix" in label:
        return 0.035, "matrix-dynamic"

    return DEFAULT_RATE_USD_PER_MIN, label


def calculate_run_cost(
    runner_label: str,
    duration_seconds: float,
    job_count: int = 1,
) -> float:
    """Calculate billable USD cost for a GitHub Actions workflow run.

    GitHub rounds each job's execution time UP to the nearest whole minute.
    """
    rate, _ = resolve_runner_rate(runner_label)
    if rate <= 0 or duration_seconds <= 0:
        return 0.0
    billable_minutes = max(1, math.ceil(duration_seconds / 60.0))
    return round(rate * billable_minutes * max(1, int(job_count)), 4)


def estimate_runaway_savings(
    runner_label: str,
    avg_duration_seconds: float,
    job_count: int,
    runs_per_hour: float,
    unattended_hours: float = 8.0,
) -> float:
    """Estimate USD saved by tripping a circuit breaker before an unattended overnight loop."""
    per_run_cost = calculate_run_cost(
        runner_label=runner_label,
        duration_seconds=max(avg_duration_seconds, 120.0),
        job_count=max(job_count, 1),
    )
    projected_runs = max(runs_per_hour, 6.0) * unattended_hours
    return round(per_run_cost * projected_runs, 2)


def is_expensive_runner(runner_label: str) -> bool:
    rate, _ = resolve_runner_rate(runner_label)
    return rate >= 0.032


def max_rate_from_runners(runners: Iterable[str]) -> Tuple[float, str]:
    best_rate = DEFAULT_RATE_USD_PER_MIN
    best_tier = "ubuntu-standard"
    for r in runners:
        rate, tier = resolve_runner_rate(r)
        if rate > best_rate:
            best_rate, best_tier = rate, tier
    return best_rate, best_tier
