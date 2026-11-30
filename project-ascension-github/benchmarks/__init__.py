"""Performance Benchmark Suite for Project ASCENSION.

Provides the core infrastructure for measuring, aggregating, and comparing
execution time and resource usage of critical operations within the application.
This package is instrumental for identifying performance bottlenecks, ensuring
SLAs are met, and preventing regressions during active development.

Run the full suite directly with: python benchmarks/run_benchmarks.py
"""

import json
import os
import statistics
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from modules.config import Config
from modules.logger import get_logger

# Module-level logger for capturing benchmark progress and failures
logger = get_logger("ascension.benchmarks")


@dataclass
class BenchmarkResult:
    """Represents the statistical result of a single benchmark operation.

    This data class encapsulates all relevant timing metrics and metadata for
    a specific operation that has been run multiple times. It forms the core
    data structure used for reporting, saving, and comparing benchmark data.

    Attributes:
        name (str): The logical category or subsystem name (e.g., "Parsers", "Database").
        operation (str): The specific operation being measured (e.g., "Parse Nmap XML").
        mean_time (float): The arithmetic mean (average) execution time in seconds.
        median_time (float): The median (50th percentile) execution time in seconds,
                             useful for ignoring outliers.
        p95_time (float): The 95th percentile execution time in seconds, indicating
                          the tail-end latency worst-case scenario.
        min_time (float): The fastest recorded execution time in seconds.
        max_time (float): The slowest recorded execution time in seconds.
        iterations (int): The total number of iterations that completed successfully
                          and were included in these calculations.
        timestamp (str): An ISO 8601 formatted UTC timestamp denoting when the
                         benchmark completed.
    """

    name: str
    operation: str
    mean_time: float
    median_time: float
    p95_time: float
    min_time: float
    max_time: float
    iterations: int
    timestamp: str

    def to_dict(self) -> Dict:
        """Converts the BenchmarkResult instance into a primitive dictionary.

        This is primarily used for serialization, such as when saving benchmark
        results to a JSON file for historical tracking or CI/CD artifacts.

        Returns:
            Dict: A dictionary mapping attribute names to their corresponding values.
        """
        # Utilize dataclasses.asdict for reliable and built-in serialization
        return asdict(self)


class BenchmarkRunner:
    """Manages the execution, aggregation, and reporting of benchmark operations.

    This runner acts as the orchestrator for all performance tests. It accepts functions
    to execute, measures their timing over multiple iterations, calculates robust
    statistical metrics, and provides utilities for saving or comparing these metrics
    against historical baselines.

    Attributes:
        iterations (int): The default number of times to run each registered benchmark.
                          Higher values provide more reliable statistics but take longer.
        results (List[BenchmarkResult]): A dynamically growing list of results collected
                                         during the runner's lifecycle.
    """

    def __init__(self, iterations: int = 10) -> None:
        """Initializes the BenchmarkRunner with specific configuration.

        Args:
            iterations (int, optional): The default number of iterations to execute for
                                        each benchmarked function. Defaults to 10.
        """
        self.iterations = iterations
        self.results: List[BenchmarkResult] = []

    def benchmark(
        self, name: str, operation: str, func: Callable, *args, **kwargs
    ) -> Optional[BenchmarkResult]:
        """Executes a target function multiple times and calculates performance metrics.

        This method acts as a wrapper around the target function, recording start and end
        times using a highly precise monotonic clock (`time.perf_counter`). It gracefully
        handles individual iteration failures, logging them without crashing the entire suite.

        Args:
            name (str): The subsystem or category name (e.g., "AI Engine").
            operation (str): A descriptive name for the specific action (e.g., "Vector Search").
            func (Callable): The actual Python function or method to execute.
            *args: Positional arguments to pass unaltered to `func`.
            **kwargs: Keyword arguments to pass unaltered to `func`.

        Returns:
            Optional[BenchmarkResult]: A compiled result object containing the calculated
                                       statistics, or None if absolutely all iterations failed.
        """
        logger.info(f"Benchmarking {name}: {operation}...")

        times = []
        for i in range(self.iterations):
            start = time.perf_counter()
            try:
                # Execute the target function with the provided arguments
                func(*args, **kwargs)
            except Exception as e:
                # Log failures but allow subsequent iterations to proceed
                logger.warning(f"Iteration {i + 1} failed with: {e}")
                continue
            end = time.perf_counter()
            # Record the duration of this specific iteration
            times.append(end - start)

        # Fail-safe: if no iterations succeeded, we cannot calculate statistics
        if not times:
            logger.error(f"Benchmark {name}:{operation} FAILED (all iterations failed)")
            return None

        # Calculate standard statistical metrics
        mean_time = statistics.mean(times)
        median_time = statistics.median(times)

        # Calculate the 95th percentile (P95) to understand tail latency.
        # This requires at least 2 data points for robust quantile calculation.
        if len(times) >= 2:
            try:
                # Use Python 3.8+ statistics.quantiles
                # n=20 divides data into 20 buckets (5% each).
                # The last boundary point [-1] is the 95th percentile.
                quantiles = statistics.quantiles(times, n=20)
                p95_time = quantiles[-1]
            except AttributeError:
                # Fallback mechanism for older Python versions or unexpected edge cases
                sorted_times = sorted(times)
                index = int(0.95 * len(sorted_times))
                p95_time = sorted_times[min(index, len(sorted_times) - 1)]
        else:
            # If only 1 successful iteration, P95 is simply that single time
            p95_time = max(times)

        min_time = min(times)
        max_time = max(times)

        # Construct the final result object with all calculated metrics
        result = BenchmarkResult(
            name=name,
            operation=operation,
            mean_time=mean_time,
            median_time=median_time,
            p95_time=p95_time,
            min_time=min_time,
            max_time=max_time,
            iterations=len(times),
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

        # Store result internally for later aggregation and reporting
        self.results.append(result)
        logger.info(
            f"Benchmark {name}:{operation} completed ({mean_time * 1000:.2f}ms avg)"
        )

        return result

    def print_summary(self) -> None:
        """Prints a highly structured, human-readable summary of all collected results.

        This method iterates through the stored `results` list, grouping them by their
        category `name`, and prints an aligned ASCII table displaying the Mean, Median,
        and P95 times in milliseconds.
        """
        print("\n" + "=" * 80)
        print("BENCHMARK SUMMARY")
        print("=" * 80)

        current_category = None
        for result in self.results:
            # Detect category changes to print a new sub-header
            if result.name != current_category:
                current_category = result.name
                print(f"\n{current_category}")
                print("-" * 80)
                print(f"{'Operation':<40} {'Mean':>10} {'Median':>10} {'P95':>10}")
                print("-" * 80)

            # Format times as milliseconds (ms) for better readability
            print(
                f"{result.operation:<40} {result.mean_time * 1000:>9.2f}ms "
                f"{result.median_time * 1000:>9.2f}ms {result.p95_time * 1000:>9.2f}ms"
            )

        print("\n" + "=" * 80)

    def save_results(self, filename: Optional[str] = None) -> None:
        """Serializes and saves the collected benchmark results to a structured JSON file.

        This file can be used for debugging, charting over time, or ingestion by
        performance monitoring tools.

        Args:
            filename (Optional[str], optional): The absolute or relative path to the destination JSON file.
                If None, it defaults to 'benchmark_results.json' within the project's 'benchmarks' directory.
        """
        if filename is None:
            # Construct a safe absolute path using the application's base directory config
            filename = os.path.join(
                Config.BASE_DIR, "benchmarks", "benchmark_results.json"
            )

        # Construct the payload
        data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "iterations": self.iterations,
            "results": [r.to_dict() for r in self.results],
        }

        # Ensure the target directory structure exists before attempting to write
        os.makedirs(os.path.dirname(filename), exist_ok=True)

        with open(filename, "w") as f:
            json.dump(data, f, indent=2)

        logger.info(f"Results saved to {filename}")

    def compare_with_baseline(self, baseline_file: Optional[str] = None) -> None:
        """Analyzes current results against a saved baseline to detect performance shifts.

        This is a critical CI/CD tool. It loads a previously saved "baseline" JSON file,
        matches operations by their unique name and operation key, and calculates the
        percentage difference in mean execution time. It explicitly reports any deviations
        (regressions or improvements) greater than a 10% threshold.

        Args:
            baseline_file (Optional[str], optional): The path to the authoritative baseline JSON file.
                If None, defaults to 'benchmark_baselines.json' in the benchmarks directory.
        """
        if baseline_file is None:
            baseline_file = os.path.join(
                Config.BASE_DIR, "benchmarks", "benchmark_baselines.json"
            )

        try:
            with open(baseline_file, "r") as f:
                baseline_data = json.load(f)

            # Create a rapid-lookup dictionary for baseline results keyed by "Category::Operation"
            baseline_results = {
                f"{r['name']}::{r['operation']}": r for r in baseline_data["results"]
            }

            print("\n" + "=" * 80)
            print("REGRESSION ANALYSIS (vs Baseline)")
            print("=" * 80)

            regressions = []
            improvements = []

            for result in self.results:
                key = f"{result.name}::{result.operation}"
                if key in baseline_results:
                    baseline = baseline_results[key]
                    current_time = result.mean_time
                    baseline_time = baseline["mean_time"]

                    # Calculate percentage difference relative to the baseline
                    diff_pct = ((current_time - baseline_time) / baseline_time) * 100

                    # Threshold set at 10% to ignore minor system noise
                    if diff_pct > 10:  # Operation is significantly slower
                        regressions.append((result.operation, diff_pct))
                    elif diff_pct < -10:  # Operation is significantly faster
                        improvements.append((result.operation, diff_pct))

            # Report findings to standard output
            if regressions:
                print("\n[!] Performance Regressions:")
                for op, diff in regressions:
                    print(f"  - {op}: {diff:+.1f}% slower")

            if improvements:
                print("\n[+] Performance Improvements:")
                for op, diff in improvements:
                    print(f"  - {op}: {abs(diff):.1f}% faster")

            # If arrays are empty, the system is stable within acceptable margins
            if not regressions and not improvements:
                print("\n[OK] No significant performance changes detected")

            print("=" * 80)

        except FileNotFoundError:
            logger.warning(f"Baseline file not found: {baseline_file}")
            print("Run with --save-baseline to create a baseline")

    def save_as_baseline(self, filename: Optional[str] = None) -> None:
        """Promotes the current run's results to act as the new authoritative baseline.

        This method effectively overwrites the existing baseline file with the current
        data, resetting the comparison point for future `compare_with_baseline` calls.

        Args:
            filename (Optional[str], optional): The target path for the baseline file.
                If None, defaults to 'benchmark_baselines.json' in the benchmarks directory.
        """
        if filename is None:
            filename = os.path.join(
                Config.BASE_DIR, "benchmarks", "benchmark_baselines.json"
            )
        # Re-use the existing saving logic to write the baseline file
        self.save_results(filename)
        logger.info(f"Baseline saved to {filename}")
