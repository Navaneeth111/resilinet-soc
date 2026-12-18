"""CLI entrypoint for running Milestone 6B reproducible experiments."""

import argparse
import asyncio
import tempfile
from pathlib import Path

from resilinet_soc.evaluation.models import DatasetSplitConfig, SplitStrategy
from resilinet_soc.evaluation.runner import EvaluationExperimentRunner


async def _main_async(args: argparse.Namespace) -> None:
    runner = EvaluationExperimentRunner()
    csv_paths = [Path(p) for p in args.csv] if args.csv else None
    out_dir = Path(args.output_dir) if args.output_dir else None
    split = DatasetSplitConfig(
        strategy=args.split_strategy,
        random_seed=args.seed,
    )
    with tempfile.TemporaryDirectory(prefix="resilinet_m6b_") as tmp:
        result, exported = await runner.run_full_suite(
            experiment_id=args.experiment_id,
            work_dir=Path(tmp),
            output_dir=out_dir,
            csv_paths=csv_paths,
            split_config=split,
        )
    print(f"Experiment {result.manifest.experiment_id} complete:")
    for key, path in sorted(exported.items()):
        print(f"  {key}: {path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="RESILINET-SOC Milestone 6B Evaluation Runner")
    parser.add_argument("--experiment-id", default="m6b-baseline-eval")
    parser.add_argument("--output-dir", default=None)
    parser.add_argument("--csv", nargs="*", default=None)
    parser.add_argument(
        "--split-strategy",
        default="capture_file_aware",
        choices=["capture_file_aware", "time_aware_grouped", "stratified_grouped"],
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    # Narrow split_strategy literal type cleanly
    strategy: SplitStrategy = args.split_strategy
    args.split_strategy = strategy
    asyncio.run(_main_async(args))


if __name__ == "__main__":
    main()
