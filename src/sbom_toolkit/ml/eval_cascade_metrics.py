"""
Reproducible evaluation of the cascade MLP with threshold-based metrics.

Retrains the CascadePredictor from scratch for each random seed using the same
recipe as train_cascade_predictor.py, then reports accuracy, precision, recall,
F1, and AUC-ROC on the held-out test split (mean +/- std across seeds).

Retraining, rather than loading a checkpoint, guarantees the reported metrics
come from a train/test split that is disjoint by construction: reconstructing
the split for a previously trained checkpoint depends on Python's
hash-randomized set iteration order in the data loader, so checkpoint-based
evaluation could silently score pairs the model was trained on.

For bit-exact reproducibility across runs and machines, fix the hash seed:

    PYTHONHASHSEED=0 python -m sbom_toolkit.ml.eval_cascade_metrics \\
        --external-chains data/external_chains \\
        --incidents supply-chain-seeds/incidents.json \\
        --cve-cache data/cve_cache \\
        --seeds 5
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

try:
    import numpy as np

    NUMPY_AVAILABLE = True
except ImportError:
    np = None  # type: ignore[assignment]
    NUMPY_AVAILABLE = False

try:
    import torch

    TORCH_AVAILABLE = True
except ImportError:
    torch = None  # type: ignore[assignment]
    TORCH_AVAILABLE = False

from .cascade_data_loader import CascadeDataLoader
from .cascade_predictor import CascadePredictor, CascadeTrainer
from .train_cascade_predictor import prepare_data

METRIC_KEYS = ["auc", "accuracy", "precision", "recall", "f1"]


def run_seed(
    loader: CascadeDataLoader,
    seed: int,
    threshold: float,
    epochs: int,
    batch_size: int,
    learning_rate: float,
) -> dict[str, float]:
    """Train one model with the given torch seed and return test metrics."""
    torch.manual_seed(seed)

    (X_train, y_train), (X_val, y_val), (X_test, y_test) = prepare_data(loader)

    model = CascadePredictor(input_dim=22, hidden_dims=(64, 32, 16), dropout=0.3)
    trainer = CascadeTrainer(model, learning_rate=learning_rate, device="cpu")
    trainer.train(
        X_train.astype(np.float32),
        y_train.astype(np.float32),
        X_val.astype(np.float32),
        y_val.astype(np.float32),
        epochs=epochs,
        batch_size=batch_size,
        early_stopping_patience=10,
        verbose=False,
    )

    metrics = trainer.evaluate_threshold_metrics(
        X_test.astype(np.float32), y_test.astype(np.float32), threshold=threshold
    )
    metrics["torch_seed"] = float(seed)
    return metrics


def main(argv: list[str] | None = None) -> int:
    if not TORCH_AVAILABLE or not NUMPY_AVAILABLE:
        print("Error: PyTorch and NumPy required. Install: pip install torch numpy")
        return 1

    parser = argparse.ArgumentParser(
        description="Retrain the cascade MLP across seeds and report test metrics"
    )
    parser.add_argument(
        "--external-chains",
        type=str,
        default="data/external_chains",
        help="Path to external_chains JSON file",
    )
    parser.add_argument(
        "--incidents",
        type=str,
        default="supply-chain-seeds/incidents.json",
        help="Path to incidents.json file",
    )
    parser.add_argument(
        "--cve-cache",
        type=str,
        default="data/cve_cache",
        help="Path to CVE cache directory",
    )
    parser.add_argument("--seeds", type=int, default=5, help="Number of torch seeds to average")
    parser.add_argument(
        "--threshold", type=float, default=0.5, help="Probability cutoff for positive class"
    )
    parser.add_argument("--epochs", type=int, default=100, help="Maximum training epochs")
    parser.add_argument("--batch-size", type=int, default=16, help="Batch size")
    parser.add_argument("--lr", type=float, default=0.001, help="Learning rate")
    parser.add_argument(
        "--json", type=str, default=None, help="Optional path to write results as JSON"
    )
    args = parser.parse_args(argv)

    if os.environ.get("PYTHONHASHSEED") is None:
        print(
            "Warning: PYTHONHASHSEED is not set. Negative-pair sampling depends on "
            "set iteration order, so pair sets may differ between runs. "
            "Run with PYTHONHASHSEED=0 for bit-exact reproducibility.\n"
        )

    loader = CascadeDataLoader(
        external_chains_path=Path(args.external_chains),
        incidents_path=Path(args.incidents),
        cve_cache_dir=Path(args.cve_cache),
    )
    stats = loader.load_all()

    print("=== Data ===")
    for key, value in stats.items():
        print(f"  {key}: {value}")

    if stats["total_training_pairs"] < 10:
        print("Error: Insufficient training data (need at least 10 pairs)")
        return 1

    print(f"\n=== Training {args.seeds} models (threshold={args.threshold}) ===")
    runs: list[dict[str, float]] = []
    for seed in range(args.seeds):
        metrics = run_seed(
            loader,
            seed=seed,
            threshold=args.threshold,
            epochs=args.epochs,
            batch_size=args.batch_size,
            learning_rate=args.lr,
        )
        runs.append(metrics)
        print(
            f"  seed {seed}: "
            + " ".join(f"{k}={metrics[k]:.4f}" for k in METRIC_KEYS)
            + f" (tp={int(metrics['tp'])} fp={int(metrics['fp'])}"
            + f" fn={int(metrics['fn'])} tn={int(metrics['tn'])})"
        )

    print(f"\n=== Test metrics, mean +/- std over {args.seeds} seeds ===")
    summary: dict[str, Any] = {}
    for key in METRIC_KEYS:
        values = [r[key] for r in runs]
        mean, std = float(np.mean(values)), float(np.std(values))
        summary[key] = {"mean": mean, "std": std}
        print(f"  {key:10s} {mean:.4f} +/- {std:.4f}")

    if args.json:
        output = {
            "config": vars(args),
            "python_hash_seed": os.environ.get("PYTHONHASHSEED", "unset"),
            "data_stats": stats,
            "runs": runs,
            "summary": summary,
        }
        json_path = Path(args.json)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2)
        print(f"\nResults written to {json_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
