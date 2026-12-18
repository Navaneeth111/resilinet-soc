"""CIC-IDS2017 dataset loader, synthetic schema harness fixture, and leakage-free splitter."""

import csv
import hashlib
import io
import random
from pathlib import Path
from typing import Any

from resilinet_soc.evaluation.dataset_validator import DatasetValidator
from resilinet_soc.evaluation.models import (
    DatasetSampleRecord,
    DatasetSplitConfig,
    DatasetSplitManifest,
    DatasetValidationReport,
    SplitStrategy,
)

# Synthetic CIC-IDS2017 schema validation fixture (EXPLICITLY synthetic; NOT real dataset data).
SYNTHETIC_CIC_SCHEMA_FILES: dict[str, str] = {
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv": "\n".join(
        [
            "Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, "
            "Timestamp, Flow Duration, Total Fwd Packets, Total Backward Packets, "
            "Total Length of Fwd Packets, Total Length of Bwd Packets, Flow Bytes/s, "
            "Flow Packets/s, SYN Flag Count, ACK Flag Count, Label",
            "192.168.10.50-10.0.1.50-51001-80-6, 192.168.10.50, 51001, 10.0.1.50, 80, 6, "
            "07/07/2017 15:30:01, 3200000, 120, 4, 24000, 320, 7600.0, 38.75, 1, 1, DDoS",
            "192.168.10.50-10.0.1.50-51002-80-6, 192.168.10.50, 51002, 10.0.1.50, 80, 6, "
            "07/07/2017 15:30:05, 3100000, 118, 4, 23600, 320, 7716.1, 39.35, 1, 1, DDoS",
            "192.168.10.12-10.0.1.50-52010-443-6, 192.168.10.12, 52010, 10.0.1.50, 443, 6, "
            "07/07/2017 15:32:10, 180000, 6, 5, 420, 1250, 9277.8, 61.11, 1, 1, BENIGN",
            "192.168.10.15-10.0.1.50-52011-443-6, 192.168.10.15, 52011, 10.0.1.50, 443, 6, "
            "07/07/2017 15:34:12, 150000, 5, 5, 350, 980, 8866.7, 66.67, 1, 1, BENIGN",
            # Deliberate duplicate and NaN rows to verify DatasetValidator exclusion logging
            "192.168.10.50-10.0.1.50-51001-80-6, 192.168.10.50, 51001, 10.0.1.50, 80, 6, "
            "07/07/2017 15:30:01, 3200000, 120, 4, 24000, 320, 7600.0, 38.75, 1, 1, DDoS",
            "192.168.10.99-10.0.1.50-59999-80-6, 192.168.10.99, 59999, 10.0.1.50, 80, 6, "
            "07/07/2017 15:36:00, 100000, 4, 4, 200, 200, NaN, 40.0, 0, 1, BENIGN",
        ]
    ),
    "Tuesday-WorkingHours-BruteForce.pcap_ISCX.csv": "\n".join(
        [
            "Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, "
            "Timestamp, Flow Duration, Total Fwd Packets, Total Backward Packets, "
            "Total Length of Fwd Packets, Total Length of Bwd Packets, Flow Bytes/s, "
            "Flow Packets/s, SYN Flag Count, ACK Flag Count, Label",
            "192.168.10.70-10.0.1.50-44101-22-6, 192.168.10.70, 44101, 10.0.1.50, 22, 6, "
            "04/07/2017 10:15:01, 12000000, 24, 22, 3100, 4200, 608.3, 3.83, 1, 1, SSH-Patator",
            "192.168.10.71-10.0.1.50-44102-21-6, 192.168.10.71, 44102, 10.0.1.50, 21, 6, "
            "04/07/2017 10:22:10, 9000000, 18, 16, 2100, 2900, 555.6, 3.77, 1, 1, FTP-Patator",
            "192.168.10.18-10.0.1.50-44201-53-17, 192.168.10.18, 44201, 10.0.1.50, 53, 17, "
            "04/07/2017 10:25:00, 45000, 2, 2, 128, 256, 8533.3, 88.89, 0, 0, BENIGN",
            # Missing Label row for exclusion validation
            "192.168.10.88-10.0.1.50-44299-22-6, 192.168.10.88, 44299, 10.0.1.50, 22, 6, "
            "04/07/2017 10:28:00, 50000, 2, 1, 120, 60, 3600.0, 60.0, 1, 0, ",
        ]
    ),
    "Wednesday-WorkingHours-DoS.pcap_ISCX.csv": "\n".join(
        [
            "Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, "
            "Timestamp, Flow Duration, Total Fwd Packets, Total Backward Packets, "
            "Total Length of Fwd Packets, Total Length of Bwd Packets, Flow Bytes/s, "
            "Flow Packets/s, SYN Flag Count, ACK Flag Count, Label",
            "192.168.10.80-10.0.1.50-48001-80-6, 192.168.10.80, 48001, 10.0.1.50, 80, 6, "
            "05/07/2017 11:05:10, 9500000, 80, 12, 14500, 960, 1627.4, 9.68, 1, 1, DoS Hulk",
            "192.168.10.81-10.0.1.50-48002-80-6, 192.168.10.81, 48002, 10.0.1.50, 80, 6, "
            "05/07/2017 11:12:30, 8400000, 72, 10, 11800, 840, 1504.8, 9.76, 1, 1, DoS GoldenEye",
            "192.168.10.22-10.0.1.50-48100-443-6, 192.168.10.22, 48100, 10.0.1.50, 443, 6, "
            "05/07/2017 11:18:00, 210000, 7, 6, 610, 1800, 11476.2, 61.90, 1, 1, BENIGN",
            "192.168.10.23-10.0.1.50-48101-443-6, 192.168.10.23, 48101, 10.0.1.50, 443, 6, "
            "05/07/2017 11:20:00, 190000, 6, 6, 540, 1600, 11263.2, 63.16, 1, 1, BENIGN",
        ]
    ),
    "Thursday-WorkingHours-WebPortScan.pcap_ISCX.csv": "\n".join(
        [
            "Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, "
            "Timestamp, Flow Duration, Total Fwd Packets, Total Backward Packets, "
            "Total Length of Fwd Packets, Total Length of Bwd Packets, Flow Bytes/s, "
            "Flow Packets/s, SYN Flag Count, ACK Flag Count, Label",
            "192.168.10.90-10.0.1.50-49001-80-6, 192.168.10.90, 49001, 10.0.1.50, 80, 6, "
            "06/07/2017 09:45:10, 4100000, 28, 22, 4800, 5200, 2439.0, 12.20, "
            "1, 1, Web Attack - Brute Force",
            "192.168.10.91-10.0.1.50-49002-8080-6, 192.168.10.91, 49002, 10.0.1.50, 8080, 6, "
            "06/07/2017 14:15:00, 80000, 3, 1, 180, 60, 3000.0, 50.0, 1, 0, PortScan",
            "192.168.10.92-10.0.1.50-49003-8443-6, 192.168.10.92, 49003, 10.0.1.50, 8443, 6, "
            "06/07/2017 14:25:00, 3500000, 19, 14, 2200, 3400, 1600.0, 9.43, 1, 1, Bot",
            "192.168.10.25-10.0.1.50-49100-443-6, 192.168.10.25, 49100, 10.0.1.50, 443, 6, "
            "06/07/2017 14:30:00, 160000, 5, 5, 480, 1400, 11750.0, 62.50, 1, 1, BENIGN",
        ]
    ),
}


class CicIds2017DatasetLoader:
    """Loads & splits real CIC-IDS2017 CSVs or clearly tagged synthetic schema fixtures."""

    def __init__(self, *, validator: DatasetValidator | None = None) -> None:
        self._validator = validator or DatasetValidator()

    @staticmethod
    def _parse_csv_text(
        csv_text: str, *, capture_file: str, start_idx: int = 1
    ) -> list[tuple[int, str, dict[str, Any]]]:
        reader = csv.DictReader(io.StringIO(csv_text.strip()))
        rows: list[tuple[int, str, dict[str, Any]]] = []
        for idx, row in enumerate(reader, start=start_idx):
            cleaned = {str(k): v for k, v in row.items() if k is not None}
            rows.append((idx, capture_file, cleaned))
        return rows

    def load_from_csv_files(
        self,
        csv_paths: list[Path],
        *,
        dataset_name: str = "CIC-IDS2017",
        dataset_version: str = "local-csv",
        max_rows_per_file: int | None = None,
    ) -> tuple[list[DatasetSampleRecord], DatasetValidationReport]:
        """Load actual CIC-IDS2017 CSV files with SHA-256 verification and row validation."""
        if not csv_paths:
            raise ValueError("csv_paths cannot be empty.")

        all_rows: list[tuple[int, str, dict[str, Any]]] = []
        file_hashes: dict[str, str] = {}
        global_idx = 1

        for path in sorted(csv_paths, key=lambda p: p.name):
            raw_bytes = path.read_bytes()
            file_hashes[path.name] = hashlib.sha256(raw_bytes).hexdigest()
            text = raw_bytes.decode("utf-8", errors="replace")
            parsed = self._parse_csv_text(text, capture_file=path.name, start_idx=global_idx)
            if max_rows_per_file is not None:
                parsed = parsed[:max_rows_per_file]
            all_rows.extend(parsed)
            global_idx += len(parsed)

        return self._validator.validate_rows(
            all_rows,
            dataset_name=dataset_name,
            dataset_version=dataset_version,
            dataset_kind="real_cic_ids2017",
            source_file_sha256s=file_hashes,
        )

    def load_synthetic_validation_corpus(
        self,
    ) -> tuple[list[DatasetSampleRecord], DatasetValidationReport]:
        """Load synthetic CIC-IDS2017-schema fixture explicitly tagged for harness validation."""
        all_rows: list[tuple[int, str, dict[str, Any]]] = []
        file_hashes: dict[str, str] = {}
        global_idx = 1

        for cap_name in sorted(SYNTHETIC_CIC_SCHEMA_FILES.keys()):
            csv_text = SYNTHETIC_CIC_SCHEMA_FILES[cap_name]
            file_hashes[cap_name] = hashlib.sha256(csv_text.encode("utf-8")).hexdigest()
            parsed = self._parse_csv_text(csv_text, capture_file=cap_name, start_idx=global_idx)
            all_rows.extend(parsed)
            global_idx += len(parsed)

        return self._validator.validate_rows(
            all_rows,
            dataset_name="CIC-IDS2017-Synthetic-Schema-Fixture",
            dataset_version="m6b-synthetic-validation-v1.0",
            dataset_kind="synthetic_cic_ids2017_schema_validation",
            source_file_sha256s=file_hashes,
            extra_limitations=[
                "SYNTHETIC HARNESS VALIDATION ONLY: Real CIC-IDS2017 CSV files are absent in "
                "this workspace. Results validate harness correctness, not empirical intrusion "
                "detection performance on the real CIC-IDS2017 dataset."
            ],
        )

    def split_dataset(
        self,
        samples: list[DatasetSampleRecord],
        config: DatasetSplitConfig,
    ) -> DatasetSplitManifest:
        """Partition samples deterministically while preventing flow-group or time leakage."""
        if not samples:
            return DatasetSplitManifest(
                config=config,
                strategy_used=config.strategy,
                limitations=["Empty sample list supplied to splitter."],
            )

        ratio_sum = config.train_ratio + config.tuning_ratio + config.eval_ratio
        if abs(ratio_sum - 1.0) > 1e-6:
            raise ValueError(f"Split ratios must sum to 1.0 (got {ratio_sum:.6f}).")

        limitations: list[str] = []
        strategy_used: SplitStrategy = config.strategy

        capture_groups: dict[str, list[DatasetSampleRecord]] = {}
        for s in samples:
            capture_groups.setdefault(s.ground_truth.capture_file, []).append(s)

        if strategy_used == "capture_file_aware" and len(capture_groups) < 3:
            limitations.append(
                f"Capture-file-aware split requested across {len(capture_groups)} file(s); "
                "falling back to time_aware_grouped to prevent sparse partition collapse."
            )
            strategy_used = "time_aware_grouped"

        train_samples: list[DatasetSampleRecord] = []
        tuning_samples: list[DatasetSampleRecord] = []
        eval_samples: list[DatasetSampleRecord] = []

        if strategy_used == "capture_file_aware":
            # Deterministic seeded allocation by capture file (never splits a capture file)
            ordered_files = sorted(capture_groups.keys())
            rng = random.Random(config.random_seed)
            rng.shuffle(ordered_files)
            # Prioritize putting largest diversity or configured proportion into eval/train/tune
            total_files = len(ordered_files)
            n_train = (
                max(1, round(total_files * config.train_ratio)) if config.train_ratio > 0 else 0
            )
            n_tune = (
                max(1, round(total_files * config.tuning_ratio))
                if config.tuning_ratio > 0 and total_files - n_train >= 2
                else 0
            )
            train_files = ordered_files[:n_train]
            tune_files = ordered_files[n_train : n_train + n_tune]
            eval_files = ordered_files[n_train + n_tune :]
            if not eval_files and tune_files:
                eval_files = [tune_files.pop()]

            for fn in train_files:
                train_samples.extend(capture_groups[fn])
            for fn in tune_files:
                tuning_samples.extend(capture_groups[fn])
            for fn in eval_files:
                eval_samples.extend(capture_groups[fn])
        else:
            # Group related flows by flow_group_key so concurrent related flows never cross splits
            grouped: dict[str, list[DatasetSampleRecord]] = {}
            for s in samples:
                key = s.ground_truth.flow_group_key if config.group_by_flow_key else s.sample_id
                grouped.setdefault(key, []).append(s)

            group_keys = sorted(
                grouped.keys(),
                key=lambda gk: (min(x.ground_truth.occurred_at for x in grouped[gk]), gk),
            )
            if strategy_used == "stratified_grouped":
                limitations.append(
                    "Stratified grouped splitting does not enforce strict chronological ordering; "
                    "time-aware or capture-file splits are preferred when temporal data suffices."
                )
                rng = random.Random(config.random_seed)
                attack_keys = [
                    gk
                    for gk in group_keys
                    if any(x.ground_truth.binary_is_attack for x in grouped[gk])
                ]
                benign_keys = [gk for gk in group_keys if gk not in set(attack_keys)]
                rng.shuffle(attack_keys)
                rng.shuffle(benign_keys)
                for bucket in (attack_keys, benign_keys):
                    t_end = round(len(bucket) * config.train_ratio)
                    u_end = t_end + round(len(bucket) * config.tuning_ratio)
                    for gk in bucket[:t_end]:
                        train_samples.extend(grouped[gk])
                    for gk in bucket[t_end:u_end]:
                        tuning_samples.extend(grouped[gk])
                    for gk in bucket[u_end:]:
                        eval_samples.extend(grouped[gk])
            else:
                # Strict chronological time_aware_grouped: earliest->train, mid->tune, last->eval
                n_grp = len(group_keys)
                t_end = round(n_grp * config.train_ratio)
                u_end = t_end + round(n_grp * config.tuning_ratio)
                if u_end >= n_grp:
                    u_end = max(0, n_grp - 1)
                for gk in group_keys[:t_end]:
                    train_samples.extend(grouped[gk])
                for gk in group_keys[t_end:u_end]:
                    tuning_samples.extend(grouped[gk])
                for gk in group_keys[u_end:]:
                    eval_samples.extend(grouped[gk])

        # Verify zero shared flow_group_keys across partitions
        def _groups(items: list[DatasetSampleRecord]) -> set[str]:
            return {x.ground_truth.flow_group_key for x in items}

        g_tr, g_tu, g_ev = _groups(train_samples), _groups(tuning_samples), _groups(eval_samples)
        overlap = len(g_tr & g_tu) + len(g_tr & g_ev) + len(g_tu & g_ev)

        return DatasetSplitManifest(
            config=config,
            strategy_used=strategy_used,
            train_ids=[s.sample_id for s in train_samples],
            tuning_ids=[s.sample_id for s in tuning_samples],
            eval_ids=[s.sample_id for s in eval_samples],
            group_overlap_count=overlap,
            model_training_performed=False,
            limitations=limitations,
        )
