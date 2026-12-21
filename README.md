# RMSA: IPv6-Based Resilient Multi-Homing Architecture for LEO Satellite Networks

This repository contains the simulator, experiment configurations, and analysis scripts for the paper:

> **RMSA: An IPv6-Based Resilient Multi-Homing Architecture for LEO Satellite Networks**  
> *Submitted to IEEE Transactions on Mobile Computing*

## Overview

RMSA coordinates telemetry-based anomaly detection, security-aware routing (STAR), and authenticated satellite handoff (MH-SKAP) to maintain service continuity in LEO satellite networks under topology changes and forwarding attacks.

## Repository Structure

```
RMSA-IPv6/
├── src/                    # Source code for three-layer architecture
│   ├── perception/         # Isolation Forest anomaly detection
│   ├── decision/           # STAR Q-learning routing controller
│   ├── execution/          # MH-SKAP authenticated handoff
│   ├── network/            # IPv6 addressing and routing
│   ├── orbit/              # Walker constellation and SGP4 propagation
│   └── simulation/         # Main simulator engine
├── config/                 # Constellation and algorithm configurations
├── experiments/            # Experiment runners and analysis scripts
├── tests/                  # Unit and integration tests
└── results/v4/             # Experimental results (JSON + CSV)
    ├── qualification/      # Attack-free connectivity validation
    ├── security/           # Security experiments (3 attacks × 3 scales)
    ├── ablation/           # STAR component ablation studies
    └── access_diversity_*/ # Multi-homing access experiments
```

## Requirements

Python 3.8+ with dependencies listed in `requirements.txt`:

```bash
pip install -r requirements.txt
```

Key dependencies:
- **skyfield**: SGP4 orbital propagation
- **networkx**: Graph-based routing
- **scikit-learn**: Isolation Forest detector
- **cryptography**: ECDSA and AES-GCM implementation

## Reproducibility

### Preflight Check

Verify the environment before running experiments:

```bash
python -m pytest tests/test_preflight.py -v
```

### Main Routing Experiments (Paper Section IV.A-B)

Reproduce the 3-scale × 3-seed × 4-method routing comparison:

```bash
# Attack-free qualification
python experiments/run_experiment_matrix.py qualification \
    --scales 264,528,1056 --seeds 42,43,44 --duration 20

# Security experiments (blackhole, DDoS, link flooding)
python experiments/run_experiment_matrix.py security \
    --scales 264,528,1056 --seeds 42,43,44 --duration 20

# Generate summary tables and paired contrasts
python experiments/summarize_experiment_matrix.py
```

**Outputs**: `results/v4/security/summary.csv`, `paired_contrasts.csv`, `paired_ci95.csv`

### STAR Component Ablation (Paper Section IV.C.1)

```bash
python experiments/run_sensitivity_validation.py --mode ablation \
    --scale 528 --seeds 42,43,44,45,46
```

### Detector Evaluation (Paper Section IV.D)

```bash
python experiments/evaluate_modules.py detector
```

### Multi-homing Access Diversity (Paper Section IV.E.1)

```bash
python experiments/run_supplemental_v1.py access_diversity \
    --scale 528 --seeds 42,43,44
```

### Cross-Layer Integration (Paper Section IV.E.3)

```bash
python experiments/run_system_integration.py \
    --scale 528 --duration 180 --seeds 1,2,3,4,5
```

## Included Results

The `results/` directory contains aggregated experimental outputs reported in the paper:

- **21 CSV files** (280 KB): Aggregated summaries and statistical contrasts
  - `v4/qualification/summary.csv`: Attack-free qualification results
  - `v4/security/summary.csv`: Main routing comparison (Table II in paper)
  - `v4/security/paired_contrasts.csv`: Per-seed paired differences
  - `v4/security/paired_ci95.csv`: 95% confidence intervals
  - `v4/security/scale_cost.csv`: Controller overhead (Table III in paper)
  - Additional summaries for ablation, detector, and multi-homing experiments

- **Small JSON metadata** (< 50 KB):
  - `qualification_report.json`: Qualification gate results
  - `manifest.json`: Experiment configuration checksums

**Note on raw data**: Individual per-packet trace files (553 JSON files, 378 MB) are not included in this repository to keep it lightweight. These detailed traces contain:
- Packet-level delivery, latency, and route information
- Attack target hits and forwarding evidence
- Controller decision times and replay buffer updates

The included CSV summaries contain all aggregated statistics reported in the paper. If you need access to the raw per-packet traces for deeper analysis, please open an issue.

## Configuration

### Constellation Parameters (`config/constellation_*.yaml`)

- Walker Delta constellations: 264, 528, 1056 satellites
- Altitude: 780 km, Inclination: 86.4°, Phase factor: 1
- ISL: Free-space optical (1550 nm, 1.6 Gbps)
- User links: Ka-band (50-250 Mbps)

### Attack Scenarios (`config/attacks.yaml`)

- **Blackhole**: 10% satellites drop all forwarded packets
- **Satellite DDoS**: 15% satellites, 40% drop + 80 ms delay
- **Link flooding**: 30% ISLs, 40% drop + 3× latency

### STAR Parameters (`config/algorithms.yaml`)

- Candidate paths: min-delay, risk-weighted, diverse (K_p ≤ 3)
- Q-learning: α₀=0.01, γ=0.95, replay buffer=1000
- Risk threshold: 0.30, evidence window: 20s

## Testing

Run the full test suite:

```bash
python -m pytest tests/ -v
```

Key test modules:
- `test_preflight.py`: Environment and dependency checks
- `test_experiment_integrity.py`: Verifies result file consistency
- `test_module_evaluation.py`: Validates detector and MH-SKAP modules

## Citation

If you use this code in your research, please cite:

```bibtex
@article{rmsa2024,
  title={{RMSA}: An {IPv6}-Based Resilient Multi-Homing Architecture 
         for {LEO} Satellite Networks},
  author={[Authors]},
  journal={IEEE Transactions on Mobile Computing},
  note={Under review},
  year={2024}
}
```

## License

This code is provided for reproducibility purposes in conjunction with the paper submission to IEEE Transactions on Mobile Computing. License terms will be finalized upon publication.

## Contact

For questions regarding the implementation or experimental setup, please open an issue in this repository.
