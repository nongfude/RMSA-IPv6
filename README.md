# RMSA-IPv6

Simulation code, configurations, and evaluation records for resilient IPv6 multi-homing in LEO satellite networks.

## Setup

    python -m pip install -r requirements.txt

## Experiments

Run commands from the repository root. Experiment scripts are in experiments/ and trial records and summaries are in results/.

    python experiments/run_access_recovery.py

The access recovery runner writes results/access_recovery_trials.csv. Run it in a separate copy to preserve the included trial record.
