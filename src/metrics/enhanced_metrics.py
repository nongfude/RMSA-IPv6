"""
Enhanced Metrics Collection Module

Extends simulator metrics to include 9 new indicators:
1. Energy Efficiency
2. Convergence Time
3. Routing Overhead
4. Jitter
5. Bandwidth Utilization
6. Load Balance Index
7. Recovery Time
8. Q-table Memory Footprint
9. Decision Latency
"""

import numpy as np
from typing import Dict, List, Optional
from collections import defaultdict
import time


class EnhancedMetricsCollector:
    """
    Collects enhanced metrics for comprehensive evaluation.

    Integrates with LEOSimulator to track additional performance indicators
    beyond the basic latency/throughput/PDR metrics.
    """

    def __init__(self):
        """Initialize enhanced metrics collector."""
        # Energy tracking
        self.energy_consumed_joules = 0.0
        self.computation_energy = 0.0
        self.transmission_energy = 0.0

        # Convergence tracking
        self.q_value_history = []
        self.policy_changes = []
        self.convergence_achieved = False
        self.convergence_time = None

        # Routing overhead tracking
        self.control_packets = 0
        self.control_bytes = 0
        self.data_packets = 0
        self.data_bytes = 0

        # Jitter tracking
        self.inter_packet_delays = []
        self.latency_sequence = []

        # Bandwidth utilization tracking
        self.link_utilizations = defaultdict(list)
        self.link_capacities = {}

        # Load balance tracking
        self.link_loads = defaultdict(list)

        # Recovery tracking
        self.attack_start_time = None
        self.attack_stop_time = None
        self.performance_before_attack = None
        self.recovery_time = None

        # Q-table memory tracking
        self.q_table_size_bytes = 0
        self.num_states = 0
        self.num_actions = 0

        # Decision latency tracking
        self.decision_latencies = []

        # Time tracking
        self.start_time = time.time()

    # ============================================================================
    # 1. Energy Efficiency
    # ============================================================================

    def record_computation_energy(self, cycles: int, power_per_cycle_watts: float = 1e-9):
        """
        Record energy consumed by computation.

        Args:
            cycles: Number of CPU cycles
            power_per_cycle_watts: Power per cycle (default: 1 nW for low-power satellite CPU)
        """
        energy = cycles * power_per_cycle_watts
        self.computation_energy += energy
        self.energy_consumed_joules += energy

    def record_transmission_energy(self, num_bytes: int, energy_per_byte_joules: float = 1e-6):
        """
        Record energy consumed by transmission.

        Args:
            num_bytes: Number of bytes transmitted
            energy_per_byte_joules: Energy per byte (default: 1 μJ for ISL transmission)
        """
        energy = num_bytes * energy_per_byte_joules
        self.transmission_energy += energy
        self.energy_consumed_joules += energy

    def get_energy_efficiency(self, goodput_mbps: float) -> float:
        """
        Calculate energy efficiency.

        Args:
            goodput_mbps: Achieved goodput in Mbps

        Returns:
            Energy efficiency in Mbps/Watt
        """
        if self.energy_consumed_joules == 0:
            return 0.0

        # Convert Joules to Watts (assuming 1 second duration for rate)
        power_watts = self.energy_consumed_joules

        return goodput_mbps / power_watts if power_watts > 0 else 0.0

    # ============================================================================
    # 2. Convergence Time
    # ============================================================================

    def record_q_value_snapshot(self, current_time: float, avg_q_value: float,
                                policy_stability: float):
        """
        Record Q-learning state for convergence analysis.

        Args:
            current_time: Current simulation time
            avg_q_value: Average Q-value across all state-action pairs
            policy_stability: Fraction of unchanged actions (0-1)
        """
        self.q_value_history.append({
            'time': current_time,
            'avg_q_value': avg_q_value,
            'policy_stability': policy_stability
        })

        # Check for convergence: 95% policy stability maintained for 5 snapshots
        if len(self.q_value_history) >= 5:
            recent_stabilities = [s['policy_stability'] for s in self.q_value_history[-5:]]
            if all(s >= 0.95 for s in recent_stabilities) and not self.convergence_achieved:
                self.convergence_achieved = True
                self.convergence_time = current_time

    def get_convergence_time(self) -> Optional[float]:
        """
        Get time to convergence.

        Returns:
            Time in seconds to reach 95% policy stability, or None if not converged
        """
        return self.convergence_time

    def get_convergence_curve(self) -> List[Dict]:
        """Get full convergence curve data."""
        return self.q_value_history

    # ============================================================================
    # 3. Routing Overhead
    # ============================================================================

    def record_control_packet(self, num_bytes: int):
        """Record a control plane packet (routing updates, etc)."""
        self.control_packets += 1
        self.control_bytes += num_bytes

    def record_data_packet(self, num_bytes: int):
        """Record a data plane packet."""
        self.data_packets += 1
        self.data_bytes += num_bytes

    def get_routing_overhead_ratio(self) -> float:
        """
        Calculate routing overhead as fraction of total traffic.

        Returns:
            Control traffic / Total traffic
        """
        total = self.control_bytes + self.data_bytes
        return self.control_bytes / total if total > 0 else 0.0

    def get_routing_overhead_stats(self) -> Dict:
        """Get detailed routing overhead statistics."""
        return {
            'control_packets': self.control_packets,
            'control_bytes': self.control_bytes,
            'data_packets': self.data_packets,
            'data_bytes': self.data_bytes,
            'overhead_ratio': self.get_routing_overhead_ratio(),
            'overhead_percentage': self.get_routing_overhead_ratio() * 100
        }

    # ============================================================================
    # 4. Jitter
    # ============================================================================

    def record_packet_latency(self, latency_ms: float):
        """
        Record packet latency for jitter calculation.

        Args:
            latency_ms: Packet latency in milliseconds
        """
        self.latency_sequence.append(latency_ms)

        # Calculate inter-packet delay variation
        if len(self.latency_sequence) >= 2:
            jitter = abs(self.latency_sequence[-1] - self.latency_sequence[-2])
            self.inter_packet_delays.append(jitter)

    def get_jitter_ms(self) -> float:
        """
        Calculate jitter as standard deviation of inter-packet delays.

        Returns:
            Jitter in milliseconds
        """
        if len(self.inter_packet_delays) == 0:
            return 0.0
        return float(np.std(self.inter_packet_delays))

    def get_jitter_stats(self) -> Dict:
        """Get detailed jitter statistics."""
        if len(self.inter_packet_delays) == 0:
            return {
                'mean_jitter': 0.0,
                'std_jitter': 0.0,
                'max_jitter': 0.0,
                'p95_jitter': 0.0
            }

        return {
            'mean_jitter': float(np.mean(self.inter_packet_delays)),
            'std_jitter': float(np.std(self.inter_packet_delays)),
            'max_jitter': float(np.max(self.inter_packet_delays)),
            'p95_jitter': float(np.percentile(self.inter_packet_delays, 95))
        }

    # ============================================================================
    # 5. Bandwidth Utilization
    # ============================================================================

    def record_link_utilization(self, link_id: str, utilization: float,
                                capacity_mbps: float):
        """
        Record ISL bandwidth utilization.

        Args:
            link_id: Link identifier (e.g., "sat0-sat1")
            utilization: Current utilization (0-1)
            capacity_mbps: Link capacity in Mbps
        """
        self.link_utilizations[link_id].append(utilization)
        self.link_capacities[link_id] = capacity_mbps

    def get_bandwidth_utilization_stats(self) -> Dict:
        """Get bandwidth utilization statistics."""
        if len(self.link_utilizations) == 0:
            return {
                'mean_utilization': 0.0,
                'std_utilization': 0.0,
                'max_utilization': 0.0,
                'min_utilization': 0.0
            }

        all_utils = []
        for utils in self.link_utilizations.values():
            all_utils.extend(utils)

        return {
            'mean_utilization': float(np.mean(all_utils)),
            'std_utilization': float(np.std(all_utils)),
            'max_utilization': float(np.max(all_utils)),
            'min_utilization': float(np.min(all_utils))
        }

    def get_link_utilization_heatmap_data(self) -> Dict:
        """
        Get data for bandwidth utilization heatmap.

        Returns:
            Dictionary with link IDs and their utilization time series
        """
        return dict(self.link_utilizations)

    # ============================================================================
    # 6. Load Balance Index (Jain's Fairness Index)
    # ============================================================================

    def record_link_load(self, link_id: str, load_mbps: float):
        """
        Record link load for load balance calculation.

        Args:
            link_id: Link identifier
            load_mbps: Current load in Mbps
        """
        self.link_loads[link_id].append(load_mbps)

    def get_load_balance_index(self) -> float:
        """
        Calculate Jain's Fairness Index for load distribution.

        Returns:
            Load balance index (0-1), where 1 is perfectly balanced
        """
        # Get average load per link
        avg_loads = []
        for loads in self.link_loads.values():
            if len(loads) > 0:
                avg_loads.append(np.mean(loads))

        if len(avg_loads) == 0:
            return 1.0

        # Jain's Fairness Index: (Σx_i)² / (n * Σx_i²)
        n = len(avg_loads)
        sum_loads = sum(avg_loads)
        sum_squares = sum(x**2 for x in avg_loads)

        if sum_squares == 0:
            return 1.0

        jain_index = (sum_loads ** 2) / (n * sum_squares)
        return float(jain_index)

    # ============================================================================
    # 7. Recovery Time
    # ============================================================================

    def mark_attack_start(self, current_time: float, baseline_performance: Dict):
        """
        Mark the start of an attack.

        Args:
            current_time: Attack start time
            baseline_performance: Performance metrics before attack
        """
        self.attack_start_time = current_time
        self.performance_before_attack = baseline_performance
        self.recovery_time = None

    def mark_attack_stop(self, current_time: float):
        """Mark the end of an attack."""
        self.attack_stop_time = current_time

    def check_recovery(self, current_time: float, current_performance: Dict,
                      threshold: float = 0.9):
        """
        Check if system has recovered to pre-attack performance.

        Args:
            current_time: Current time
            current_performance: Current performance metrics
            threshold: Recovery threshold (e.g., 0.9 = 90% of baseline)
        """
        if self.attack_stop_time is None or self.recovery_time is not None:
            return

        if self.performance_before_attack is None:
            return

        # Check if performance has recovered
        baseline_latency = self.performance_before_attack.get('latency_mean_ms', 0)
        current_latency = current_performance.get('latency_mean_ms', float('inf'))

        if baseline_latency > 0 and current_latency <= baseline_latency / threshold:
            self.recovery_time = current_time - self.attack_stop_time

    def get_recovery_time(self) -> Optional[float]:
        """
        Get recovery time after attack.

        Returns:
            Time in seconds to recover to 90% baseline, or None if not recovered
        """
        return self.recovery_time

    # ============================================================================
    # 8. Q-table Memory Footprint
    # ============================================================================

    def record_q_table_size(self, num_states: int, num_actions: int,
                           bytes_per_float: int = 8):
        """
        Record Q-table memory footprint.

        Args:
            num_states: Number of states in Q-table
            num_actions: Number of actions per state
            bytes_per_float: Bytes per Q-value (default: 8 for double)
        """
        self.num_states = num_states
        self.num_actions = num_actions
        self.q_table_size_bytes = num_states * num_actions * bytes_per_float

    def get_q_table_memory_kb(self) -> float:
        """Get Q-table memory in KB."""
        return self.q_table_size_bytes / 1024.0

    def get_q_table_memory_mb(self) -> float:
        """Get Q-table memory in MB."""
        return self.q_table_size_bytes / (1024.0 * 1024.0)

    # ============================================================================
    # 9. Decision Latency
    # ============================================================================

    def record_decision_latency(self, latency_us: float):
        """
        Record routing decision latency.

        Args:
            latency_us: Decision latency in microseconds
        """
        self.decision_latencies.append(latency_us)

    def get_decision_latency_stats(self) -> Dict:
        """Get decision latency statistics."""
        if len(self.decision_latencies) == 0:
            return {
                'mean_us': 0.0,
                'median_us': 0.0,
                'p95_us': 0.0,
                'p99_us': 0.0,
                'max_us': 0.0
            }

        return {
            'mean_us': float(np.mean(self.decision_latencies)),
            'median_us': float(np.median(self.decision_latencies)),
            'p95_us': float(np.percentile(self.decision_latencies, 95)),
            'p99_us': float(np.percentile(self.decision_latencies, 99)),
            'max_us': float(np.max(self.decision_latencies))
        }

    # ============================================================================
    # Comprehensive Report
    # ============================================================================

    def get_comprehensive_report(self, goodput_mbps: float) -> Dict:
        """
        Generate comprehensive metrics report.

        Args:
            goodput_mbps: Achieved goodput in Mbps

        Returns:
            Dictionary with all enhanced metrics
        """
        return {
            # 1. Energy Efficiency
            'energy': {
                'total_joules': self.energy_consumed_joules,
                'computation_joules': self.computation_energy,
                'transmission_joules': self.transmission_energy,
                'efficiency_mbps_per_watt': self.get_energy_efficiency(goodput_mbps)
            },

            # 2. Convergence Time
            'convergence': {
                'converged': self.convergence_achieved,
                'convergence_time_sec': self.convergence_time,
                'num_snapshots': len(self.q_value_history)
            },

            # 3. Routing Overhead
            'routing_overhead': self.get_routing_overhead_stats(),

            # 4. Jitter
            'jitter': self.get_jitter_stats(),

            # 5. Bandwidth Utilization
            'bandwidth_utilization': self.get_bandwidth_utilization_stats(),

            # 6. Load Balance
            'load_balance': {
                'jain_fairness_index': self.get_load_balance_index()
            },

            # 7. Recovery Time
            'recovery': {
                'attack_started': self.attack_start_time is not None,
                'attack_stopped': self.attack_stop_time is not None,
                'recovered': self.recovery_time is not None,
                'recovery_time_sec': self.recovery_time
            },

            # 8. Q-table Memory
            'q_table_memory': {
                'num_states': self.num_states,
                'num_actions': self.num_actions,
                'size_bytes': self.q_table_size_bytes,
                'size_kb': self.get_q_table_memory_kb(),
                'size_mb': self.get_q_table_memory_mb()
            },

            # 9. Decision Latency
            'decision_latency': self.get_decision_latency_stats()
        }
