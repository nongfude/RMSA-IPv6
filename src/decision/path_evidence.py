"""Bounded, expiring path evidence; end-to-end loss never identifies a node."""
from collections import OrderedDict, deque
import math


class PathEvidence:
    def __init__(self, window_sec=20.0, min_samples=8, capacity=2048,
                 samples_per_path=64):
        if window_sec <= 0 or min_samples < 1 or capacity < 1 or samples_per_path < min_samples:
            raise ValueError('Invalid evidence limits')
        self.window_sec = window_sec
        self.min_samples = min_samples
        self.capacity = capacity
        self.samples_per_path = samples_per_path
        self.paths = OrderedDict()
        self.nodes = OrderedDict()
        self.links = OrderedDict()
        self._risk_cache = {}
        self.version = 0

    def observe(self, path, delivered, now):
        if not math.isfinite(now):
            raise ValueError('Nonfinite observation time')
        self._observe_key(self.paths, tuple(path), not delivered, now)

    def risk(self, path, now):
        return self._risk_key(self.paths, tuple(path), now, 'path')

    def observe_node(self, node, failed, now):
        self._observe_key(self.nodes, node, failed, now)

    def observe_link(self, link, failed, now):
        self._observe_key(self.links, tuple(sorted(link)), failed, now)

    def node_risk(self, node, now):
        return self._risk_key(self.nodes, node, now)

    def link_risk(self, link, now):
        return self._risk_key(self.links, tuple(sorted(link)), now)

    def _observe_key(self, store, key, failed, now):
        samples = store.setdefault(key, deque(maxlen=self.samples_per_path))
        samples.append((now, bool(failed)))
        store.move_to_end(key)
        while len(store) > self.capacity:
            evicted, _ = store.popitem(last=False)
            self._risk_cache.pop((id(store), evicted), None)
        self._risk_cache.pop((id(store), key), None)
        self.version += 1

    def _risk_key(self, store, key, now, kind=None):
        cache_key = (id(store), key)
        cached = self._risk_cache.get(cache_key)
        if cached is not None and cached[0] == now:
            return cached[1]
        samples = store.get(key, ())
        recent = [failed for time, failed in samples
                  if 0 <= now - time < self.window_sec]
        if len(recent) < self.min_samples:
            risk = 0.0
        else:
            n = len(recent)
            p = sum(recent) / n
            z = 1.96
            risk = (p + z*z/(2*n) - z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))) / (1+z*z/n)
        self._risk_cache[cache_key] = (now, risk)
        return risk
