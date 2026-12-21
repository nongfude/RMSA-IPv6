
    def _select_route_multihoming(self, source: int, dest: int, G) -> List[int]:
        """
        Static Multi-Homing (SMH) route selection.

        Strategy:
        - Compute K shortest paths
        - Try paths in order until one succeeds
        - No learning, no security awareness
        - Simple failover mechanism

        Args:
            source: Source node ID
            dest: Destination node ID
            G: Network graph

        Returns:
            Selected route as list of node IDs
        """
        import networkx as nx

        try:
            # Try to find K=3 shortest paths
            K = 3
            paths = list(nx.shortest_simple_paths(G, source, dest, weight='latency_ms'))

            if not paths:
                # Fallback to single shortest path
                return nx.shortest_path(G, source, dest)

            # Take first K paths
            candidate_paths = paths[:K]

            # Simple selection: use first available path (no quality assessment)
            # In real SMH, would check path availability, but for baseline comparison
            # we just use the shortest path
            return candidate_paths[0]

        except (nx.NetworkXNoPath, nx.NodeNotFound):
            # Fallback
            return nx.shortest_path(G, source, dest)

    def _select_route_mptcp(self, source: int, dest: int, G) -> List[int]:
        """
        MPTCP-inspired route selection.

        Strategy:
        - Compute K shortest paths
        - Select best path based on latency and loss rate
        - More sophisticated than SMH but no learning
        - No security awareness

        Args:
            source: Source node ID
            dest: Destination node ID
            G: Network graph

        Returns:
            Selected route as list of node IDs
        """
        import networkx as nx

        try:
            # Find K candidate paths
            K = 5
            paths = list(nx.shortest_simple_paths(G, source, dest, weight='latency_ms'))

            if not paths:
                return nx.shortest_path(G, source, dest)

            candidate_paths = paths[:K]

            # Evaluate each path based on quality metrics
            best_path = None
            best_score = float('inf')

            for path in candidate_paths:
                # Calculate path quality score
                latency = self._calculate_route_latency(path, G)

                # Calculate average loss rate along path
                loss_rate = 0.0
                for i in range(len(path) - 1):
                    u, v = path[i], path[i + 1]
                    if G.has_edge(u, v):
                        loss_rate += G[u][v].get('loss_rate', 0.0)
                avg_loss_rate = loss_rate / max(1, len(path) - 1)

                # Combined score: lower is better
                # Weighted sum: latency + loss penalty
                score = latency + (avg_loss_rate * 1000.0)  # 1000ms penalty per unit loss

                if score < best_score:
                    best_score = score
                    best_path = path

            return best_path if best_path else candidate_paths[0]

        except (nx.NetworkXNoPath, nx.NodeNotFound, StopIteration):
            # Fallback to shortest path
            return nx.shortest_path(G, source, dest)
