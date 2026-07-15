from __future__ import annotations

import math
import logging
from collections import defaultdict, Counter
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from intelligence.correlation.similarity import (
    SessionSimilarityEngine,
    BehavioralVectorizer,
    GraphRelationshipMapper,
)

logger = logging.getLogger("intelligence.correlation.clustering")


@dataclass
class ClusterPoint:
    session_id: str
    vector: Dict[str, float]
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Cluster:
    id: str
    name: str
    session_ids: List[str]
    centroid: Optional[Dict[str, float]]
    radius: float
    density: int
    coherence: float
    created_at: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "session_ids": self.session_ids,
            "size": len(self.session_ids),
            "radius": self.radius,
            "density": self.density,
            "coherence": self.coherence,
            "created_at": self.created_at,
            "metadata": self.metadata,
        }


# ─── DBSCAN Implementation ────────────────────────────────────────────


class DBSCANClusterer:
    def __init__(
        self,
        eps: float = 0.35,
        min_samples: int = 2,
    ) -> None:
        self.eps = eps
        self.min_samples = min_samples
        self._engine = SessionSimilarityEngine()
        self._vectorizer = BehavioralVectorizer()
        self._cluster_id_counter = 0

    def _next_cluster_id(self) -> str:
        self._cluster_id_counter += 1
        import uuid

        return str(uuid.uuid4())

    def fit(self, points: List[ClusterPoint]) -> List[Cluster]:
        n = len(points)
        if n == 0:
            return []
        if n == 1:
            return [
                Cluster(
                    id=self._next_cluster_id(),
                    name="Single Session",
                    session_ids=[points[0].session_id],
                    centroid=points[0].vector,
                    radius=0.0,
                    density=1,
                    coherence=1.0,
                    created_at=datetime.now(timezone.utc).isoformat(),
                )
            ]

        vectors = [p.vector for p in points]
        dist_matrix = self._compute_distance_matrix(vectors)

        labels: List[int] = [-1] * n
        cluster_id = 0

        for i in range(n):
            if labels[i] != -1:
                continue
            neighbors = self._region_query(dist_matrix, i, self.eps)
            if len(neighbors) < self.min_samples:
                labels[i] = -2
                continue

            cluster_id += 1
            labels[i] = cluster_id
            seed_set = [n for n in neighbors if n != i]

            while seed_set:
                q = seed_set.pop()
                if labels[q] == -2:
                    labels[q] = cluster_id
                if labels[q] != -1:
                    continue
                labels[q] = cluster_id
                q_neighbors = self._region_query(dist_matrix, q, self.eps)
                if len(q_neighbors) >= self.min_samples:
                    seed_set.extend(n for n in q_neighbors if labels[n] in (-1, -2))

        noise_count = sum(1 for label in labels if label == -2)
        clusters: Dict[int, List[int]] = defaultdict(list)
        for i, label in enumerate(labels):
            if label > 0:
                clusters[label].append(i)

        result: List[Cluster] = []
        for cid, indices in clusters.items():
            cluster_points = [points[i] for i in indices]
            centroid = self._compute_centroid([p.vector for p in cluster_points])
            radii = [
                self._euclidean_distance(p.vector, centroid) for p in cluster_points
            ]
            radius = max(radii) if radii else 0.0
            density = len(indices)
            coherence = self._compute_coherence(indices, dist_matrix)

            session_ids = [p.session_id for p in cluster_points]
            cluster_name = self._generate_cluster_name(indices, points)

            result.append(
                Cluster(
                    id=self._next_cluster_id(),
                    name=cluster_name,
                    session_ids=session_ids,
                    centroid=centroid,
                    radius=round(radius, 4),
                    density=density,
                    coherence=round(coherence, 4),
                    created_at=datetime.now(timezone.utc).isoformat(),
                    metadata={
                        "size": len(session_ids),
                        "noise_count": noise_count,
                        "method": "dbscan",
                        "eps": self.eps,
                        "min_samples": self.min_samples,
                    },
                )
            )

        if noise_count > 0:
            noise_sessions = [points[i].session_id for i in range(n) if labels[i] == -2]
            result.append(
                Cluster(
                    id=self._next_cluster_id(),
                    name="Noise (Unclustered)",
                    session_ids=noise_sessions,
                    centroid=None,
                    radius=0.0,
                    density=noise_count,
                    coherence=0.0,
                    created_at=datetime.now(timezone.utc).isoformat(),
                    metadata={"noise": True, "count": noise_count},
                )
            )

        return result

    def _compute_distance_matrix(
        self, vectors: List[Dict[str, float]]
    ) -> List[List[float]]:
        n = len(vectors)
        matrix = [[0.0] * n for _ in range(n)]
        for i in range(n):
            for j in range(i + 1, n):
                d = self._euclidean_distance(vectors[i], vectors[j])
                matrix[i][j] = d
                matrix[j][i] = d
        return matrix

    def _euclidean_distance(self, a: Dict[str, float], b: Dict[str, float]) -> float:
        all_dims = set(a.keys()) | set(b.keys())
        if not all_dims:
            return 0.0
        squared = sum((a.get(dim, 0.0) - b.get(dim, 0.0)) ** 2 for dim in all_dims)
        return math.sqrt(squared)

    def _region_query(
        self, dist_matrix: List[List[float]], idx: int, eps: float
    ) -> List[int]:
        return [j for j in range(len(dist_matrix)) if dist_matrix[idx][j] <= eps]

    def _compute_centroid(self, vectors: List[Dict[str, float]]) -> Dict[str, float]:
        if not vectors:
            return {}
        all_dims: Set[str] = set()
        for v in vectors:
            all_dims.update(v.keys())

        centroid: Dict[str, float] = {}
        for dim in all_dims:
            values = [v.get(dim, 0.0) for v in vectors]
            centroid[dim] = sum(values) / len(values)
        return centroid

    def _compute_coherence(
        self, indices: List[int], dist_matrix: List[List[float]]
    ) -> float:
        if len(indices) < 2:
            return 1.0
        distances = []
        for i in range(len(indices)):
            for j in range(i + 1, len(indices)):
                distances.append(dist_matrix[indices[i]][indices[j]])
        if not distances:
            return 1.0
        mean_dist = sum(distances) / len(distances)
        return max(0.0, 1.0 - mean_dist)

    def _generate_cluster_name(
        self, indices: List[int], points: List[ClusterPoint]
    ) -> str:
        tools_counter: Counter[str] = Counter()
        techniques_counter: Counter[str] = Counter()
        for idx in indices:
            meta = points[idx].metadata
            for t in meta.get("tools", []):
                tools_counter[t] += 1
            for t in meta.get("techniques", []):
                techniques_counter[t] += 1

        top_tools = [t for t, _ in tools_counter.most_common(2)]
        top_techs = [t for t, _ in techniques_counter.most_common(2)]

        name_parts = []
        if top_tools:
            name_parts.append(f"Tool:{','.join(top_tools)}")
        if top_techs:
            name_parts.append(f"Tech:{','.join(top_techs)}")

        if not name_parts:
            name_parts.append(f"Cluster({len(indices)} sessions)")

        return " | ".join(name_parts)


class SessionClusterEngine:
    def __init__(self) -> None:
        self._similarity_engine = SessionSimilarityEngine()
        self._vectorizer = BehavioralVectorizer()
        self._dbscan = DBSCANClusterer()
        self._graph_mapper = GraphRelationshipMapper()

    def cluster_sessions(
        self,
        sessions: List[Dict[str, Any]],
        eps: float = 0.35,
        min_samples: int = 2,
    ) -> Dict[str, Any]:
        if len(sessions) < 2:
            return {
                "clusters": [],
                "similarity_matrix": [],
                "graph": {"nodes": [], "edges": [], "communities": []},
                "total_sessions": len(sessions),
                "method": "dbscan",
            }

        points: List[ClusterPoint] = []
        for sess in sessions:
            vector = self._vectorizer.extract_vector(sess)
            tools = sess.get("tools_detected", []) or []
            techniques = sess.get("techniques_used", []) or []
            points.append(
                ClusterPoint(
                    session_id=sess.get("session_id", ""),
                    vector=vector,
                    metadata={"tools": tools, "techniques": techniques},
                )
            )

        dbscan = DBSCANClusterer(eps=eps, min_samples=min_samples)
        clusters = dbscan.fit(points)
        matrix, _ = self._similarity_engine.batch_similarity_matrix(sessions)

        self._graph_mapper.ingest_sessions(sessions)
        graph = self._graph_mapper.build_graph()

        return {
            "clusters": [c.to_dict() for c in clusters],
            "similarity_matrix": matrix,
            "graph": graph.to_dict(),
            "total_sessions": len(sessions),
            "total_clusters": len([c for c in clusters if not c.metadata.get("noise")]),
            "noise_count": next(
                (
                    c.metadata.get("count", 0)
                    for c in clusters
                    if c.metadata.get("noise")
                ),
                0,
            ),
            "method": "dbscan",
            "parameters": {"eps": eps, "min_samples": min_samples},
        }
