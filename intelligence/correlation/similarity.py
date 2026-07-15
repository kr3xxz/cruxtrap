from __future__ import annotations

import hashlib
import json
import logging
import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field

logger = logging.getLogger("intelligence.correlation.similarity")


# ─── Distance & Similarity Primitives ─────────────────────────────────


def jaccard_similarity(a: Set[str], b: Set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def cosine_similarity(vec_a: Dict[str, float], vec_b: Dict[str, float]) -> float:
    all_keys = set(vec_a.keys()) | set(vec_b.keys())
    if not all_keys:
        return 0.0
    dot = sum(vec_a.get(k, 0.0) * vec_b.get(k, 0.0) for k in all_keys)
    norm_a = math.sqrt(sum(v * v for v in vec_a.values()))
    norm_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if norm_a == 0 or norm_b == 0:
        return 0.0
    return dot / (norm_a * norm_b)


def weighted_rank_score(
    counter_a: Counter[str], counter_b: Counter[str], top_n: int = 20
) -> float:
    top_a = set(k for k, _ in counter_a.most_common(top_n))
    top_b = set(k for k, _ in counter_b.most_common(top_n))
    if not top_a or not top_b:
        return 0.0
    overlap = top_a & top_b
    if not overlap:
        return 0.0
    rank_score = 0.0
    for item in overlap:
        rank_a = next(
            i for i, (k, _) in enumerate(counter_a.most_common(top_n)) if k == item
        )
        rank_b = next(
            i for i, (k, _) in enumerate(counter_b.most_common(top_n)) if k == item
        )
        rank_score += 1.0 / (1.0 + abs(rank_a - rank_b))
    return rank_score / max(len(overlap), 1)


def exponential_decay(t_seconds: float, half_life_hours: float = 24.0) -> float:
    half_life_sec = half_life_hours * 3600
    return math.exp(-t_seconds / half_life_sec)


# ─── Feature Extraction ───────────────────────────────────────────────


class CommandProfileBuilder:
    def __init__(self) -> None:
        self._bigram_counter: Dict[str, Counter[str]] = {}

    def build_profile(self, commands: List[str]) -> Dict[str, Any]:
        if not commands:
            return {
                "unigrams": {},
                "bigrams": {},
                "lengths": [],
                "avg_len": 0.0,
                "entropy": 0.0,
            }

        unigrams: Counter[str] = Counter()
        bigrams: Counter[str] = Counter()
        lengths: List[int] = []

        prev = ""
        for cmd in commands:
            normalized = cmd.strip().lower()
            if not normalized:
                continue
            tokens = normalized.split()
            if tokens:
                unigrams[tokens[0]] += 1
                lengths.append(len(normalized))
            for i in range(len(tokens) - 1):
                bigram = f"{tokens[i]} {tokens[i + 1]}"
                bigrams[bigram] += 1

            if prev:
                transition = f"{prev.split()[-1] if prev.split() else ''}->{tokens[0] if tokens else ''}"
                bigrams[transition] += 1
            prev = normalized

        total = sum(unigrams.values())
        unigram_probs = {k: v / total for k, v in unigrams.items()}
        total_b = sum(bigrams.values())
        bigram_probs = (
            {k: v / total_b for k, v in bigrams.items()} if total_b > 0 else {}
        )

        entropy = 0.0
        for p in unigram_probs.values():
            if p > 0:
                entropy -= p * math.log2(p)

        return {
            "unigrams": unigram_probs,
            "bigrams": bigram_probs,
            "lengths": lengths,
            "avg_len": sum(lengths) / max(len(lengths), 1),
            "entropy": entropy,
            "unique_cmds": len(unigrams),
            "total_cmds": len(commands),
        }

    def profile_similarity(self, p_a: Dict[str, Any], p_b: Dict[str, Any]) -> float:
        uni_sim = cosine_similarity(p_a.get("unigrams", {}), p_b.get("unigrams", {}))
        bi_sim = cosine_similarity(p_a.get("bigrams", {}), p_b.get("bigrams", {}))
        len_sim = 1.0 - min(
            1.0, abs(p_a.get("avg_len", 0) - p_b.get("avg_len", 0)) / 200.0
        )
        entropy_sim = 1.0 - min(
            1.0, abs(p_a.get("entropy", 0) - p_b.get("entropy", 0)) / 5.0
        )
        return 0.40 * uni_sim + 0.35 * bi_sim + 0.15 * len_sim + 0.10 * entropy_sim


class BehavioralVectorizer:
    def __init__(self) -> None:
        self._dimensions: List[str] = [
            "recon",
            "credential_access",
            "execution",
            "persistence",
            "privilege_escalation",
            "defense_evasion",
            "lateral_movement",
            "collection",
            "command_and_control",
            "exfiltration",
            "impact",
            "file_ops",
            "network_ops",
            "process_ops",
            "registry_ops",
            "service_ops",
            "scheduled_task",
            "wmi_ops",
            "powershell_ops",
            "shell_ops",
            "crypto_mining",
            "ransomware_indicators",
            "data_theft_indicators",
            "worm_like_behavior",
            "slow_scan",
            "aggressive_scan",
            "stealth_mode",
            "credential_dumping",
            "token_theft",
            "pass_the_hash",
        ]

    def extract_vector(self, session: Dict[str, Any]) -> Dict[str, float]:
        commands = session.get("commands", []) or []
        actions = session.get("actions", []) or []
        tools = session.get("tools_detected", []) or []
        techniques = session.get("techniques_used", []) or []
        all_text = " ".join(commands).lower()

        vector: Dict[str, float] = {}

        recon_keywords = [
            "nmap",
            "scan",
            "enum",
            "ping",
            "traceroute",
            "whoami",
            "hostname",
            "ifconfig",
            "netstat",
        ]
        vector["recon"] = sum(1 for kw in recon_keywords if kw in all_text) / max(
            len(recon_keywords), 1
        )

        cred_keywords = [
            "passwd",
            "shadow",
            "credential",
            "login",
            "auth",
            "mimikatz",
            "sekurlsa",
            "wdigest",
        ]
        vector["credential_access"] = sum(
            1 for kw in cred_keywords if kw in all_text
        ) / max(len(cred_keywords), 1)

        exec_keywords = [
            "wget",
            "curl",
            "exec",
            "eval",
            "invoke",
            "start-process",
            "bash -c",
            "python -c",
        ]
        vector["execution"] = sum(1 for kw in exec_keywords if kw in all_text) / max(
            len(exec_keywords), 1
        )

        persist_keywords = [
            "crontab",
            "schtasks",
            "at ",
            "systemctl enable",
            "rc.local",
            "startup",
            "run",
            "service",
        ]
        vector["persistence"] = sum(
            1 for kw in persist_keywords if kw in all_text
        ) / max(len(persist_keywords), 1)

        lateral_keywords = [
            "ssh ",
            "scp ",
            "smbclient",
            "psexec",
            "wmic /node",
            "winrm",
            "mstsc",
        ]
        vector["lateral_movement"] = sum(
            1 for kw in lateral_keywords if kw in all_text
        ) / max(len(lateral_keywords), 1)

        c2_keywords = [
            "beacon",
            "reverse",
            "callback",
            "c2",
            "command.*control",
            "meterpreter",
            "empire",
        ]
        vector["command_and_control"] = sum(
            1 for kw in c2_keywords if kw in all_text
        ) / max(len(c2_keywords), 1)

        file_ops = sum(
            1
            for a in actions
            if isinstance(a, dict) and a.get("type") in ("file_upload", "file_download")
        )
        vector["file_ops"] = min(1.0, file_ops / 20.0)

        powershell_keywords = [
            "powershell",
            "Invoke-",
            "Get-Wmi",
            "New-Object",
            "System.Net",
        ]
        vector["powershell_ops"] = sum(
            1 for kw in powershell_keywords if kw in all_text
        ) / max(len(powershell_keywords), 1)

        for tech in techniques:
            base = tech.split(".")[0]
            if base in self._dimensions:
                pass
            tactic_map = {
                "T1046": "recon",
                "T1595": "recon",
                "T1082": "recon",
                "T1110": "credential_access",
                "T1003": "credential_access",
                "T1059": "execution",
                "T1204": "execution",
                "T1053": "persistence",
                "T1505": "persistence",
                "T1098": "persistence",
                "T1543": "privilege_escalation",
                "T1068": "privilege_escalation",
                "T1562": "defense_evasion",
                "T1070": "defense_evasion",
                "T1021": "lateral_movement",
                "T1570": "lateral_movement",
                "T1071": "command_and_control",
                "T1573": "command_and_control",
                "T1567": "exfiltration",
                "T1041": "exfiltration",
                "T1496": "impact",
                "T1486": "impact",
            }
            dimension = tactic_map.get(base, "")
            if dimension:
                vector[dimension] = vector.get(dimension, 0) + 0.2

        for tool in tools:
            tl = tool.lower()
            if "scan" in tl:
                vector["aggressive_scan"] = vector.get("aggressive_scan", 0) + 0.3
            if "miner" in tl or "coin" in tl:
                vector["crypto_mining"] = vector.get("crypto_mining", 0) + 0.5
            if "ransom" in tl:
                vector["ransomware_indicators"] = (
                    vector.get("ransomware_indicators", 0) + 0.5
                )
            if "mimikatz" in tl or "lsassy" in tl:
                vector["credential_dumping"] = vector.get("credential_dumping", 0) + 0.6
            if "cobalt" in tl or "strike" in tl:
                vector["stealth_mode"] = vector.get("stealth_mode", 0) + 0.4

        for dim in self._dimensions:
            vector.setdefault(dim, 0.0)
            vector[dim] = min(1.0, vector[dim])

        return vector

    def vector_similarity(self, v_a: Dict[str, float], v_b: Dict[str, float]) -> float:
        return cosine_similarity(v_a, v_b)

    def euclidean_distance(self, v_a: Dict[str, float], v_b: Dict[str, float]) -> float:
        squared = 0.0
        for dim in self._dimensions:
            diff = v_a.get(dim, 0.0) - v_b.get(dim, 0.0)
            squared += diff * diff
        return math.sqrt(squared)


# ─── Re-Identification Scoring ────────────────────────────────────────


@dataclass
class ReIdentificationScore:
    uniqueness: float
    stability: float
    total_confidence: float
    signature_quality: str
    stable_features: List[str]
    volatile_features: List[str]


class ReIdentificationScorer:
    def __init__(self) -> None:
        self._feature_history: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self._signature_cache: Dict[str, Dict[str, Any]] = {}

    def extract_signature(self, session: Dict[str, Any]) -> Dict[str, Any]:
        commands = session.get("commands", []) or []

        uniq_cmds = sorted(set(c.strip().lower() for c in commands if c.strip()))
        cmd_hashes = [hashlib.md5(c.encode()).hexdigest()[:8] for c in uniq_cmds[:50]]

        tools = sorted(set(session.get("tools_detected", [])))
        techniques = sorted(set(session.get("techniques_used", [])))

        timing_pattern = self._extract_timing_pattern(commands)
        cmd_order_hash = hashlib.md5("|".join(cmd_hashes[:20]).encode()).hexdigest()[
            :16
        ]

        return {
            "cmd_order_hash": cmd_order_hash,
            "cmd_hashes": cmd_hashes[:20],
            "tools": tools,
            "techniques": techniques,
            "timing_pattern": timing_pattern,
            "unique_command_count": len(uniq_cmds),
            "tool_count": len(tools),
            "technique_count": len(techniques),
        }

    def _extract_timing_pattern(self, commands: List[str]) -> Dict[str, float]:
        if len(commands) < 3:
            return {}
        delays: List[float] = []
        for i in range(1, len(commands)):
            delays.append(1.0)
        if not delays:
            return {}
        mean = sum(delays) / len(delays)
        variance = sum((d - mean) ** 2 for d in delays) / len(delays)
        return {
            "mean_delay": mean,
            "std_delay": math.sqrt(variance),
            "burst_index": max(delays) / max(mean, 0.01) if delays else 0,
        }

    def score_reidentification(
        self,
        sig_a: Dict[str, Any],
        sig_b: Dict[str, Any],
    ) -> ReIdentificationScore:
        dimensions: List[str] = []
        scores: List[float] = []

        if sig_a.get("cmd_order_hash") and sig_b.get("cmd_order_hash"):
            cmd_match = (
                1.0 if sig_a["cmd_order_hash"] == sig_b["cmd_order_hash"] else 0.0
            )
            dimensions.append("command_order")
            scores.append(cmd_match)

        hashes_a = set(sig_a.get("cmd_hashes", []))
        hashes_b = set(sig_b.get("cmd_hashes", []))
        cmd_jaccard = jaccard_similarity(hashes_a, hashes_b)
        dimensions.append("command_set")
        scores.append(cmd_jaccard)

        tools_a = set(sig_a.get("tools", []))
        tools_b = set(sig_b.get("tools", []))
        tool_jaccard = jaccard_similarity(tools_a, tools_b)
        dimensions.append("tools")
        scores.append(tool_jaccard)

        techs_a = set(sig_a.get("techniques", []))
        techs_b = set(sig_b.get("techniques", []))
        tech_jaccard = jaccard_similarity(techs_a, techs_b)
        dimensions.append("techniques")
        scores.append(tech_jaccard)

        count_diff = abs(
            sig_a.get("unique_command_count", 0) - sig_b.get("unique_command_count", 0)
        )
        count_sim = 1.0 - min(1.0, count_diff / 50.0)
        dimensions.append("command_count")
        scores.append(count_sim)

        if not scores:
            return ReIdentificationScore(
                uniqueness=0.0,
                stability=0.0,
                total_confidence=0.0,
                signature_quality="insufficient_data",
                stable_features=[],
                volatile_features=[],
            )

        weighted = sum(scores) / len(scores)
        uniqueness = (
            weighted * 0.7 + (1.0 - cmd_jaccard) * 0.3
            if hashes_a and hashes_b
            else weighted
        )

        quality = (
            "high" if weighted >= 0.7 else ("medium" if weighted >= 0.4 else "low")
        )

        stable = [d for d, s in zip(dimensions, scores) if s >= 0.6]
        volatile = [d for d, s in zip(dimensions, scores) if s < 0.4]

        return ReIdentificationScore(
            uniqueness=round(uniqueness, 4),
            stability=round(weighted, 4),
            total_confidence=round((uniqueness + weighted) / 2, 4),
            signature_quality=quality,
            stable_features=stable,
            volatile_features=volatile,
        )

    def update_history(self, session_id: str, signature: Dict[str, Any]) -> None:
        self._feature_history[session_id].append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "signature": signature,
            }
        )
        if len(self._feature_history[session_id]) > 10:
            self._feature_history[session_id] = self._feature_history[session_id][-10:]


# ─── Graph Relationship Mapping ───────────────────────────────────────


@dataclass
class InfrastructureNode:
    node_id: str
    node_type: str
    label: str
    first_seen: str
    last_seen: str
    session_count: int
    ip_count: int
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RelationshipEdge:
    source_id: str
    target_id: str
    relationship_type: str
    weight: float
    evidence: List[str]
    first_seen: str
    last_seen: str


@dataclass
class InfrastructureGraph:
    nodes: Dict[str, InfrastructureNode] = field(default_factory=dict)
    edges: List[RelationshipEdge] = field(default_factory=list)
    communities: List[List[str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": [
                {
                    "id": n.node_id,
                    "type": n.node_type,
                    "label": n.label,
                    "first_seen": n.first_seen,
                    "last_seen": n.last_seen,
                    "session_count": n.session_count,
                    "ip_count": n.ip_count,
                    "metadata": n.metadata,
                }
                for n in self.nodes.values()
            ],
            "edges": [
                {
                    "source": e.source_id,
                    "target": e.target_id,
                    "type": e.relationship_type,
                    "weight": e.weight,
                    "evidence": e.evidence,
                    "first_seen": e.first_seen,
                    "last_seen": e.last_seen,
                }
                for e in self.edges
            ],
            "communities": self.communities,
        }


class GraphRelationshipMapper:
    def __init__(self) -> None:
        self._graph = InfrastructureGraph()
        self._ip_domains: Dict[str, Set[str]] = defaultdict(set)
        self._domain_ips: Dict[str, Set[str]] = defaultdict(set)
        self._ip_tools: Dict[str, Set[str]] = defaultdict(set)
        self._ip_hashes: Dict[str, Set[str]] = defaultdict(set)
        self._ip_techniques: Dict[str, Set[str]] = defaultdict(set)

    def ingest_sessions(self, sessions: List[Dict[str, Any]]) -> None:
        for session in sessions:
            src_ip = session.get("src_ip", "")
            if not src_ip:
                continue

            intel = session.get("intelligence_data", {}) or {}
            if isinstance(intel, str):
                try:
                    intel = json.loads(intel)
                except Exception:
                    intel = {}

            iocs = []
            if isinstance(intel, dict):
                iocs = intel.get("iocs", []) or []

            for ioc in iocs:
                if isinstance(ioc, dict):
                    ioc_type = ioc.get("ioc_type", "")
                    value = ioc.get("value", "")
                    if ioc_type == "domain" and value:
                        self._ip_domains[src_ip].add(value.lower())
                        self._domain_ips[value.lower()].add(src_ip)
                    elif ioc_type == "ip" and value:
                        self._ip_domains[src_ip].add(f"ip:{value}")
                        self._domain_ips[f"ip:{value}"].add(src_ip)

            tools = session.get("tools_detected", []) or []
            for t in tools:
                if t:
                    self._ip_tools[src_ip].add(t.lower())

            hashes = []
            if isinstance(intel, dict):
                for ms in intel.get("malware_samples", []):
                    if isinstance(ms, dict):
                        h = (
                            ms.get("sha256", "")
                            or ms.get("sha1", "")
                            or ms.get("md5", "")
                        )
                        if h:
                            hashes.append(h)
            for h in hashes:
                self._ip_hashes[src_ip].add(h)

            techniques = session.get("techniques_used", []) or []
            for tech in techniques:
                if tech:
                    self._ip_techniques[src_ip].add(tech)

    def build_graph(self) -> InfrastructureGraph:
        graph = InfrastructureGraph()

        all_ips = set(self._ip_domains.keys()) | set(self._ip_tools.keys())
        all_domains = set(self._domain_ips.keys())

        for ip in all_ips:
            graph.nodes[ip] = InfrastructureNode(
                node_id=ip,
                node_type="ip",
                label=f"IP:{ip}",
                first_seen=datetime.now(timezone.utc).isoformat(),
                last_seen=datetime.now(timezone.utc).isoformat(),
                session_count=1,
                ip_count=1,
                metadata={
                    "tools": list(self._ip_tools.get(ip, set())),
                    "techniques": list(self._ip_techniques.get(ip, set())),
                    "hash_count": len(self._ip_hashes.get(ip, set())),
                    "domain_count": len(self._ip_domains.get(ip, set())),
                },
            )

        for domain in all_domains:
            ips = self._domain_ips.get(domain, set())
            graph.nodes[domain] = InfrastructureNode(
                node_id=domain,
                node_type="domain" if not domain.startswith("ip:") else "ip_alias",
                label=domain,
                first_seen=datetime.now(timezone.utc).isoformat(),
                last_seen=datetime.now(timezone.utc).isoformat(),
                session_count=0,
                ip_count=len(ips),
            )

        for ip, domains in self._ip_domains.items():
            for domain in domains:
                weight = min(1.0, 0.3 + 0.1 * len(domains))
                graph.edges.append(
                    RelationshipEdge(
                        source_id=ip,
                        target_id=domain,
                        relationship_type="resolves_to",
                        weight=round(weight, 2),
                        evidence=[f"DNS resolution: {ip} -> {domain}"],
                        first_seen=datetime.now(timezone.utc).isoformat(),
                        last_seen=datetime.now(timezone.utc).isoformat(),
                    )
                )

        ips_list = sorted(all_ips)
        for i in range(len(ips_list)):
            for j in range(i + 1, len(ips_list)):
                ip_a, ip_b = ips_list[i], ips_list[j]
                shared_tools = self._ip_tools.get(ip_a, set()) & self._ip_tools.get(
                    ip_b, set()
                )
                shared_hashes = self._ip_hashes.get(ip_a, set()) & self._ip_hashes.get(
                    ip_b, set()
                )
                shared_techs = self._ip_techniques.get(
                    ip_a, set()
                ) & self._ip_techniques.get(ip_b, set())

                if shared_tools or shared_hashes or shared_techs:
                    weight = 0.0
                    evidence: List[str] = []
                    if shared_tools:
                        weight += 0.4
                        evidence.append(
                            f"Shared tools: {', '.join(list(shared_tools)[:3])}"
                        )
                    if shared_hashes:
                        weight += 0.4
                        evidence.append(f"Shared malware hashes: {len(shared_hashes)}")
                    if shared_techs:
                        weight += 0.2
                        evidence.append(
                            f"Shared techniques: {', '.join(list(shared_techs)[:3])}"
                        )

                    graph.edges.append(
                        RelationshipEdge(
                            source_id=ip_a,
                            target_id=ip_b,
                            relationship_type="shared_infrastructure",
                            weight=round(min(1.0, weight), 2),
                            evidence=evidence,
                            first_seen=datetime.now(timezone.utc).isoformat(),
                            last_seen=datetime.now(timezone.utc).isoformat(),
                        )
                    )

        graph.communities = self._detect_communities(graph)
        return graph

    def _detect_communities(
        self, graph: InfrastructureGraph, min_community_size: int = 2
    ) -> List[List[str]]:
        adjacency: Dict[str, Set[str]] = defaultdict(set)
        for edge in graph.edges:
            adjacency[edge.source_id].add(edge.target_id)
            adjacency[edge.target_id].add(edge.source_id)

        visited: Set[str] = set()
        communities: List[List[str]] = []

        for node_id in graph.nodes:
            if node_id in visited:
                continue
            community: List[str] = []
            stack = [node_id]
            while stack:
                current = stack.pop()
                if current in visited:
                    continue
                visited.add(current)
                community.append(current)
                for neighbor in adjacency.get(current, set()):
                    if neighbor not in visited:
                        stack.append(neighbor)
            if len(community) >= min_community_size:
                communities.append(community)

        return communities


# ─── Composite Similarity Engine ──────────────────────────────────────


@dataclass
class CorrelationResult:
    source_session_id: str
    target_session_id: str
    target_ip: str
    correlation_type: str
    confidence: float
    similarity_scores: Dict[str, float]
    reidentification: Optional[ReIdentificationScore]
    evidence: List[str]


class SessionSimilarityEngine:
    def __init__(self) -> None:
        self._cmd_profiler = CommandProfileBuilder()
        self._vectorizer = BehavioralVectorizer()
        self._reid_scorer = ReIdentificationScorer()

    def compute_similarity(
        self,
        a: Dict[str, Any],
        b: Dict[str, Any],
    ) -> Tuple[float, Dict[str, float], ReIdentificationScore, List[str]]:
        scores: Dict[str, float] = {}
        evidence: List[str] = []

        cmds_a = a.get("commands", []) or []
        cmds_b = b.get("commands", []) or []

        cmd_prof_a = self._cmd_profiler.build_profile(cmds_a)
        cmd_prof_b = self._cmd_profiler.build_profile(cmds_b)
        cmd_sim = self._cmd_profiler.profile_similarity(cmd_prof_a, cmd_prof_b)
        scores["command_behavior"] = round(cmd_sim, 4)
        if cmd_sim > 0.5:
            evidence.append(f"Command behavior similarity: {cmd_sim:.2f}")

        vec_a = self._vectorizer.extract_vector(a)
        vec_b = self._vectorizer.extract_vector(b)
        vec_sim = self._vectorizer.vector_similarity(vec_a, vec_b)
        scores["behavioral_vector"] = round(vec_sim, 4)
        if vec_sim > 0.4:
            evidence.append(f"Behavioral vector similarity: {vec_sim:.2f}")
        scores["behavioral_distance"] = round(
            1.0 / (1.0 + self._vectorizer.euclidean_distance(vec_a, vec_b)), 4
        )

        tools_a = set(a.get("tools_detected", []) or [])
        tools_b = set(b.get("tools_detected", []) or [])
        tool_sim = jaccard_similarity(tools_a, tools_b)
        scores["tool_overlap"] = round(tool_sim, 4)
        if tool_sim > 0.3:
            evidence.append(f"Shared tools: {tools_a & tools_b}")

        techs_a = set(a.get("techniques_used", []) or [])
        techs_b = set(b.get("techniques_used", []) or [])
        tech_sim = jaccard_similarity(techs_a, techs_b)
        scores["technique_overlap"] = round(tech_sim, 4)
        if tech_sim > 0.3:
            evidence.append(f"Shared techniques: {techs_a & techs_b}")

        hashes_a = set(a.get("file_hashes", []) or [])
        hashes_b = set(b.get("file_hashes", []) or [])
        hash_sim = jaccard_similarity(hashes_a, hashes_b)
        scores["malware_overlap"] = round(hash_sim, 4)
        if hash_sim > 0.0:
            evidence.append("Shared malware hashes")

        urls_a = set(u.lower() for u in (a.get("urls", []) or []) if u)
        urls_b = set(u.lower() for u in (b.get("urls", []) or []) if u)
        domains_a = set(d.lower() for d in (a.get("domains", []) or []) if d)
        domains_b = set(d.lower() for d in (b.get("domains", []) or []) if d)
        infra_sim = jaccard_similarity(urls_a | domains_a, urls_b | domains_b)
        scores["infrastructure_overlap"] = round(infra_sim, 4)
        if infra_sim > 0.0:
            evidence.append("Shared infrastructure (domains/URLs)")

        ts_a = a.get("start_time", "") or a.get("timestamp", "")
        ts_b = b.get("start_time", "") or b.get("timestamp", "")
        if ts_a and ts_b:
            try:
                t_a = datetime.fromisoformat(ts_a.replace("Z", "+00:00"))
                t_b = datetime.fromisoformat(ts_b.replace("Z", "+00:00"))
                delta_hours = abs((t_a - t_b).total_seconds()) / 3600
                timing_sim = max(0.0, 1.0 - (delta_hours / 72.0))
                scores["temporal_proximity"] = round(timing_sim, 4)
                if timing_sim > 0.5:
                    evidence.append(f"Temporal proximity: {delta_hours:.1f}h apart")
            except (ValueError, TypeError):
                scores["temporal_proximity"] = 0.0
        else:
            scores["temporal_proximity"] = 0.0

        same_ip = a.get("src_ip") == b.get("src_ip")
        scores["same_ip"] = 1.0 if same_ip else 0.0
        if same_ip:
            evidence.append(f"Same source IP: {a.get('src_ip')}")

        sig_a = self._reid_scorer.extract_signature(a)
        sig_b = self._reid_scorer.extract_signature(b)
        reid = self._reid_scorer.score_reidentification(sig_a, sig_b)
        scores["reidentification"] = round(reid.total_confidence, 4)
        if reid.total_confidence > 0.5:
            evidence.append(
                f"Re-identification confidence: {reid.total_confidence:.2f}"
            )

        weights = {
            "command_behavior": 0.18,
            "behavioral_vector": 0.18,
            "behavioral_distance": 0.04,
            "tool_overlap": 0.15,
            "technique_overlap": 0.15,
            "malware_overlap": 0.08,
            "infrastructure_overlap": 0.10,
            "temporal_proximity": 0.06,
            "same_ip": 0.04,
            "reidentification": 0.02,
        }

        total = sum(scores.get(k, 0.0) * weights.get(k, 0.0) for k in weights)
        return round(total, 4), scores, reid, evidence

    def batch_similarity_matrix(
        self,
        sessions: List[Dict[str, Any]],
    ) -> Tuple[List[List[float]], List[str]]:
        n = len(sessions)
        matrix = [[0.0] * n for _ in range(n)]
        ids = [s.get("session_id", f"unknown-{i}") for i, s in enumerate(sessions)]

        for i in range(n):
            for j in range(i + 1, n):
                total, _, _, _ = self.compute_similarity(sessions[i], sessions[j])
                matrix[i][j] = total
                matrix[j][i] = total

        return matrix, ids


def compute_session_similarity(
    a: Dict[str, Any],
    b: Dict[str, Any],
) -> Tuple[float, Dict[str, float]]:
    engine = SessionSimilarityEngine()
    total, scores, _, _ = engine.compute_similarity(a, b)
    return total, scores


def fingerprint_session(session: Dict[str, Any]) -> str:
    parts = []
    src_ip = session.get("src_ip", "")
    if src_ip:
        parts.append(f"ip:{src_ip}")
    commands = session.get("commands", []) or []
    for cmd in commands[:5]:
        c = cmd.strip().lower()[:100]
        if c:
            parts.append(f"cmd:{hashlib.md5(c.encode()).hexdigest()[:12]}")
    tools = session.get("tools_detected", []) or []
    for t in tools[:3]:
        if t:
            parts.append(f"tool:{hashlib.md5(t.encode()).hexdigest()[:12]}")
    url_data = session.get("urls", []) or []
    for url in url_data[:2]:
        if url:
            parts.append(f"url:{hashlib.md5(url.encode()).hexdigest()[:12]}")
    base = ":".join(parts)
    return hashlib.sha256(base.encode()).hexdigest()[:24] if base else ""
