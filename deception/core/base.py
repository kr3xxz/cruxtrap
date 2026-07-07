"""
CRUXTRAP Enterprise Deception Platform — Base Abstractions.

Defines the abstract contracts (ABCs) and the orchestrating
``DeceptionEngine`` for all deception platform components.
"""

from __future__ import annotations

import abc
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from deception.core.config import (
    DeceptionConfig,
    EnvironmentProfile,
    NetworkProfile,
    RecordingConfig,
    TimelineConfig,
)
from deception.core.types import (
    ActionRecord,
    DeceptionEnvironment,
    SessionMetadata,
    TimelineEvent,
)


# ── Abstract base component ───────────────────────────────────────


class DeceptionComponent(abc.ABC):
    """Every deception component inherits from this base.

    Provides a standard lifecycle (start / stop / status) and
    a per-instance logger.
    """

    def __init__(
        self,
        name: str,
        version: str = "0.1.0",
        config: Optional[DeceptionConfig] = None,
    ) -> None:
        self.name = name
        self.version = version
        self.config = config or DeceptionConfig()
        self._running = False
        self._logger = logging.getLogger(f"deception.{name}")

    @property
    def logger(self) -> logging.Logger:
        return self._logger

    @abc.abstractmethod
    async def start(self) -> None:
        """Bring the component up.  Must be idempotent."""

    @abc.abstractmethod
    async def stop(self) -> None:
        """Shut the component down.  Must be idempotent."""

    async def status(self) -> Dict[str, Any]:
        """Return a snapshot of current runtime state."""
        return {
            "name": self.name,
            "version": self.version,
            "running": self._running,
        }

    def __repr__(self) -> str:
        return f"{type(self).__name__}(name={self.name!r}, running={self._running})"


# ── Environment generation ────────────────────────────────────────


class EnvironmentGenerator(abc.ABC):
    """Abstract generator for synthetic attacker-facing environments."""

    def __init__(self, config: Optional[DeceptionConfig] = None) -> None:
        self.config = config or DeceptionConfig()
        self._logger = logging.getLogger(f"deception.envgen.{type(self).__name__}")

    async def start(self) -> None:
        """Bring the generator up.  Default no-op."""

    async def stop(self) -> None:
        """Shut the generator down.  Default no-op."""

    @abc.abstractmethod
    async def generate(self, session_id: str) -> DeceptionEnvironment:
        """Create and return a full synthetic environment for *session_id*."""

    @abc.abstractmethod
    async def rotate(self, env_id: str) -> Optional[DeceptionEnvironment]:
        """Refresh secrets, credentials, or network state for *env_id*."""

    @abc.abstractmethod
    async def cleanup(self, env_id: str) -> None:
        """Release all resources associated with *env_id*."""

    @property
    def logger(self) -> logging.Logger:
        return self._logger


# ── Service emulation ─────────────────────────────────────────────


class ServiceEmulator(abc.ABC):
    """Abstract base for protocol-level service emulators (SSH, HTTP, …)."""

    def __init__(
        self,
        protocol: str,
        config: Optional[DeceptionConfig] = None,
        profile: Optional[EnvironmentProfile] = None,
    ) -> None:
        self.protocol = protocol
        self.config = config or DeceptionConfig()
        self.profile = profile
        self._logger = logging.getLogger(f"deception.service.{protocol}")
        self._running = False

    async def start(self) -> None:
        """Start the emulator.  Default no-op."""
        self._running = True

    async def stop(self) -> None:
        """Stop the emulator.  Default no-op."""
        self._running = False

    @abc.abstractmethod
    async def handle_connection(
        self,
        reader: Any,
        writer: Any,
    ) -> None:
        """Handle an incoming attacker connection.

        Parameters
        ----------
        reader, writer:
            Asyncio stream reader/writer pair (or duck-typed equivalent).
        """

    @abc.abstractmethod
    def get_banner(self) -> str:
        """Return the service banner string presented on connect."""

    @abc.abstractmethod
    def get_prompt(self, user: str, mode: str = "user") -> str:
        """Return a shell-style prompt for the given *user* and *mode*.

        *mode* can be ``"user"``, ``"root"``, ``"psql"``, etc.
        """

    @property
    def logger(self) -> logging.Logger:
        return self._logger


# ── Network simulation ────────────────────────────────────────────


class NetworkSimulator(abc.ABC):
    """Abstract base for network-layer simulation (DNS, scans, topology)."""

    def __init__(
        self,
        profile: Optional[NetworkProfile] = None,
        config: Optional[DeceptionConfig] = None,
    ) -> None:
        self.profile = profile or NetworkProfile()
        self.config = config or DeceptionConfig()
        self._logger = logging.getLogger(f"deception.net.{type(self).__name__}")

    @abc.abstractmethod
    async def resolve_host(self, hostname: str) -> str:
        """Resolve *hostname* to an IP address (simulated)."""

    @abc.abstractmethod
    async def port_scan(
        self,
        subnet: str,
        ports: Optional[List[int]] = None,
    ) -> List[Dict[str, Any]]:
        """Simulate a port scan against *subnet* and return open ports."""

    @abc.abstractmethod
    async def get_service(self, host: str, port: int) -> Optional[Dict[str, Any]]:
        """Return service metadata for the given *host*:*port*."""

    @property
    def logger(self) -> logging.Logger:
        return self._logger


# ── Session recording ─────────────────────────────────────────────


class SessionRecorderBase(abc.ABC):
    """Abstract base for recording attacker actions to persistent storage."""

    def __init__(self, config: Optional[RecordingConfig] = None) -> None:
        self.recording_config = config or RecordingConfig()
        self._logger = logging.getLogger(f"deception.recorder.{type(self).__name__}")

    async def start(self) -> None:
        """Bring the recorder up.  Default no-op."""

    async def stop(self) -> None:
        """Shut the recorder down.  Default no-op."""

    @abc.abstractmethod
    async def record_action(
        self,
        session_id: str,
        action: ActionRecord,
    ) -> None:
        """Persist a single action belonging to *session_id*."""

    @abc.abstractmethod
    async def finalize_session(self, session_id: str) -> None:
        """Flush buffers and mark *session_id* as complete."""

    @abc.abstractmethod
    async def get_replay_data(self, session_id: str) -> Optional[SessionMetadata]:
        """Return full replay metadata for *session_id*, or *None*."""

    @property
    def logger(self) -> logging.Logger:
        return self._logger


# ── Timeline reconstruction ───────────────────────────────────────


class TimelineBuilder(abc.ABC):
    """Abstract base for reconstructing attack timelines from raw events."""

    def __init__(self, config: Optional[TimelineConfig] = None) -> None:
        self.timeline_config = config or TimelineConfig()
        self._logger = logging.getLogger(f"deception.timeline.{type(self).__name__}")

    @abc.abstractmethod
    async def add_event(self, event: TimelineEvent) -> None:
        """Ingest a new event for timeline reconstruction."""

    @abc.abstractmethod
    async def build_timeline(
        self,
        session_id: str,
    ) -> List[TimelineEvent]:
        """Aggregate all events for *session_id* into an ordered timeline."""

    @abc.abstractmethod
    async def get_mitre_mapping(
        self,
        session_id: str,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """Return MITRE ATT&CK technique mappings for the session's timeline."""

    @property
    def logger(self) -> logging.Logger:
        return self._logger


# ── Telemetry ─────────────────────────────────────────────────────


class TelemetryCollector(abc.ABC):
    """Abstract base for emitting metrics, audit logs, and events."""

    def __init__(self, config: Optional[DeceptionConfig] = None) -> None:
        self.config = config or DeceptionConfig()
        self._logger = logging.getLogger(f"deception.telemetry.{type(self).__name__}")

    @abc.abstractmethod
    async def emit(self, event: Dict[str, Any]) -> None:
        """Emit a telemetry event."""

    @abc.abstractmethod
    async def flush(self) -> None:
        """Force-flush any buffered events."""

    @abc.abstractmethod
    async def close(self) -> None:
        """Release resources; no further *emit* calls after this."""

    @property
    def logger(self) -> logging.Logger:
        return self._logger


# ── DeceptionEngine (orchestrator) ────────────────────────────────


class DeceptionEngine(DeceptionComponent):
    """Central orchestrator that ties all deception subsystems together.

    Usage::

        engine = DeceptionEngine()
        env = await engine.create_environment(session_id="abc-123")
        await engine.record_action(session_id, action)
        timeline = await engine.build_timeline(session_id)
    """

    def __init__(
        self,
        config: Optional[DeceptionConfig] = None,
        recording_config: Optional[RecordingConfig] = None,
        timeline_config: Optional[TimelineConfig] = None,
    ) -> None:
        super().__init__(
            name="engine",
            version="1.0.0",
            config=config,
        )
        self._recording_config = recording_config or RecordingConfig.from_global_config(
            self.config,
        )
        self._timeline_config = timeline_config or TimelineConfig.from_global_config(
            self.config,
        )

        self._generators: Dict[str, EnvironmentGenerator] = {}
        self._emulators: Dict[str, ServiceEmulator] = {}
        self._recorders: Dict[str, SessionRecorderBase] = {}
        self._timeline_builders: Dict[str, TimelineBuilder] = {}
        self._telemetry_collectors: List[TelemetryCollector] = []
        self._network_simulators: Dict[str, NetworkSimulator] = {}

        # Active session registry
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._environments: Dict[str, DeceptionEnvironment] = {}

    # ── Registration API ───────────────────────────────────────────

    def register_generator(
        self,
        name: str,
        generator: EnvironmentGenerator,
    ) -> None:
        self._generators[name] = generator
        self.logger.info("Generator registered", extra={"name": name})

    def register_emulator(
        self,
        name: str,
        emulator: ServiceEmulator,
    ) -> None:
        self._emulators[name] = emulator
        self.logger.info("Emulator registered", extra={"name": name})

    def register_recorder(
        self,
        name: str,
        recorder: SessionRecorderBase,
    ) -> None:
        self._recorders[name] = recorder
        self.logger.info("Recorder registered", extra={"name": name})

    def register_timeline_builder(
        self,
        name: str,
        builder: TimelineBuilder,
    ) -> None:
        self._timeline_builders[name] = builder
        self.logger.info("Timeline builder registered", extra={"name": name})

    def register_telemetry_collector(self, collector: TelemetryCollector) -> None:
        self._telemetry_collectors.append(collector)
        self.logger.info("Telemetry collector registered")

    def register_network_simulator(
        self,
        name: str,
        simulator: NetworkSimulator,
    ) -> None:
        self._network_simulators[name] = simulator
        self.logger.info("Network simulator registered", extra={"name": name})

    # ── Lifecycle ──────────────────────────────────────────────────

    async def start(self) -> None:
        if self._running:
            return
        for gen in self._generators.values():
            await gen.start()
        for emu in self._emulators.values():
            await emu.start()
        for rec in self._recorders.values():
            await rec.start()
        self._running = True
        self.logger.info("DeceptionEngine started")

    async def stop(self) -> None:
        if not self._running:
            return
        # Stop in reverse dependency order
        for collector in self._telemetry_collectors:
            await collector.close()
        for rec in self._recorders.values():
            await rec.stop()
        for emu in self._emulators.values():
            await emu.stop()
        for gen in self._generators.values():
            for env_id in list(self._environments):
                await gen.cleanup(env_id)
        self._running = False
        self.logger.info("DeceptionEngine stopped")

    async def status(self) -> Dict[str, Any]:
        base = await super().status()
        base.update(
            {
                "generators": len(self._generators),
                "emulators": len(self._emulators),
                "recorders": len(self._recorders),
                "active_sessions": len(self._sessions),
                "active_environments": len(self._environments),
            }
        )
        return base

    # ── Core operations ───────────────────────────────────────────

    async def create_environment(
        self,
        session_id: str,
        generator_name: Optional[str] = None,
    ) -> DeceptionEnvironment:
        """Build a synthetic environment for an attacker session.

        If no *generator_name* is given the first registered generator is
        used.
        """
        if not self._generators:
            raise RuntimeError("No EnvironmentGenerator registered")

        gen_name = generator_name or next(iter(self._generators))
        generator = self._generators[gen_name]

        env = await generator.generate(session_id)
        env_id = env.get("environment_id", session_id)
        self._environments[env_id] = env

        self._sessions[session_id] = {
            "session_id": session_id,
            "environment_id": env_id,
            "generator": gen_name,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "action_count": 0,
        }

        self.logger.info(
            "Environment created",
            extra={"session_id": session_id, "env_id": env_id},
        )
        return env

    async def record_action(
        self,
        session_id: str,
        action: ActionRecord,
    ) -> None:
        if not self._recording_config.enabled:
            return
        if session_id not in self._sessions:
            self.logger.warning(
                "Unknown session, dropping action", extra={"session_id": session_id}
            )
            return
        self._sessions[session_id]["action_count"] += 1
        for recorder in self._recorders.values():
            await recorder.record_action(session_id, action)

    async def build_timeline(
        self,
        session_id: str,
    ) -> List[TimelineEvent]:
        if not self._timeline_config.enabled:
            return []
        events: List[TimelineEvent] = []
        for builder in self._timeline_builders.values():
            events.extend(await builder.build_timeline(session_id))
        return events

    async def get_mitre_mapping(
        self,
        session_id: str,
    ) -> Dict[str, List[Dict[str, Any]]]:
        mapping: Dict[str, List[Dict[str, Any]]] = {}
        for builder in self._timeline_builders.values():
            mapping.update(await builder.get_mitre_mapping(session_id))
        return mapping

    async def finalize_session(self, session_id: str) -> None:
        for recorder in self._recorders.values():
            await recorder.finalize_session(session_id)
        session = self._sessions.pop(session_id, None)
        if session:
            env_id = session.get("environment_id")
            if env_id and env_id in self._environments:
                for gen in self._generators.values():
                    await gen.cleanup(env_id)
                del self._environments[env_id]
            self.logger.info("Session finalized", extra={"session_id": session_id})

    async def emit_telemetry(self, event: Dict[str, Any]) -> None:
        for collector in self._telemetry_collectors:
            await collector.emit(event)

    async def get_environment(
        self,
        session_id: str,
    ) -> Optional[DeceptionEnvironment]:
        session = self._sessions.get(session_id)
        if session is None:
            return None
        env_id = session.get("environment_id", "")
        return self._environments.get(env_id)

    async def resolve_host(
        self, hostname: str, simulator_name: Optional[str] = None
    ) -> str:
        sim = self._resolve_simulator(simulator_name)
        return await sim.resolve_host(hostname)

    async def port_scan(
        self,
        subnet: str,
        ports: Optional[List[int]] = None,
        simulator_name: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        sim = self._resolve_simulator(simulator_name)
        return await sim.port_scan(subnet, ports=ports)

    def _resolve_simulator(self, name: Optional[str] = None) -> NetworkSimulator:
        if not self._network_simulators:
            raise RuntimeError("No NetworkSimulator registered")
        if name:
            return self._network_simulators[name]
        return next(iter(self._network_simulators.values()))

    # ── Rotation & maintenance ─────────────────────────────────────

    async def rotate_environments(self) -> int:
        """Rotate all active environments, returning the count rotated."""
        rotated = 0
        for env_id, env in list(self._environments.items()):
            for gen in self._generators.values():
                result = await gen.rotate(env_id)
                if result is not None:
                    self._environments[env_id] = result
                    rotated += 1
                    break
        if rotated:
            self.logger.info("Environments rotated", extra={"count": rotated})
        return rotated

    async def cleanup_expired_environments(
        self,
        max_age_seconds: int = 3600,
    ) -> int:
        """Remove environments older than *max_age_seconds*."""
        now = datetime.now(timezone.utc)
        cleaned = 0
        for env_id, env in list(self._environments.items()):
            created_str = env.get("created_at", "1970-01-01T00:00:00+00:00")
            created = datetime.fromisoformat(created_str)
            if (now - created).total_seconds() > max_age_seconds:
                for gen in self._generators.values():
                    await gen.cleanup(env_id)
                del self._environments[env_id]
                cleaned += 1
        if cleaned:
            self.logger.info("Expired environments cleaned", extra={"count": cleaned})
        return cleaned
