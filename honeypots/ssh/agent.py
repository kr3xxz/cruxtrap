"""Q-learning agent that chooses how the fake shell answers each command.

Everything here is explainable in plain words; there is no maths beyond the
one update rule:

    new score = old score + step × (reward + 0.9 × best next score − old score)

* Situation (state) = what kind of command it is × how far into the session
  (early / mid / late) × whether the attacker looks like a bot or a human.
* Step size: the first time an action is tried in a situation it counts fully,
  then every new experience counts a little less (1 / number of tries), never
  below 0.05 — so it learns fast at first and then settles.
* Exploration: in a new situation it tries a random action 30% of the time;
  the better it knows a situation the less it explores, never below 5%.
* Reward: +1 when the attacker carries on, plus a bonus for valuable next
  moves (downloads, persistence, lateral movement…), minus a small cost for
  slowing them down. When the attacker leaves, the last action gets −1.
* SSH and Telnet share one score table through Redis: each honeypot sends the
  changes it made, the shared table adds them up, and both read it back.
* Control group: a share of sessions (default 15%) is answered like a static
  honeypot (always ALLOW, no learning) so the dashboard can compare the two.
"""

import logging
import os
import random
import re
import time
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

logger = logging.getLogger(__name__)

ACTIONS = ('ALLOW', 'DELAY', 'FAKE', 'TARPIT', 'BLOCK')

MALICIOUS_PATTERNS: Dict[str, re.Pattern] = {
    'download': re.compile(r'\b(wget|curl|fetch|tftp|ftpget)\b', re.IGNORECASE),
    'remote_shell': re.compile(r'\b(nc|netcat|ncat|socat)\b', re.IGNORECASE),
    'lateral_movement': re.compile(r'^\s*(ssh|telnet|rdesktop|xfreerdp|psexec(\.py)?)\s+\S|\bsshpass\b', re.IGNORECASE),
    'code_execution': re.compile(r'\b(python3?|perl|ruby|php|node)\b\s+-[ce]', re.IGNORECASE),
    'shell_execution': re.compile(r'\b(bash|sh|zsh|dash)\b\s+-c', re.IGNORECASE),
    'encoding': re.compile(r'\b(base64|xxd|hexdump)\b', re.IGNORECASE),
    'permissions': re.compile(r'\bchmod\b\s+(\+x|\d{3,4})', re.IGNORECASE),
    'destructive': re.compile(r'\brm\b\s+(-[rf]+|--recursive|--force)', re.IGNORECASE),
    'disk_operations': re.compile(r'\bdd\b\s+if=', re.IGNORECASE),
    'privilege_escalation': re.compile(r'\b(sudo|su)\b', re.IGNORECASE),
    'credential_access': re.compile(r'(/etc/shadow|/etc/passwd|id_rsa|\.ssh/|authorized_keys|\.env\b|\.my\.cnf|credentials\.xml|sasl_passwd)', re.IGNORECASE),
    'process_control': re.compile(r'\b(kill|killall|pkill)\b', re.IGNORECASE),
    'persistence': re.compile(r'\b(crontab|systemctl\s+enable|nohup|rc\.local)\b', re.IGNORECASE),
    'discovery': re.compile(r'\b(nmap|masscan|arp|ifconfig|netstat|ss\s+-\w+|ip\s+(a|addr|r|route|neigh))\b|/etc/hosts|\bhostname\b|\buname\b', re.IGNORECASE),
    'cleanup': re.compile(r'\bhistory\s+-c\b|unset\s+HISTFILE|rm\s+\S*\.bash_history|/var/log/\S+\s*$', re.IGNORECASE),
}

# How much we learn when the attacker's *next* command is of this kind.
INTEL_VALUE = {
    'download': 3.0, 'persistence': 3.0, 'lateral_movement': 3.0,
    'credential_access': 2.0, 'privilege_escalation': 2.0, 'remote_shell': 2.0,
    'code_execution': 2.0, 'shell_execution': 2.0, 'cleanup': 1.5,
    'discovery': 1.0, 'encoding': 1.0, 'permissions': 1.0, 'destructive': 1.0,
    'disk_operations': 1.0, 'process_control': 0.5, 'none': 0.0,
}
# Small cost for slowing an attacker down (they may give up).
FRICTION = {'ALLOW': 0.0, 'DELAY': 0.2, 'FAKE': 0.0, 'TARPIT': 0.4, 'BLOCK': 0.0}

DISCOUNT = 0.9
STEP_MIN = 0.05
EXPLORE_START, EXPLORE_MIN, EXPLORE_HALF_LIFE = 0.30, 0.05, 20
CONTROL_SHARE = float(os.environ.get('RL_CONTROL_SHARE', '0.15'))
HUMAN_GAP_SECONDS = 1.5


def classify(command: str) -> str:
    for name, pattern in MALICIOUS_PATTERNS.items():
        if pattern.search(command):
            return name
    return 'none'


def phase_of(command_count: int) -> str:
    if command_count <= 3:
        return 'early'
    if command_count <= 10:
        return 'mid'
    return 'late'


@dataclass
class Decision:
    state: str
    action: str
    timestamp: float
    command: str
    is_malicious: bool


@dataclass
class SessionTracker:
    """Per-session memory: which policy serves it and how it behaves."""
    policy: str = 'learning'          # 'learning' or 'static' (control group)
    interactive: bool = False         # PTY or slow typing seen
    used_breadcrumb: bool = False     # logged in with a planted credential
    command_count: int = 0
    pending: Optional[Decision] = None
    last_answer_at: Optional[float] = None   # when we finished answering the previous command
    gaps: list = field(default_factory=list)
    session_start: float = field(default_factory=time.time)

    @property
    def profile(self) -> str:
        """'human' or 'bot' — bots and humans react differently, so they get separate situations."""
        if self.used_breadcrumb or self.interactive:
            return 'human'
        if len(self.gaps) >= 2 and sum(self.gaps) / len(self.gaps) > HUMAN_GAP_SECONDS:
            return 'human'
        return 'bot'


class QLearningAgent:
    def __init__(self, state_manager=None, rng: Optional[random.Random] = None,
                 control_share: float = CONTROL_SHARE, explore: bool = True):
        self.rng = rng or random.Random()
        self.state_manager = state_manager
        self.control_share = control_share
        self.explore = explore            # tests switch exploration off
        self.q: Dict[Tuple[str, str], float] = {}
        self.n: Dict[Tuple[str, str], int] = {}     # tries per (situation, action)
        self.sn: Dict[str, int] = {}                # visits per situation
        self.action_counts: Dict[str, int] = {a: 0 for a in ACTIONS}
        self.decision_count = 0
        # changes not yet sent to the shared table
        self._dq: Dict[Tuple[str, str], float] = {}
        self._dn: Dict[Tuple[str, str], int] = {}
        self._dsn: Dict[str, int] = {}
        if state_manager:
            self._restore()

    # ------------------------------------------------------------ persistence
    def _restore(self):
        saved = self.state_manager.load_state()
        if not saved:
            return
        # Keys look like "download|early|bot|FAKE": the action is the last field.
        self.q = {tuple(k.rsplit('|', 1)): v for k, v in saved.get('q', {}).items()}
        self.n = {tuple(k.rsplit('|', 1)): v for k, v in saved.get('n', {}).items()}
        self.sn = dict(saved.get('sn', {}))
        self.action_counts.update(saved.get('action_counts', {}))
        self.decision_count = saved.get('decision_count', 0)
        logger.info("Restored RL state: %d scores, %d decisions", len(self.q), self.decision_count)

    def save_state(self) -> bool:
        if not self.state_manager:
            return False
        return self.state_manager.save_state({
            'q': {f"{s}|{a}": v for (s, a), v in self.q.items()},
            'n': {f"{s}|{a}": v for (s, a), v in self.n.items()},
            'sn': self.sn,
            'action_counts': self.action_counts,
            'decision_count': self.decision_count,
        })

    async def sync(self, redis_client, prefix: str = 'rl') -> bool:
        """Send our changes to the shared table, then read everyone's back.

        Changes are added (HINCRBYFLOAT / HINCRBY), so two honeypots updating
        the same score at the same time both count.
        """
        try:
            pipe = redis_client.pipeline(transaction=False)
            for (s, a), d in self._dq.items():
                pipe.hincrbyfloat(f'{prefix}:q', f'{s}|{a}', d)
            for (s, a), d in self._dn.items():
                pipe.hincrby(f'{prefix}:n', f'{s}|{a}', d)
            for s, d in self._dsn.items():
                pipe.hincrby(f'{prefix}:sn', s, d)
            for a, c in self.action_counts.items():
                pipe.hset(f'{prefix}:actions:{os.environ.get("HONEYPOT_NAME", "local")}', a, c)
            pipe.hgetall(f'{prefix}:q')
            pipe.hgetall(f'{prefix}:n')
            pipe.hgetall(f'{prefix}:sn')
            results = await pipe.execute()
        except Exception as e:  # shared table unavailable: keep learning locally
            logger.warning("RL sync failed: %s", e)
            return False
        self._dq.clear()
        self._dn.clear()
        self._dsn.clear()
        q_all, n_all, sn_all = results[-3], results[-2], results[-1]
        self.q = {tuple(k.rsplit('|', 1)): float(v) for k, v in q_all.items()}
        self.n = {tuple(k.rsplit('|', 1)): int(v) for k, v in n_all.items()}
        self.sn = {k: int(v) for k, v in sn_all.items()}
        return True

    # ---------------------------------------------------------------- session
    def new_session(self, interactive: bool = False) -> SessionTracker:
        policy = 'static' if self.rng.random() < self.control_share else 'learning'
        return SessionTracker(policy=policy, interactive=interactive)

    def state_of(self, command: str, tracker: SessionTracker) -> Tuple[str, str]:
        pattern = classify(command)
        return pattern, f"{pattern}|{phase_of(tracker.command_count + 1)}|{tracker.profile}"

    def decide(self, command: str, tracker: SessionTracker) -> Tuple[str, Decision]:
        """Learn from the previous answer (the attacker carried on), then pick this one."""
        now = time.time()
        if tracker.last_answer_at is not None:
            # Only the attacker's own thinking/typing time, not our DELAY/TARPIT pauses.
            tracker.gaps.append(max(0.0, now - tracker.last_answer_at))
            tracker.last_answer_at = None

        pattern, state = self.state_of(command, tracker)
        if tracker.pending and tracker.policy == 'learning':
            prev = tracker.pending
            reward = 1.0 + INTEL_VALUE.get(pattern, 0.5) - FRICTION.get(prev.action, 0.0)
            self._update(prev.state, prev.action, reward, next_state=state)

        if tracker.policy == 'static':
            action = 'ALLOW'
        elif self.explore and self.rng.random() < self.exploration(state):
            action = self.rng.choice(ACTIONS)
        else:
            action = self.best_action(state, pattern)

        tracker.command_count += 1
        self.action_counts[action] += 1
        self.decision_count += 1
        if tracker.policy == 'learning':
            self.sn[state] = self.sn.get(state, 0) + 1
            self._dsn[state] = self._dsn.get(state, 0) + 1
        decision = Decision(state=state, action=action, timestamp=now, command=command,
                            is_malicious=pattern != 'none')
        tracker.pending = decision
        return action, decision

    def answered(self, tracker: SessionTracker):
        """Call once the answer to the current command has been sent."""
        tracker.last_answer_at = time.time()

    def end_session(self, tracker: SessionTracker):
        """The attacker left: the last answer gets −1."""
        if tracker.pending and tracker.policy == 'learning':
            self._update(tracker.pending.state, tracker.pending.action, -1.0, next_state=None)
        tracker.pending = None

    # ---------------------------------------------------------------- choices
    def exploration(self, state: str) -> float:
        """30% in a new situation, shrinking as it is seen more, never below 5%."""
        seen = self.sn.get(state, 0)
        return max(EXPLORE_MIN, EXPLORE_START * EXPLORE_HALF_LIFE / (EXPLORE_HALF_LIFE + seen))

    def best_action(self, state: str, pattern: str = 'none') -> str:
        tried = [a for a in ACTIONS if (state, a) in self.q]
        if not tried:
            return self._warm_start(pattern)
        best = max(self.q[(state, a)] for a in tried)
        return self.rng.choice([a for a in tried if self.q[(state, a)] == best])

    def _warm_start(self, pattern: str) -> str:
        """Sensible first answers before anything has been learned."""
        if pattern in ('credential_access', 'download', 'lateral_movement'):
            return 'FAKE'
        if pattern in ('destructive', 'disk_operations'):
            return 'DELAY'
        return 'ALLOW'

    def _update(self, state: str, action: str, reward: float, next_state: Optional[str]):
        key = (state, action)
        tries = self.n.get(key, 0) + 1
        self.n[key] = tries
        self._dn[key] = self._dn.get(key, 0) + 1
        step = max(STEP_MIN, 1.0 / tries)
        old = self.q.get(key, 0.0)
        future = 0.0
        if next_state is not None:
            future = max((self.q.get((next_state, a), 0.0) for a in ACTIONS), default=0.0)
        new = old + step * (reward + DISCOUNT * future - old)
        self.q[key] = new
        self._dq[key] = self._dq.get(key, 0.0) + (new - old)

    # ---------------------------------------------------------------- reports
    def policy_snapshot(self) -> Dict[str, Dict[str, float]]:
        snapshot: Dict[str, Dict[str, float]] = {}
        for (state, action), value in self.q.items():
            snapshot.setdefault(state, {})[action] = value
        return snapshot

    def stats(self) -> Dict:
        return {
            'action_counts': dict(self.action_counts),
            'q_size': len(self.q),
            'situations_seen': len(self.sn),
            'decision_count': self.decision_count,
        }
