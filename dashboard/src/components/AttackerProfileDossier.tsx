import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { api } from '../api/client';
import type { AttackerProfile, ReputationEntry } from '../types';

interface Props {
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
  initialIp?: string;
}

const ATTACK_TYPE_COLORS: Record<string, string> = {
  brute_force: '#ef4444', sql_injection: '#f59e0b', port_scan: '#3b82f6',
  credential_stuffing: '#8b5cf6', vulnerability_scan: '#06b6d4', botnet_beacon: '#10b981',
  directory_traversal: '#f97316', ransomware_probe: '#dc2626', data_exfiltration: '#ec4899',
  normal_traffic: '#6b7280',
};

function ScoreHistoryChart({ history }: { history: AttackerProfile['score_history'] }) {
  if (!history || history.length < 2) {
    return <div className="text-[10px] text-gray-600 text-center py-4">Not enough data points</div>;
  }

  const sorted = [...history].sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());
  const maxScore = Math.max(...sorted.map((h) => h.score), 100);
  const minScore = Math.min(...sorted.map((h) => h.score), 0);
  const range = maxScore - minScore || 1;
  const width = 300;
  const height = 80;
  const points = sorted.map((h, i) => {
    const x = (i / (sorted.length - 1)) * width;
    const y = height - ((h.score - minScore) / range) * height;
    return `${x},${y}`;
  }).join(' ');

  return (
    <div>
      <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2">Reputation Score History</div>
      <svg viewBox={`0 0 ${width} ${height + 20}`} className="w-full h-auto">
        <defs>
          <linearGradient id="scoreGrad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.6" />
            <stop offset="100%" stopColor="#06b6d4" stopOpacity="0.6" />
          </linearGradient>
        </defs>
        <polyline fill="none" stroke="url(#scoreGrad)" strokeWidth="2" points={points} />
        <polygon fill="url(#scoreGrad)" fillOpacity="0.15" points={`0,${height} ${points} ${width},${height}`} />
      </svg>
      <div className="flex justify-between text-[8px] text-gray-600 mt-0.5">
        <span>{new Date(sorted[0].timestamp).toLocaleDateString()}</span>
        <span className="font-mono text-gray-400">{sorted[sorted.length - 1].score.toFixed(0)}</span>
        <span>{new Date(sorted[sorted.length - 1].timestamp).toLocaleDateString()}</span>
      </div>
    </div>
  );
}

function getLevelColor(level: string | undefined) {
  switch (level) {
    case 'critical': return 'text-red-400 bg-red-500/10 border-red-500/30';
    case 'malicious': return 'text-orange-400 bg-orange-500/10 border-orange-500/30';
    case 'suspicious': return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30';
    case 'neutral': return 'text-blue-400 bg-blue-500/10 border-blue-500/30';
    default: return 'text-gray-400 bg-white/5 border-white/10';
  }
}

function DetailPanel({ attacker, onClose, onNavigate }: { attacker: AttackerProfile; onClose: () => void; onNavigate?: Props['onNavigate'] }) {
  const [reputation, setReputation] = useState<ReputationEntry | null>(null);
  const [loadingRep, setLoadingRep] = useState(true);

  useEffect(() => {
    api.getTopReputation(50).then((list) => {
      const found = list.find((r) => r.ip === attacker.ip);
      if (found) setReputation(found);
      setLoadingRep(false);
    }).catch(() => setLoadingRep(false));
  }, [attacker.ip]);

  const scoreHistory = reputation?.score_history || attacker.score_history || [];
  const totalEvents = attacker.total_events || reputation?.total_events || 0;
  const daysActive = attacker.days_active !== undefined ? attacker.days_active : (reputation?.days_active || 0);

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -20 }}
      className="card"
    >
      {/* Header */}
      <div className="flex items-start justify-between mb-4">
        <div>
          <h3 className="text-lg font-semibold text-white flex items-center gap-2">
            <span className="font-mono">{attacker.ip}</span>
            <span className={`px-2 py-0.5 rounded text-[10px] font-medium border ${getLevelColor(attacker.reputation_level)}`}>
              {attacker.reputation_level || 'unknown'}
            </span>
          </h3>
          <div className="flex gap-3 mt-1 text-[10px] text-gray-500">
            <span>First seen: {new Date(attacker.first_seen).toLocaleDateString()}</span>
            {attacker.last_seen && <span>Last seen: {new Date(attacker.last_seen).toLocaleDateString()}</span>}
            <span>Active: {daysActive.toFixed(1)} days</span>
          </div>
        </div>
        <div className="flex gap-2">
          {onNavigate && (
            <button
              onClick={() => onNavigate('sessions', { ip: attacker.ip })}
              className="px-2.5 py-1 rounded-lg text-[10px] font-medium bg-blue-500/10 hover:bg-blue-500/20 text-blue-300 border border-blue-500/20 transition-all"
            >
              View Sessions
            </button>
          )}
          <button onClick={onClose} className="btn-ghost text-xs">✕</button>
        </div>
      </div>

      {/* Stats Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-2 mb-4">
        {[
          { label: 'Sessions', value: attacker.total_sessions },
          { label: 'Actions', value: attacker.total_actions },
          { label: 'Commands', value: attacker.total_commands },
          { label: 'Events', value: totalEvents },
          { label: 'Honeypots', value: attacker.unique_honeypots?.length || 0 },
          { label: 'Countries', value: attacker.countries?.length || 0 },
          { label: 'Rep Score', value: attacker.reputation_score?.toFixed(1) || '—', color: 'text-yellow-400' },
          { label: 'Confidence', value: `${(attacker.confidence * 100).toFixed(0)}%` },
        ].map((stat) => (
          <div key={stat.label} className="glass rounded-lg p-2 text-center border border-white/[0.04]">
            <div className="text-[9px] text-gray-600 uppercase tracking-wider">{stat.label}</div>
            <div className={`text-sm font-mono mt-0.5 ${stat.color || 'text-gray-200'}`}>{stat.value}</div>
          </div>
        ))}
      </div>

      {/* Flags + Tools */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mb-4">
        <div className="glass rounded-xl p-3 border border-white/5">
          <h4 className="text-[10px] text-gray-500 uppercase tracking-wider mb-2">Flags</h4>
          <div className="flex gap-1.5 flex-wrap">
            {attacker.is_tor && <span className="badge-purple text-[10px]">🕵️ Tor Exit Node</span>}
            {attacker.is_proxy && <span className="badge-yellow text-[10px]">🔀 Known Proxy</span>}
            {attacker.is_scanner && <span className="badge-orange text-[10px]">📡 Port Scanner</span>}
            {attacker.is_automated && <span className="badge-cyan text-[10px]">🤖 Automated Tool</span>}
            {attacker.is_human && <span className="badge-green text-[10px]">🧑 Human Operator</span>}
            {!attacker.is_tor && !attacker.is_proxy && !attacker.is_scanner && !attacker.is_automated && (
              <span className="text-[10px] text-gray-600">No flags detected</span>
            )}
          </div>
        </div>
        <div className="glass rounded-xl p-3 border border-white/5">
          <h4 className="text-[10px] text-gray-500 uppercase tracking-wider mb-2">Tools Detected ({attacker.tools_detected?.length || 0})</h4>
          <div className="flex gap-1.5 flex-wrap">
            {(attacker.tools_detected || []).length > 0 ? (
              attacker.tools_detected.map((t) => (
                <span key={t} className="glass-inset px-2 py-0.5 rounded text-[10px] text-cyan-300 font-mono">{t}</span>
              ))
            ) : (
              <span className="text-[10px] text-gray-600">No tools fingerprinted</span>
            )}
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mb-4">
        {/* Score History */}
        <div className="glass rounded-xl p-3 border border-white/5">
          {loadingRep ? (
            <div className="skeleton h-24 w-full rounded" />
          ) : (
            <ScoreHistoryChart history={scoreHistory} />
          )}
        </div>

        {/* Attack Type Distribution */}
        <div className="glass rounded-xl p-3 border border-white/5">
          <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2">Attacker Profile</div>
          <div className="grid grid-cols-2 gap-2 text-[10px]">
            <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
              <div className="text-gray-500">Attack Types</div>
              <div className="font-mono text-white text-sm">{attacker.unique_attack_types || 0}</div>
            </div>
            <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
              <div className="text-gray-500">Campaigns</div>
              <div className="font-mono text-purple-300 text-sm">{attacker.campaign_participation || 0}</div>
            </div>
            <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
              <div className="text-gray-500">Severity Mult</div>
              <div className="font-mono text-orange-300 text-sm">{attacker.severity_multiplier?.toFixed(2) || '1.00'}</div>
            </div>
            <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
              <div className="text-gray-500">Countries</div>
              <div className="font-mono text-gray-200 text-sm">{attacker.countries?.join(', ') || '—'}</div>
            </div>
          </div>
        </div>
      </div>

      {/* Technique Coverage + Honeypots */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div className="glass rounded-xl p-3 border border-white/5">
          <h4 className="text-[10px] text-gray-500 uppercase tracking-wider mb-2">Techniques ({attacker.techniques_used?.length || 0})</h4>
          <div className="flex gap-1 flex-wrap">
            {(attacker.techniques_used || []).length > 0 ? (
              attacker.techniques_used.map((t) => (
                <span key={t} className="px-1.5 py-0.5 rounded text-[9px] font-mono border text-orange-300 bg-orange-500/10 border-orange-500/20">
                  {t}
                </span>
              ))
            ) : (
              <span className="text-[10px] text-gray-600">No techniques mapped</span>
            )}
          </div>
        </div>
        <div className="glass rounded-xl p-3 border border-white/5">
          <h4 className="text-[10px] text-gray-500 uppercase tracking-wider mb-2">Honeypots Targeted ({attacker.unique_honeypots?.length || 0})</h4>
          <div className="flex gap-1.5 flex-wrap">
            {(attacker.unique_honeypots || []).length > 0 ? (
              attacker.unique_honeypots.map((h) => (
                <span key={h} className="glass-inset px-2 py-0.5 rounded text-[10px] text-gray-300 font-mono">{h}</span>
              ))
            ) : (
              <span className="text-[10px] text-gray-600">No honeypot data</span>
            )}
          </div>
        </div>
      </div>
    </motion.div>
  );
}

export default function AttackerProfileDossier({ onNavigate, initialIp }: Props) {
  const [attackers, setAttackers] = useState<AttackerProfile[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [selectedAttacker, setSelectedAttacker] = useState<AttackerProfile | null>(null);
  const [filterLevel, setFilterLevel] = useState<string>('');
  const [filterTor, setFilterTor] = useState<string>('');
  const [searchIp, setSearchIp] = useState(initialIp || '');
  const [sortBy, setSortBy] = useState<string>('reputation_score');

  const fetchAttackers = useCallback(async () => {
    setLoading(true);
    try {
      const params: Record<string, string> = {
        page: String(page), per_page: '20',
        sort_by: sortBy, sort_order: 'desc',
      };
      if (filterLevel) params.reputation_level = filterLevel;
      if (filterTor === 'true') params.is_tor = 'true';
      if (filterTor === 'scanner') params.is_scanner = 'true';
      if (filterTor === 'auto') params.is_automated = 'true';
      if (searchIp) params.ip = searchIp;
      const data = await api.getAttackers(params);
      setAttackers(data.attackers);
      setTotal(data.total);
    } catch (err) {
      console.error('Failed to fetch attackers:', err);
    }
    setLoading(false);
  }, [page, filterLevel, filterTor, searchIp, sortBy]);

  useEffect(() => { fetchAttackers(); }, [fetchAttackers]);

  const selectAttacker = async (ip: string) => {
    try {
      const detail = await api.getAttacker(ip);
      setSelectedAttacker(detail);
    } catch (err) {
      console.error('Failed to fetch attacker detail:', err);
    }
  };

  const totalPages = Math.ceil(total / 20);

  return (
    <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-4">
      {/* Filters */}
      <div className="card">
        <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
          <div className="flex items-center gap-2">
            <h2 className="text-lg font-semibold text-white">Attacker Dossiers</h2>
            <span className="text-[10px] text-gray-500 bg-white/[0.04] px-2 py-0.5 rounded-md font-mono">{total} profiles</span>
          </div>
          <div className="flex gap-2 flex-wrap">
            <input
              type="text" placeholder="Search IP..."
              value={searchIp}
              onChange={(e) => { setSearchIp(e.target.value); setPage(1); }}
              className="input w-28 text-xs"
            />
            <select value={filterLevel} onChange={(e) => { setFilterLevel(e.target.value); setPage(1); }} className="input w-22 text-xs">
              <option value="">All Levels</option>
              <option value="critical">Critical</option>
              <option value="malicious">Malicious</option>
              <option value="suspicious">Suspicious</option>
              <option value="neutral">Neutral</option>
            </select>
            <select value={filterTor} onChange={(e) => { setFilterTor(e.target.value); setPage(1); }} className="input w-18 text-xs">
              <option value="">All</option>
              <option value="true">Tor</option>
              <option value="scanner">Scanner</option>
              <option value="auto">Automated</option>
            </select>
            <select value={sortBy} onChange={(e) => { setSortBy(e.target.value); setPage(1); }} className="input w-28 text-xs">
              <option value="reputation_score">Score</option>
              <option value="total_sessions">Sessions</option>
              <option value="total_actions">Actions</option>
              <option value="last_seen">Recent</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="space-y-2">
            {[...Array(5)].map((_, i) => <div key={i} className="skeleton h-16 w-full rounded-xl" />)}
          </div>
        ) : attackers.length === 0 ? (
          <div className="text-center py-12 text-gray-500">
            <div className="text-4xl mb-3 opacity-50">👤</div>
            <p className="text-sm">No attacker profiles yet</p>
            <p className="text-[10px] text-gray-600 mt-1">Profiles are built as session data accumulates.</p>
          </div>
        ) : (
          <div className="overflow-x-auto custom-scrollbar">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-gray-600 border-b border-white/[0.06]">
                  <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold">IP / Tags</th>
                  <th className="text-right py-2.5 uppercase tracking-wider text-[9px] font-semibold">Sessions</th>
                  <th className="text-right py-2.5 uppercase tracking-wider text-[9px] font-semibold">Actions</th>
                  <th className="text-right py-2.5 uppercase tracking-wider text-[9px] font-semibold hidden md:table-cell">Score</th>
                  <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold hidden md:table-cell">Level</th>
                  <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold hidden lg:table-cell">Attack Types</th>
                  <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold hidden lg:table-cell">Tools</th>
                </tr>
              </thead>
              <tbody>
                {attackers.map((a, i) => (
                  <motion.tr
                    key={a.ip}
                    initial={{ opacity: 0, x: -10 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ delay: i * 0.02 }}
                    className="border-b border-white/[0.04] transition-colors cursor-pointer hover:bg-white/[0.02]"
                    onClick={() => selectAttacker(a.ip)}
                  >
                    <td className="py-2.5">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="font-mono text-xs text-gray-200">{a.ip}</span>
                        {a.is_tor && <span className="badge-purple text-[9px]">TOR</span>}
                        {a.is_scanner && <span className="badge-orange text-[9px]">SCAN</span>}
                        {a.is_automated && <span className="badge-cyan text-[9px]">AUTO</span>}
                        {a.is_human && <span className="badge-green text-[9px]">HUMAN</span>}
                      </div>
                    </td>
                    <td className="py-2.5 text-right font-mono text-xs text-gray-300">{a.total_sessions}</td>
                    <td className="py-2.5 text-right font-mono text-xs text-gray-300">{a.total_actions}</td>
                    <td className="py-2.5 text-right font-mono text-xs text-gray-300 hidden md:table-cell">
                      {a.reputation_score?.toFixed(1) || '—'}
                    </td>
                    <td className="py-2.5 hidden md:table-cell">
                      <span className={`px-1.5 py-0.5 rounded text-[9px] font-medium border ${getLevelColor(a.reputation_level)}`}>
                        {a.reputation_level || 'unknown'}
                      </span>
                    </td>
                    <td className="py-2.5 hidden lg:table-cell">
                      <span className="text-[10px] text-gray-500 font-mono">{a.unique_attack_types || 0} types</span>
                    </td>
                    <td className="py-2.5 hidden lg:table-cell">
                      <div className="flex gap-1 flex-wrap">
                        {(a.tools_detected || []).slice(0, 2).map((t) => (
                          <span key={t} className="glass-inset px-1.5 py-0.5 rounded text-[9px] text-cyan-400">{t}</span>
                        ))}
                        {(a.tools_detected || []).length > 2 && (
                          <span className="text-[9px] text-gray-600">+{a.tools_detected.length - 2}</span>
                        )}
                      </div>
                    </td>
                  </motion.tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {totalPages > 1 && (
          <div className="flex items-center justify-center gap-2 mt-4">
            <button onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page <= 1} className="btn-ghost text-xs disabled:opacity-30">← Prev</button>
            <span className="text-[10px] text-gray-500">Page {page} of {totalPages}</span>
            <button onClick={() => setPage((p) => Math.min(totalPages, p + 1))} disabled={page >= totalPages} className="btn-ghost text-xs disabled:opacity-30">Next →</button>
          </div>
        )}
      </div>

      {/* Detail Panel */}
      <AnimatePresence>
        {selectedAttacker && (
          <DetailPanel
            attacker={selectedAttacker}
            onClose={() => setSelectedAttacker(null)}
            onNavigate={onNavigate}
          />
        )}
      </AnimatePresence>
    </motion.div>
  );
}
