import React, { useState, useEffect, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { api } from '../api/client';
import { useToast } from './Toast';
import type { AttackerProfile } from '../types';

interface Props {
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
}

export default function AttackerProfileDossier({ onNavigate }: Props) {
  const [attackers, setAttackers] = useState<AttackerProfile[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [selectedAttacker, setSelectedAttacker] = useState<AttackerProfile | null>(null);
  const [filterLevel, setFilterLevel] = useState<string>('');
  const [filterTor, setFilterTor] = useState<string>('');
  const [searchIp, setSearchIp] = useState('');
  const [blocking, setBlocking] = useState(false);
  const { addToast } = useToast();

  const fetchAttackers = useCallback(async () => {
    setLoading(true);
    try {
      const params: Record<string, string> = { page: String(page), per_page: '20', sort_by: 'reputation_score', sort_order: 'desc' };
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
  }, [page, filterLevel, filterTor, searchIp]);

  useEffect(() => { fetchAttackers(); }, [fetchAttackers]);

  const selectAttacker = async (ip: string) => {
    try {
      const detail = await api.getAttacker(ip);
      setSelectedAttacker(detail);
    } catch (err) {
      console.error('Failed to fetch attacker detail:', err);
    }
  };

  const handleBlock = async (ip: string) => {
    setBlocking(true);
    try {
      await api.blockIP(ip, 'Blocked from attacker dossier', 1.0, 'manual');
      addToast({ type: 'success', title: 'IP Blocked', message: `${ip} has been blocked.` });
    } catch (err) {
      addToast({ type: 'error', title: 'Block Failed', message: String(err) });
    }
    setBlocking(false);
  };

  const getLevelColor = (level: string | undefined) => {
    switch (level) {
      case 'critical': return 'text-red-400 bg-red-500/10 border-red-500/30';
      case 'malicious': return 'text-orange-400 bg-orange-500/10 border-orange-500/30';
      case 'suspicious': return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30';
      case 'neutral': return 'text-blue-400 bg-blue-500/10 border-blue-500/30';
      default: return 'text-gray-400 bg-white/5 border-white/10';
    }
  };

  const totalPages = Math.ceil(total / 20);

  return (
    <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-4">
      {/* Filters */}
      <div className="card">
        <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
          <h2 className="text-lg font-semibold text-white">
            Attacker Dossiers
            <span className="text-[10px] text-gray-500 ml-2 font-normal">{total} profiles</span>
          </h2>
          <div className="flex gap-2 flex-wrap">
            <input
              type="text"
              placeholder="Search IP..."
              value={searchIp}
              onChange={(e) => { setSearchIp(e.target.value); setPage(1); }}
              className="input w-32 text-xs"
            />
            <select
              value={filterLevel}
              onChange={(e) => { setFilterLevel(e.target.value); setPage(1); }}
              className="input w-24 text-xs"
            >
              <option value="">All Levels</option>
              <option value="critical">Critical</option>
              <option value="malicious">Malicious</option>
              <option value="suspicious">Suspicious</option>
              <option value="neutral">Neutral</option>
            </select>
            <select
              value={filterTor}
              onChange={(e) => { setFilterTor(e.target.value); setPage(1); }}
              className="input w-20 text-xs"
            >
              <option value="">All</option>
              <option value="true">Tor</option>
              <option value="scanner">Scanner</option>
              <option value="auto">Automated</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="space-y-2">
            {[...Array(5)].map((_, i) => (
              <div key={i} className="skeleton h-20 w-full rounded-xl" />
            ))}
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
                  <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold hidden lg:table-cell">Tools</th>
                  <th className="text-right py-2.5 uppercase tracking-wider text-[9px] font-semibold">Actions</th>
                </tr>
              </thead>
              <tbody>
                {attackers.map((a, i) => (
                  <motion.tr
                    key={a.ip}
                    initial={{ opacity: 0, x: -10 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ delay: i * 0.02 }}
                    className="border-b border-white/[0.04] transition-colors cursor-pointer"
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
                      <div className="flex gap-1 flex-wrap">
                        {(a.tools_detected || []).slice(0, 3).map((t) => (
                          <span key={t} className="glass-inset px-1.5 py-0.5 rounded text-[9px] text-cyan-400">{t}</span>
                        ))}
                      </div>
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        onClick={(e) => { e.stopPropagation(); handleBlock(a.ip); }}
                        disabled={blocking}
                        className="px-2 py-1 rounded-lg text-[10px] font-medium bg-red-500/10 hover:bg-red-500/20 text-red-300 border border-red-500/20 transition-all disabled:opacity-50"
                      >
                        {blocking ? '...' : 'Block'}
                      </button>
                    </td>
                  </motion.tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {totalPages > 1 && (
          <div className="flex items-center justify-center gap-2 mt-4">
            <button
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page <= 1}
              className="btn-ghost text-xs disabled:opacity-30"
            >
              ← Prev
            </button>
            <span className="text-[10px] text-gray-500">
              Page {page} of {totalPages}
            </span>
            <button
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={page >= totalPages}
              className="btn-ghost text-xs disabled:opacity-30"
            >
              Next →
            </button>
          </div>
        )}
      </div>

      {/* Attacker Detail Panel */}
      <AnimatePresence>
        {selectedAttacker && (
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -20 }}
            className="card"
          >
            <div className="flex items-start justify-between mb-4">
              <div>
                <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                  <span className="font-mono">{selectedAttacker.ip}</span>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-medium border ${getLevelColor(selectedAttacker.reputation_level)}`}>
                    {selectedAttacker.reputation_level || 'unknown'}
                  </span>
                </h3>
                <div className="flex gap-3 mt-1 text-[10px] text-gray-500">
                  <span>First seen: {new Date(selectedAttacker.first_seen).toLocaleDateString()}</span>
                  {selectedAttacker.last_seen && (
                    <span>Last seen: {new Date(selectedAttacker.last_seen).toLocaleDateString()}</span>
                  )}
                </div>
              </div>
              <div className="flex gap-2">
                {onNavigate && (
                  <button
                    onClick={() => onNavigate('sessions', { ip: selectedAttacker.ip })}
                    className="px-2.5 py-1 rounded-lg text-[10px] font-medium bg-blue-500/10 hover:bg-blue-500/20 text-blue-300 border border-blue-500/20 transition-all"
                  >
                    View Sessions
                  </button>
                )}
                <button
                  onClick={() => setSelectedAttacker(null)}
                  className="btn-ghost text-xs"
                >
                  ✕
                </button>
              </div>
            </div>

            {/* Stats Grid */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2 mb-4">
              {[
                { label: 'Sessions', value: selectedAttacker.total_sessions },
                { label: 'Total Actions', value: selectedAttacker.total_actions },
                { label: 'Commands', value: selectedAttacker.total_commands },
                { label: 'Honeypots', value: selectedAttacker.unique_honeypots?.length || 0 },
                { label: 'Countries', value: selectedAttacker.countries?.join(', ') || '—' },
                { label: 'Reputation Score', value: selectedAttacker.reputation_score?.toFixed(1) || '—' },
                { label: 'Confidence', value: `${(selectedAttacker.confidence * 100).toFixed(0)}%` },
                { label: 'Techniques', value: selectedAttacker.techniques_used?.length || 0 },
              ].map((stat) => (
                <div key={stat.label} className="glass rounded-lg p-2 text-center">
                  <div className="text-[9px] text-gray-600 uppercase tracking-wider">{stat.label}</div>
                  <div className="text-xs font-mono text-gray-200 mt-0.5">{stat.value}</div>
                </div>
              ))}
            </div>

            {/* Tags & Indicators */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="glass rounded-xl p-3 border border-white/5">
                <h4 className="text-[10px] text-gray-500 uppercase tracking-wider mb-2">Flags</h4>
                <div className="flex gap-1.5 flex-wrap">
                  {selectedAttacker.is_tor && <span className="badge-purple text-[10px]">🕵️ Tor Exit Node</span>}
                  {selectedAttacker.is_proxy && <span className="badge-yellow text-[10px]">🔀 Known Proxy</span>}
                  {selectedAttacker.is_scanner && <span className="badge-orange text-[10px]">📡 Port Scanner</span>}
                  {selectedAttacker.is_automated && <span className="badge-cyan text-[10px]">🤖 Automated Tool</span>}
                  {selectedAttacker.is_human && <span className="badge-green text-[10px]">🧑 Human Operator</span>}
                  {!selectedAttacker.is_tor && !selectedAttacker.is_proxy && !selectedAttacker.is_scanner && !selectedAttacker.is_automated && (
                    <span className="text-[10px] text-gray-600">No flags detected</span>
                  )}
                </div>
              </div>
              <div className="glass rounded-xl p-3 border border-white/5">
                <h4 className="text-[10px] text-gray-500 uppercase tracking-wider mb-2">Tools Detected</h4>
                <div className="flex gap-1.5 flex-wrap">
                  {(selectedAttacker.tools_detected || []).length > 0 ? (
                    selectedAttacker.tools_detected.map((t) => (
                      <span key={t} className="glass-inset px-2 py-0.5 rounded text-[10px] text-cyan-300 font-mono">{t}</span>
                    ))
                  ) : (
                    <span className="text-[10px] text-gray-600">No tools fingerprinted</span>
                  )}
                </div>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </motion.div>
  );
}
