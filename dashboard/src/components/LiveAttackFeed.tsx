import React, { useEffect, useRef, useState, useMemo } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import type { AttackEvent, WSMessage } from '../types';

interface Props {
  events: AttackEvent[];
  wsEvents: WSMessage[];
}

const severityConfig: Record<string, { color: string; border: string; dot: string; glow: string }> = {
  critical: { color: 'from-red-500/10 to-red-600/5', border: 'border-red-500/25', dot: 'bg-red-500', glow: 'rgba(255,0,60,0.3)' },
  high: { color: 'from-orange-500/10 to-orange-600/5', border: 'border-orange-500/25', dot: 'bg-orange-500', glow: 'rgba(255,160,0,0.3)' },
  medium: { color: 'from-yellow-500/10 to-yellow-600/5', border: 'border-yellow-500/25', dot: 'bg-yellow-500', glow: 'rgba(255,230,0,0.3)' },
  low: { color: 'from-blue-500/10 to-blue-600/5', border: 'border-blue-500/25', dot: 'bg-blue-500', glow: 'rgba(0,136,255,0.3)' },
  info: { color: 'from-gray-500/10 to-gray-600/5', border: 'border-gray-500/15', dot: 'bg-gray-500', glow: 'rgba(100,100,120,0.2)' },
};

export default function LiveAttackFeed({ events, wsEvents }: Props) {
  const feedRef = useRef<HTMLDivElement>(null);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string | null>(null);
  const [honeypotFilter, setHoneypotFilter] = useState<string | null>(null);
  const [autoScroll, setAutoScroll] = useState(true);
  const [compact, setCompact] = useState(false);
  const [detailMode, setDetailMode] = useState(false);

  useEffect(() => {
    if (autoScroll && feedRef.current) feedRef.current.scrollTop = 0;
  }, [wsEvents, autoScroll]);

  const allEvents = useMemo(() => {
    const combined = [
      ...wsEvents.filter((m) => m.type === 'attack').map((m) => m.data as unknown as AttackEvent),
      ...events,
    ].slice(0, 200);

    return combined.filter((e) => {
      if (search && !e.src_ip?.toLowerCase().includes(search.toLowerCase()) && !e.raw?.toLowerCase().includes(search.toLowerCase())) return false;
      if (severityFilter && e.severity !== severityFilter) return false;
      if (honeypotFilter && e.honeypot !== honeypotFilter) return false;
      return true;
    });
  }, [events, wsEvents, search, severityFilter, honeypotFilter]);

  const honeypotTypes = useMemo(() => [...new Set(events.map((e) => e.honeypot))], [events]);
  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    allEvents.forEach((e) => { counts[e.severity || 'info'] = (counts[e.severity || 'info'] || 0) + 1; });
    return counts;
  }, [allEvents]);

  return (
    <div className="card-neon">
      {/* Header */}
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-bold gradient-text-neon font-cyber tracking-wider">
            LIVE_ATTACK_FEED
          </h2>
          <motion.div
            animate={{ opacity: [1, 0.3, 1] }}
            transition={{ duration: 1.5, repeat: Infinity }}
            className="flex items-center gap-1.5 text-[10px] font-mono tracking-wider text-red-400 bg-red-500/10 px-2 py-0.5 rounded-full border border-red-500/20"
            style={{ textShadow: '0 0 8px rgba(255,0,60,0.4)' }}
          >
            <span className="live-dot" />
            LIVE
          </motion.div>
          <span className="text-[10px] text-cyan-400/50 bg-[rgba(0,245,255,0.05)] px-2 py-0.5 rounded-md font-mono border border-[rgba(0,245,255,0.08)]">
            [{allEvents.length} EVENTS]
          </span>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setDetailMode(!detailMode)}
            className={`btn-icon text-[10px] font-mono ${detailMode ? 'text-cyan-400 bg-[rgba(0,245,255,0.08)] border border-cyan-400/20' : ''}`}
            title="Toggle detail view"
          >
            📋
          </button>
          <button
            onClick={() => setCompact(!compact)}
            className={`btn-icon text-xs font-mono ${compact ? 'text-cyan-400 bg-[rgba(0,245,255,0.08)] border border-cyan-400/20' : ''}`}
          >
            {compact ? '⊞' : '⊟'}
          </button>
          <button
            onClick={() => setAutoScroll(!autoScroll)}
            className={`btn-icon text-xs font-mono ${autoScroll ? 'text-cyan-400 bg-[rgba(0,245,255,0.08)] border border-cyan-400/20' : ''}`}
          >
            {autoScroll ? '↓' : '⏸'}
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2 mb-4">
        <div className="relative flex-1 min-w-[200px]">
          <span className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500 text-xs">🔍</span>
          <input
            type="text"
            placeholder="Filter IP or data..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="input-search text-xs font-mono"
          />
        </div>
        <select
          value={severityFilter || ''}
          onChange={(e) => setSeverityFilter(e.target.value || null)}
          className="input text-xs w-auto font-mono"
        >
          <option value="">[ALL_SEV]</option>
          <option value="critical">CRITICAL</option>
          <option value="high">HIGH</option>
          <option value="medium">MEDIUM</option>
          <option value="low">LOW</option>
          <option value="info">INFO</option>
        </select>
        <select
          value={honeypotFilter || ''}
          onChange={(e) => setHoneypotFilter(e.target.value || null)}
          className="input text-xs w-auto font-mono"
        >
          <option value="">[ALL_HONEY]</option>
          {honeypotTypes.map((h) => (
            <option key={h} value={h}>{h.toUpperCase()}</option>
          ))}
        </select>
      </div>

      {/* Severity summary bar */}
      <div className="flex gap-1 mb-4 h-1 rounded-full overflow-hidden bg-[rgba(0,245,255,0.03)]">
        {['critical', 'high', 'medium', 'low', 'info'].map((sev) => {
          const count = severityCounts[sev] || 0;
          const total = allEvents.length || 1;
          const pct = (count / total) * 100;
          if (pct === 0) return null;
          const colors: Record<string, string> = {
            critical: 'bg-red-500', high: 'bg-orange-500', medium: 'bg-yellow-500',
            low: 'bg-blue-500', info: 'bg-gray-500',
          };
          return (
            <motion.div
              key={sev}
              initial={{ width: 0 }}
              animate={{ width: `${pct}%` }}
              transition={{ duration: 0.5, ease: 'easeOut' }}
              className={`${colors[sev]} rounded-full`}
              style={{ boxShadow: sev === 'critical' ? '0 0 8px rgba(255,0,60,0.4)' : undefined }}
              title={`${sev}: ${count}`}
            />
          );
        })}
      </div>

      {/* Feed */}
      <div
        ref={feedRef}
        className="overflow-y-auto custom-scrollbar"
        style={{ maxHeight: compact ? 300 : 600 }}
        onScroll={(e) => {
          const el = e.currentTarget;
          setAutoScroll(el.scrollTop < 50);
        }}
      >
        <AnimatePresence initial={false}>
          {allEvents.length === 0 ? (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="flex flex-col items-center justify-center py-16 text-gray-500"
            >
              <motion.div
                animate={{ y: [0, -8, 0] }}
                transition={{ duration: 3, repeat: Infinity }}
                className="text-5xl mb-4 opacity-30"
              >
                {search || severityFilter || honeypotFilter ? '🔍' : '⚡'}
              </motion.div>
              <p className="text-sm font-mono tracking-wider text-gray-600">
                {search || severityFilter || honeypotFilter
                  ? 'NO_EVENTS_MATCH_FILTERS'
                  : 'NO_EVENTS_YET'}
              </p>
              {(search || severityFilter || honeypotFilter) && (
                <button
                  onClick={() => { setSearch(''); setSeverityFilter(null); setHoneypotFilter(null); }}
                  className="btn-ghost text-xs mt-2 font-mono"
                >
                  [CLR_FILTERS]
                </button>
              )}
            </motion.div>
          ) : (
            <div className="space-y-1.5">
              {allEvents.map((e, i) => {
                const cfg = severityConfig[e.severity || 'info'] || severityConfig.info;
                return (
                  <motion.div
                    key={e.id || i}
                    initial={{ opacity: 0, x: -20, height: 0 }}
                    animate={{ opacity: 1, x: 0, height: 'auto' }}
                    exit={{ opacity: 0, x: 20, height: 0 }}
                    transition={{ delay: Math.min(i * 0.015, 0.3), duration: 0.25 }}
                    whileHover={{ scale: 1.005, x: 3 }}
                    className={`bg-gradient-to-r ${cfg.color} border ${cfg.border} rounded-xl p-3 backdrop-blur-sm transition-all duration-200`}
                    style={{ boxShadow: `0 0 10px ${cfg.glow}, 0 0 20px ${cfg.glow}` }}
                  >
                    <div className="flex items-center justify-between mb-1.5">
                      <div className="flex items-center gap-2.5">
                        <span className={`w-2 h-2 rounded-full ${cfg.dot}`}
                          style={{ boxShadow: `0 0 6px ${cfg.glow}` }}
                        />
                        <span className="font-mono text-xs font-semibold text-gray-100">{e.src_ip}</span>
                        {e.is_tor && (
                          <span className="text-purple-400 text-[10px] bg-purple-500/10 px-1 py-0.5 rounded font-mono border border-purple-500/20">TOR</span>
                        )}
                        {e.is_scanner && (
                          <span className="text-orange-400 text-[10px] bg-orange-500/10 px-1 py-0.5 rounded font-mono border border-orange-500/20">SCAN</span>
                        )}
                        {e.is_proxy && (
                          <span className="text-yellow-400 text-[10px] bg-yellow-500/10 px-1 py-0.5 rounded font-mono border border-yellow-500/20">PROXY</span>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        {e.confidence !== undefined && (
                          <span className={`text-[9px] font-mono ${
                            e.confidence >= 0.7 ? 'text-green-400' : e.confidence >= 0.4 ? 'text-yellow-400' : 'text-gray-500'
                          }`}>
                            {e.confidence >= 0.7 ? '█'.repeat(Math.round(e.confidence * 5)) : '░'.repeat(Math.round((1 - e.confidence) * 5))}
                            {' '}{(e.confidence * 100).toFixed(0)}%
                          </span>
                        )}
                        <span className={`badge-${e.severity || 'info'}`}>{e.severity || 'info'}</span>
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-1.5 text-[10px]">
                      <span className="glass-inset px-1.5 py-0.5 text-gray-400 font-mono border-[rgba(0,245,255,0.06)]">{e.honeypot}</span>
                      <span className="glass-inset px-1.5 py-0.5 text-gray-400 font-mono border-[rgba(0,245,255,0.06)]">{e.event_type}</span>
                      {e.attack_type && (
                        <span className="px-1.5 py-0.5 rounded font-mono text-cyan-300 bg-cyan-500/10 border border-cyan-500/20">{e.attack_type}</span>
                      )}
                      {e.mitre_technique_id && (
                        <span className="text-purple-300 bg-purple-500/10 px-1.5 py-0.5 rounded font-mono border border-purple-500/20">{e.mitre_technique_id}</span>
                      )}
                      {e.campaign_id && (
                        <span className="text-pink-300 bg-pink-500/10 px-1.5 py-0.5 rounded text-[9px] font-mono border border-pink-500/20">CAMPAIGN</span>
                      )}
                    </div>
                    {detailMode && (
                      <motion.div
                        initial={{ height: 0, opacity: 0 }}
                        animate={{ height: 'auto', opacity: 1 }}
                        className="mt-2 pt-2 border-t border-[rgba(0,245,255,0.04)] overflow-hidden"
                      >
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[10px]">
                          {e.is_anomaly !== undefined && (
                            <div className="glass-inset rounded-lg p-1.5 border-[rgba(0,245,255,0.06)]">
                              <span className="text-gray-600 font-mono text-[8px] tracking-wider">AI_CLASS</span>
                              <div className={`font-mono ${e.is_anomaly ? 'text-red-300' : 'text-green-300'}`}>
                                {e.is_anomaly ? 'ANOMALOUS' : 'NORMAL'}
                              </div>
                            </div>
                          )}
                          {e.anomaly_score !== undefined && (
                            <div className="glass-inset rounded-lg p-1.5 border-[rgba(0,245,255,0.06)]">
                              <span className="text-gray-600 font-mono text-[8px] tracking-wider">RISK_SCORE</span>
                              <div className="font-mono text-cyan-300">{e.anomaly_score.toFixed(2)}</div>
                            </div>
                          )}
                          {e.mitre_technique_name && (
                            <div className="glass-inset rounded-lg p-1.5 col-span-2 border-[rgba(0,245,255,0.06)]">
                              <span className="text-gray-600 font-mono text-[8px] tracking-wider">MITRE</span>
                              <div className="font-mono text-purple-300 truncate">{e.mitre_technique_name}</div>
                            </div>
                          )}
                          {e.mitre_tactic && (
                            <div className="glass-inset rounded-lg p-1.5 col-span-2 border-[rgba(0,245,255,0.06)]">
                              <span className="text-gray-600 font-mono text-[8px] tracking-wider">TACTIC</span>
                              <div className="font-mono text-gray-300 capitalize truncate">{e.mitre_tactic.replace(/_/g, ' ')}</div>
                            </div>
                          )}
                        </div>
                      </motion.div>
                    )}
                    {e.raw && (
                      <div className="mt-1.5 text-gray-600 truncate text-[11px] font-mono border-t border-[rgba(0,245,255,0.04)] pt-1.5">
                        {e.raw}
                      </div>
                    )}
                    <div className="flex items-center justify-between mt-1.5">
                      {e.country && (
                        <div className="text-[9px] font-mono text-gray-600">
                          [{e.country}{e.city ? `, ${e.city}` : ''}]
                        </div>
                      )}
                      <div className="text-[9px] font-mono text-gray-700">
                        {new Date(e.timestamp).toLocaleTimeString()}
                      </div>
                    </div>
                  </motion.div>
                );
              })}
            </div>
          )}
        </AnimatePresence>
      </div>
    </div>
  );
}
