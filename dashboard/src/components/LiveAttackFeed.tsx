import React, { useEffect, useRef, useState, useMemo } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import type { AttackEvent, WSMessage } from '../types';

interface Props {
  events: AttackEvent[];
  wsEvents: WSMessage[];
}

const severityConfig: Record<string, { color: string; border: string; dot: string }> = {
  critical: { color: 'from-red-500/15 to-red-600/5', border: 'border-red-500/25', dot: 'bg-red-500' },
  high: { color: 'from-orange-500/15 to-orange-600/5', border: 'border-orange-500/25', dot: 'bg-orange-500' },
  medium: { color: 'from-yellow-500/15 to-yellow-600/5', border: 'border-yellow-500/25', dot: 'bg-yellow-500' },
  low: { color: 'from-blue-500/15 to-blue-600/5', border: 'border-blue-500/25', dot: 'bg-blue-500' },
  info: { color: 'from-gray-500/10 to-gray-600/5', border: 'border-gray-500/15', dot: 'bg-gray-500' },
};

export default function LiveAttackFeed({ events, wsEvents }: Props) {
  const feedRef = useRef<HTMLDivElement>(null);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string | null>(null);
  const [honeypotFilter, setHoneypotFilter] = useState<string | null>(null);
  const [autoScroll, setAutoScroll] = useState(true);
  const [compact, setCompact] = useState(false);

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
    <div className="card">
      {/* Header */}
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-semibold text-white">Live Attack Feed</h2>
          <motion.div
            animate={{ opacity: [1, 0.4, 1] }}
            transition={{ duration: 2, repeat: Infinity }}
            className="flex items-center gap-1.5 text-[10px] text-red-400 bg-red-500/10 px-2 py-0.5 rounded-full border border-red-500/20"
          >
            <span className="live-dot" />
            LIVE
          </motion.div>
          <span className="text-[10px] text-gray-500 bg-white/[0.04] px-2 py-0.5 rounded-md">
            {allEvents.length} events
          </span>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setCompact(!compact)}
            className={`btn-icon text-xs ${compact ? 'text-blue-400 bg-blue-500/10' : ''}`}
          >
            {compact ? '⊞' : '⊟'}
          </button>
          <button
            onClick={() => setAutoScroll(!autoScroll)}
            className={`btn-icon text-xs ${autoScroll ? 'text-blue-400 bg-blue-500/10' : ''}`}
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
            placeholder="Search IP or raw data..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="input-search text-xs"
          />
        </div>
        <select
          value={severityFilter || ''}
          onChange={(e) => setSeverityFilter(e.target.value || null)}
          className="input text-xs w-auto"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <select
          value={honeypotFilter || ''}
          onChange={(e) => setHoneypotFilter(e.target.value || null)}
          className="input text-xs w-auto"
        >
          <option value="">All Honeypots</option>
          {honeypotTypes.map((h) => (
            <option key={h} value={h}>{h}</option>
          ))}
        </select>
      </div>

      {/* Severity summary bar */}
      <div className="flex gap-1 mb-4 h-1.5 rounded-full overflow-hidden">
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
                className="text-5xl mb-4 opacity-50"
              >
                {search || severityFilter || honeypotFilter ? '🔍' : '⚡'}
              </motion.div>
              <p className="text-sm">
                {search || severityFilter || honeypotFilter
                  ? 'No events match your filters'
                  : 'No events yet. Run seed_attacks.py to populate data.'}
              </p>
              {(search || severityFilter || honeypotFilter) && (
                <button
                  onClick={() => { setSearch(''); setSeverityFilter(null); setHoneypotFilter(null); }}
                  className="btn-ghost text-xs mt-2"
                >
                  Clear filters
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
                    transition={{ delay: Math.min(i * 0.02, 0.3), duration: 0.25 }}
                    whileHover={{ scale: 1.005, x: 3 }}
                    className={`bg-gradient-to-r ${cfg.color} border ${cfg.border} rounded-xl p-3 backdrop-blur-sm transition-shadow hover:shadow-lg`}
                  >
                    <div className="flex items-center justify-between mb-1.5">
                      <div className="flex items-center gap-2.5">
                        <span className={`w-2 h-2 rounded-full ${cfg.dot} shadow-lg`} />
                        <span className="font-mono text-xs font-semibold text-gray-100">{e.src_ip}</span>
                        {e.is_tor && (
                          <span className="text-purple-400 text-[10px] bg-purple-500/10 px-1 py-0.5 rounded" title="Tor Exit Node">TOR</span>
                        )}
                        {e.is_scanner && (
                          <span className="text-orange-400 text-[10px] bg-orange-500/10 px-1 py-0.5 rounded" title="Scanner">SCAN</span>
                        )}
                      </div>
                      <span className={`badge-${e.severity || 'info'}`}>{e.severity || 'info'}</span>
                    </div>
                    <div className="flex flex-wrap gap-1.5 text-[10px]">
                      <span className="glass-inset px-1.5 py-0.5 text-gray-400">{e.honeypot}</span>
                      <span className="glass-inset px-1.5 py-0.5 text-gray-400">{e.event_type}</span>
                      {e.attack_type && (
                        <span className="glass-inset px-1.5 py-0.5 text-blue-300 border-blue-500/20 bg-blue-500/10">{e.attack_type}</span>
                      )}
                    </div>
                    {e.raw && (
                      <div className="mt-1.5 text-gray-600 truncate text-[11px] font-mono border-t border-white/[0.04] pt-1.5">
                        {e.raw}
                      </div>
                    )}
                    <div className="flex items-center justify-between mt-1.5">
                      {e.country && (
                        <div className="text-[9px] text-gray-600">
                          {e.country}{e.city ? `, ${e.city}` : ''}
                        </div>
                      )}
                      <div className="text-[9px] text-gray-700">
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
