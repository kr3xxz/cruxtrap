import React, { useRef, useState, useMemo, useCallback, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import type { AttackEvent, WSMessage } from '../types';

interface Props {
  events: AttackEvent[];
  wsEvents: WSMessage[];
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
  honeypotOptions?: string[];
}

const severityConfig: Record<string, { color: string; border: string; dot: string; glow: string }> = {
  critical: { color: 'from-red-500/10 to-red-600/5', border: 'border-red-500/25', dot: 'bg-red-500', glow: 'rgba(239,68,68,0.25)' },
  high: { color: 'from-orange-500/10 to-orange-600/5', border: 'border-orange-500/25', dot: 'bg-orange-500', glow: 'rgba(249,115,22,0.2)' },
  medium: { color: 'from-yellow-500/10 to-yellow-600/5', border: 'border-yellow-500/25', dot: 'bg-yellow-500', glow: 'rgba(234,179,8,0.15)' },
  low: { color: 'from-blue-500/10 to-blue-600/5', border: 'border-blue-500/25', dot: 'bg-blue-500', glow: 'rgba(59,130,246,0.15)' },
  info: { color: 'from-gray-500/10 to-gray-600/5', border: 'border-gray-500/15', dot: 'bg-gray-500', glow: 'rgba(100,100,120,0.1)' },
};

const attackTypeColors: Record<string, string> = {
  brute_force: 'text-red-300 bg-red-500/10 border-red-500/20',
  sql_injection: 'text-yellow-300 bg-yellow-500/10 border-yellow-500/20',
  port_scan: 'text-blue-300 bg-blue-500/10 border-blue-500/20',
  credential_stuffing: 'text-purple-300 bg-purple-500/10 border-purple-500/20',
  vulnerability_scan: 'text-cyan-300 bg-cyan-500/10 border-cyan-500/20',
  botnet_beacon: 'text-green-300 bg-green-500/10 border-green-500/20',
  directory_traversal: 'text-orange-300 bg-orange-500/10 border-orange-500/20',
  ransomware_probe: 'text-pink-300 bg-pink-500/10 border-pink-500/20',
  data_exfiltration: 'text-rose-300 bg-rose-500/10 border-rose-500/20',
  normal_traffic: 'text-gray-400 bg-gray-500/10 border-gray-500/20',
};

const HONEYPOT_LABELS: Record<string, string> = {
  ssh: 'SSH', http: 'HTTP', ftp: 'FTP',
};

const HONEYPOT_COLORS: Record<string, string> = {
  ssh: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/20',
  http: 'bg-blue-500/10 text-blue-300 border-blue-500/20',
  ftp: 'bg-orange-500/10 text-orange-300 border-orange-500/20',
};

function isInternalIP(ip: string): boolean {
  return ip === '127.0.0.1' || ip === '0.0.0.0' || ip.startsWith('172.') || ip.startsWith('10.') || ip.startsWith('192.168.');
}

function getTimeAgo(ts: string): string {
  const diff = Date.now() - new Date(ts).getTime();
  if (diff < 2000) return 'now';
  if (diff < 60000) return `${Math.floor(diff / 1000)}s`;
  if (diff < 3600000) return `${Math.floor(diff / 60000)}m`;
  return `${Math.floor(diff / 3600000)}h`;
}

export default function LiveAttackFeed({ events, wsEvents, onNavigate, honeypotOptions }: Props) {
  const feedRef = useRef<HTMLDivElement>(null);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string | null>(null);
  const [honeypotFilter, setHoneypotFilter] = useState<string | null>(null);
  const [attackTypeFilter, setAttackTypeFilter] = useState<string | null>(null);
  const [autoScroll, setAutoScroll] = useState(true);
  const [compact, setCompact] = useState(false);
  const [detailMode, setDetailMode] = useState(false);
  const [highlightIP, setHighlightIP] = useState('');
  const [sortBy, setSortBy] = useState<string>('time');
  const [selectedEvents, setSelectedEvents] = useState<Set<string>>(new Set());
  const [acknowledged, setAcknowledged] = useState<Set<string>>(new Set());
  const [now, setNow] = useState(Date.now());

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  const wsEventIds = useMemo(() => {
    const s = new Set<string>();
    for (const m of wsEvents) {
      if (m.type === 'attack' && (m.data as any)?.id) s.add((m.data as any).id);
    }
    return s;
  }, [wsEvents]);

  useEffect(() => {
    if (autoScroll && feedRef.current) feedRef.current.scrollTop = 0;
  }, [wsEvents, autoScroll]);

  const allEvents = useMemo(() => {
    const seen = new Set<string>();
    const combined: AttackEvent[] = [];
    const push = (e: AttackEvent) => {
      if (e.id && seen.has(e.id)) return;
      if (e.id) seen.add(e.id);
      combined.push(e);
    };
    for (const m of wsEvents) {
      if (m.type === 'attack') {
        const data = m.data as unknown as AttackEvent;
        if (data) push(data);
      }
    }
    for (const e of events) {
      if (e) push(e);
    }
    return combined.slice(0, 200).filter((e) => {
      if (search && !e.src_ip?.toLowerCase().includes(search.toLowerCase()) && !e.raw?.toLowerCase().includes(search.toLowerCase()) && !e.attack_type?.toLowerCase().includes(search.toLowerCase())) return false;
      if (severityFilter && e.severity !== severityFilter) return false;
      if (honeypotFilter && e.honeypot !== honeypotFilter) return false;
      if (attackTypeFilter && e.attack_type !== attackTypeFilter) return false;
      return true;
    });
  }, [events, wsEvents, search, severityFilter, honeypotFilter, attackTypeFilter]);

  const sortedEvents = useMemo(() => {
    const sorted = [...allEvents];
    if (sortBy === 'severity') {
      const order: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      sorted.sort((a, b) => (order[a.severity || 'info'] ?? 4) - (order[b.severity || 'info'] ?? 4));
    } else if (sortBy === 'ip') {
      sorted.sort((a, b) => (a.src_ip || '').localeCompare(b.src_ip || ''));
    } else if (sortBy === 'honeypot') {
      sorted.sort((a, b) => (a.honeypot || '').localeCompare(b.honeypot || ''));
    }
    return sorted;
  }, [allEvents, sortBy]);

  const isHighlighted = useCallback((ip: string) => {
    if (!highlightIP) return false;
    return ip.includes(highlightIP) || highlightIP.includes(ip);
  }, [highlightIP]);

  const safeEvents = useMemo(() => events.filter((e): e is NonNullable<typeof e> => !!e), [events]);
  const honeypotTypes = useMemo(() => {
    const fromEvents = new Set(safeEvents.map((e) => e.honeypot).filter(Boolean));
    if (honeypotOptions) honeypotOptions.forEach((h) => fromEvents.add(h));
    return [...fromEvents];
  }, [safeEvents, honeypotOptions]);
  const attackTypes = useMemo(() => [...new Set(safeEvents.map((e) => e.attack_type).filter((t): t is string => !!t))], [safeEvents]);

  const severityCounts = useMemo(() => {
    const counts: { critical: number; high: number; medium: number; low: number; info: number } = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    allEvents.forEach((e) => { const k = (e.severity || 'info') as keyof typeof counts; if (k in counts) counts[k]++; });
    return counts;
  }, [allEvents]);

  const stats = useMemo(() => {
    const ips = new Set(allEvents.map((e) => e.src_ip));
    const countries = new Set(allEvents.map((e) => e.country).filter(Boolean));
    const ats = new Set(allEvents.map((e) => e.attack_type).filter(Boolean));
    const asns = new Set(allEvents.map((e) => e.asn).filter(Boolean));
    const uniqueHoneypots = new Set(allEvents.map((e) => e.honeypot).filter(Boolean));
    return { total: allEvents.length, ips: ips.size, countries: countries.size, attackTypes: ats.size, asns: asns.size, honeypots: uniqueHoneypots.size };
  }, [allEvents]);

  const toggleSelect = useCallback((id: string) => {
    setSelectedEvents((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const acknowledgeSelected = useCallback(() => {
    setAcknowledged((prev) => {
      const next = new Set(prev);
      selectedEvents.forEach((id) => next.add(id));
      return next;
    });
    setSelectedEvents(new Set());
  }, [selectedEvents]);

  const handleIPClick = useCallback((ip: string) => {
    if (onNavigate) onNavigate('dossier', { ip });
  }, [onNavigate]);

  return (
    <div className="card-neon">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-bold gradient-text-neon font-cyber tracking-wider">LIVE_ATTACK_FEED</h2>
          <motion.div
            animate={{ opacity: [1, 0.3, 1] }}
            transition={{ duration: 1.5, repeat: Infinity }}
            className="flex items-center gap-1.5 text-[10px] font-mono tracking-wider text-red-400 bg-red-500/10 px-2 py-0.5 rounded-full border border-red-500/20"
            style={{ textShadow: '0 0 8px rgba(239,68,68,0.4)' }}
          >
            <span className="live-dot" />LIVE
          </motion.div>
          <span className="text-[10px] text-cyan-400/50 bg-[rgba(0,245,255,0.05)] px-2 py-0.5 rounded-md font-mono border border-[rgba(0,245,255,0.08)]">
            [{allEvents.length} EVENTS]
          </span>
          {wsEventIds.size > 0 && (
            <span className="text-[10px] text-emerald-400/60 bg-emerald-500/5 px-2 py-0.5 rounded-md font-mono border border-emerald-500/10">
              +{wsEventIds.size} LIVE
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          {selectedEvents.size > 0 && (
            <div className="flex items-center gap-1 mr-2">
              <span className="text-[10px] text-cyan-300 font-mono">{selectedEvents.size} selected</span>
              <button onClick={acknowledgeSelected} className="btn-icon text-[10px] text-emerald-400 hover:text-emerald-300 font-mono" title="Acknowledge selected">✓ ACK</button>
              <button onClick={() => setSelectedEvents(new Set())} className="btn-icon text-[10px] text-gray-500 hover:text-gray-300 font-mono">✕</button>
            </div>
          )}
          <button onClick={() => setDetailMode(!detailMode)} className={`btn-icon text-[10px] font-mono ${detailMode ? 'text-cyan-400 bg-[rgba(0,245,255,0.08)] border border-cyan-400/20' : ''}`} title="Toggle detail view">[D]</button>
          <button onClick={() => setCompact(!compact)} className={`btn-icon text-xs font-mono ${compact ? 'text-cyan-400 bg-[rgba(0,245,255,0.08)] border border-cyan-400/20' : ''}`}>{compact ? '[+]' : '[-]'}</button>
          <button onClick={() => setAutoScroll(!autoScroll)} className={`btn-icon text-xs font-mono ${autoScroll ? 'text-cyan-400 bg-[rgba(0,245,255,0.08)] border border-cyan-400/20' : ''}`}>{autoScroll ? '[V]' : '[||]'}</button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 mb-4">
        <div className="relative flex-1 min-w-[180px]">
          <input type="text" placeholder="Filter IP, attack, or data..." value={search} onChange={(e) => setSearch(e.target.value)} className="input-search text-xs font-mono pl-2" />
        </div>
        <div className="relative w-[140px]">
          <input type="text" placeholder="Highlight IP..." value={highlightIP} onChange={(e) => setHighlightIP(e.target.value)} className="input text-xs font-mono border border-cyan-500/10 focus:border-cyan-500/30" />
          {highlightIP && (
            <button onClick={() => setHighlightIP('')} className="absolute right-2 top-1/2 -translate-y-1/2 text-gray-600 hover:text-white text-[10px]">X</button>
          )}
        </div>
        <select value={severityFilter || ''} onChange={(e) => setSeverityFilter(e.target.value || null)} className="input text-xs w-auto font-mono">
          <option value="">[ALL_SEV]</option>
          <option value="critical">CRITICAL</option>
          <option value="high">HIGH</option>
          <option value="medium">MEDIUM</option>
          <option value="low">LOW</option>
          <option value="info">INFO</option>
        </select>
        <select value={honeypotFilter || ''} onChange={(e) => setHoneypotFilter(e.target.value || null)} className="input text-xs w-auto font-mono">
          <option value="">[ALL_HONEY]</option>
          {honeypotTypes.map((h) => (<option key={h} value={h}>{h.toUpperCase()}</option>))}
        </select>
        <select value={attackTypeFilter || ''} onChange={(e) => setAttackTypeFilter(e.target.value || null)} className="input text-xs w-auto font-mono">
          <option value="">[ALL_ATTACK]</option>
          {attackTypes.map((t) => (<option key={t} value={t}>{typeof t === 'string' ? t.replace(/_/g, ' ').toUpperCase() : ''}</option>))}
        </select>
        <select value={sortBy} onChange={(e) => setSortBy(e.target.value)} className="input text-xs w-auto font-mono">
          <option value="time">SORT: TIME</option>
          <option value="severity">SORT: SEVERITY</option>
          <option value="ip">SORT: IP</option>
          <option value="honeypot">SORT: HONEYPOT</option>
        </select>
      </div>

      <div className="flex gap-1 mb-4 h-1 rounded-full overflow-hidden bg-[rgba(0,245,255,0.03)]">
        {(['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => {
          const count = severityCounts[sev] || 0;
          const total = allEvents.length || 1;
          const pct = (count / total) * 100;
          if (pct === 0) return null;
          const colors: Record<string, string> = { critical: 'bg-red-500', high: 'bg-orange-500', medium: 'bg-yellow-500', low: 'bg-blue-500', info: 'bg-gray-500' };
          return (<motion.div key={sev} initial={{ width: 0 }} animate={{ width: `${pct}%` }} transition={{ duration: 0.5, ease: 'easeOut' }} className={`${colors[sev]} rounded-full`} style={{ boxShadow: sev === 'critical' ? '0 0 8px rgba(239,68,68,0.4)' : undefined }} title={`${sev}: ${count}`} />);
        })}
      </div>

      <div className="grid grid-cols-5 gap-2 mb-4">
        <div className="glass rounded-lg p-2 text-center"><div className="text-[8px] text-gray-600 font-mono tracking-wider">SOURCES</div><div className="text-xs font-mono text-gray-200">{stats.total}</div></div>
        <div className="glass rounded-lg p-2 text-center"><div className="text-[8px] text-gray-600 font-mono tracking-wider">HONEYPOTS</div><div className="text-xs font-mono text-gray-200">{stats.honeypots}</div></div>
        <div className="glass rounded-lg p-2 text-center"><div className="text-[8px] text-gray-600 font-mono tracking-wider">ATTACK_TYPES</div><div className="text-xs font-mono text-gray-200">{stats.attackTypes}</div></div>
        <div className="glass rounded-lg p-2 text-center"><div className="text-[8px] text-gray-600 font-mono tracking-wider">COUNTRIES</div><div className="text-xs font-mono text-gray-200">{stats.countries}</div></div>
        <div className="glass rounded-lg p-2 text-center"><div className="text-[8px] text-gray-600 font-mono tracking-wider">ASNS</div><div className="text-xs font-mono text-gray-200">{stats.asns}</div></div>
      </div>

      <div ref={feedRef} className="overflow-y-auto custom-scrollbar" style={{ maxHeight: compact ? 280 : 550 }} onScroll={(e) => { const el = e.currentTarget; setAutoScroll(el.scrollTop < 50); }}>
        <AnimatePresence initial={false}>
          {sortedEvents.length === 0 ? (
            <motion.div initial={{ opacity: 0 }} className="flex flex-col items-center justify-center py-16 text-gray-500">
              <svg className="w-10 h-10 mb-3 text-gray-700" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1} d="M13 10V3L4 14h7v7l9-11h-7z" />
              </svg>
              <p className="text-sm font-mono tracking-wider text-gray-600">
                {search || severityFilter || honeypotFilter || attackTypeFilter ? 'NO_EVENTS_MATCH_FILTERS' : 'AWAITING_ATTACK_DATA'}
              </p>
              <p className="text-[10px] font-mono text-gray-700 mt-1">
                {search || severityFilter || honeypotFilter || attackTypeFilter ? 'Try clearing filters' : 'Interact with any honeypot to see events appear here in real-time'}
              </p>
              {(search || severityFilter || honeypotFilter || attackTypeFilter) && (
                <button onClick={() => { setSearch(''); setSeverityFilter(null); setHoneypotFilter(null); setAttackTypeFilter(null); }} className="btn-ghost text-xs mt-3 font-mono text-cyan-400/50 hover:text-cyan-300">CLEAR_FILTERS</button>
              )}
            </motion.div>
          ) : (
            <div className="space-y-1">
              {sortedEvents.map((e, i) => {
                const cfg = severityConfig[e.severity || 'info'] || severityConfig.info;
                const isLive = e.id ? wsEventIds.has(e.id) : false;
                const internal = isInternalIP(e.src_ip);
                const highlighted = isHighlighted(e.src_ip);
                const isSelected = e.id ? selectedEvents.has(e.id) : false;
                const isAcked = e.id ? acknowledged.has(e.id) : false;
                const age = now - new Date(e.timestamp).getTime();
                const isVeryFresh = age < 1500;
                const timeAgo = getTimeAgo(e.timestamp);

                return (
                  <motion.div
                    key={e.id || `${e.src_ip}-${e.timestamp}-${i}`}
                    layout
                    initial={{ opacity: 0, height: 0, y: -10 }}
                    animate={{
                      opacity: isAcked ? 0.5 : 1, height: 'auto', y: 0,
                      boxShadow: isVeryFresh ? ['0 0 0px rgba(0,245,255,0)', '0 0 20px rgba(0,245,255,0.2)', '0 0 10px rgba(0,245,255,0.1)', '0 0 0px rgba(0,245,255,0)'] : highlighted ? '0 0 12px rgba(0,245,255,0.15)' : isSelected ? '0 0 8px rgba(0,245,255,0.2)' : '0 0 0px transparent',
                    }}
                    transition={{ duration: isVeryFresh ? 1.5 : 0.3, ease: 'easeOut' }}
                    whileHover={{ scale: 1.005, x: 2 }}
                    className={`bg-gradient-to-r ${cfg.color} border ${highlighted ? 'border-cyan-500/40' : isSelected ? 'border-cyan-500/30' : cfg.border} rounded-lg p-2.5 backdrop-blur-sm transition-all duration-200 cursor-pointer`}
                    style={{
                      boxShadow: highlighted ? '0 0 15px rgba(0,245,255,0.12), inset 0 0 20px rgba(0,245,255,0.03)' : isVeryFresh ? '0 0 20px rgba(0,245,255,0.15), 0 0 40px rgba(0,245,255,0.05)' : `0 0 6px ${cfg.glow}`,
                    }}
                  >
                    <div className="flex items-center gap-2 mb-1">
                      <input type="checkbox" checked={isSelected} onChange={() => { if (e.id) toggleSelect(e.id); }} className="rounded border-gray-600 text-cyan-400 focus:ring-cyan-500/30 bg-transparent shrink-0" />
                      <div className="flex-1 flex items-center justify-between">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className={`w-1.5 h-1.5 rounded-full ${cfg.dot} shrink-0`} style={{ boxShadow: isVeryFresh ? `0 0 6px ${cfg.glow}` : 'none' }} />
                          <span className={`font-mono text-[11px] font-semibold truncate ${highlighted ? 'text-cyan-200' : 'text-gray-100'} cursor-pointer hover:text-cyan-300`}
                            onClick={(ev) => { ev.stopPropagation(); handleIPClick(e.src_ip); }}
                          >{e.src_ip}</span>
                          {e.src_port && <span className="text-gray-600 text-[8px] font-mono shrink-0">:{e.src_port}</span>}
                          {internal && <span className="text-[8px] text-gray-600 bg-gray-500/5 px-1 py-0.5 rounded font-mono border border-gray-500/10 shrink-0">INTERNAL</span>}
                          {isLive && isVeryFresh && (
                            <motion.span initial={{ scale: 0 }} animate={{ scale: 1 }} className="text-[8px] text-emerald-400 bg-emerald-500/10 px-1 py-0.5 rounded font-mono border border-emerald-500/20 shrink-0 flex items-center gap-1">
                              <span className="w-1 h-1 rounded-full bg-emerald-400 inline-block" />LIVE
                            </motion.span>
                          )}
                          {!isLive && age < 60000 && (
                            <span className="text-[8px] text-cyan-300 bg-cyan-500/10 px-1 py-0.5 rounded font-mono border border-cyan-500/20 shrink-0">NEW</span>
                          )}
                          {!isLive && age >= 60000 && age < 120000 && (
                            <span className="text-[8px] text-yellow-300 bg-yellow-500/10 px-1 py-0.5 rounded font-mono border border-yellow-500/20 shrink-0">RECENT</span>
                          )}
                          {e.is_tor && <span className="text-purple-400 text-[8px] bg-purple-500/10 px-1 py-0.5 rounded font-mono border border-purple-500/20 shrink-0">TOR</span>}
                          {e.is_scanner && <span className="text-orange-400 text-[8px] bg-orange-500/10 px-1 py-0.5 rounded font-mono border border-orange-500/20 shrink-0">SCAN</span>}
                          {e.is_proxy && <span className="text-yellow-400 text-[8px] bg-yellow-500/10 px-1 py-0.5 rounded font-mono border border-yellow-500/20 shrink-0">PROXY</span>}
                          {isAcked && <span className="text-[8px] text-gray-500 bg-gray-500/10 px-1 py-0.5 rounded font-mono">ACKED</span>}
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0 ml-2">
                          <span className={`text-[9px] font-mono ${age < 2000 ? 'text-emerald-400' : age < 10000 ? 'text-cyan-300' : age < 60000 ? 'text-yellow-300' : 'text-gray-500'}`}>
  {age < 2000 ? 'NOW' : age < 60000 ? `${Math.floor(age / 1000)}s ago` : `${Math.floor(age / 60000)}m ago`}
</span>
                          <span className={`badge-${e.severity || 'info'} text-[8px]`}>{e.severity || 'info'}</span>
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[9px] pl-6">
                      <span className={`px-1 py-0.5 rounded font-mono border text-[9px] ${HONEYPOT_COLORS[e.honeypot] || 'text-gray-400 bg-gray-500/10 border-gray-500/20'}`}>
                        {HONEYPOT_LABELS[e.honeypot] || e.honeypot}
                      </span>
                      {e.event_type && e.event_type !== 'connection' && <span className="text-gray-500 font-mono">{typeof e.event_type === 'string' ? e.event_type.replace(/_/g, ' ') : ''}</span>}
                      {e.attack_type && (
                        <span className={`px-1 py-0.5 rounded font-mono border text-[9px] ${attackTypeColors[e.attack_type] || 'text-gray-400 bg-gray-500/10 border-gray-500/20'}`}>
                          {typeof e.attack_type === 'string' ? e.attack_type.replace(/_/g, ' ') : ''}
                        </span>
                      )}
                    </div>

                    {detailMode && (
                      <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} className="mt-1.5 pt-1.5 border-t border-[rgba(0,245,255,0.04)] overflow-hidden pl-6">
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-1 text-[9px]">
                          {e.country && (
                            <div className="glass-inset rounded p-1">
                              <span className="text-gray-600 font-mono text-[7px] tracking-wider">LOCATION</span>
                              <div className="font-mono text-gray-300 truncate">{e.country}{e.city ? `, ${e.city}` : ''}</div>
                            </div>
                          )}
                          {e.asn && (
                            <div className="glass-inset rounded p-1">
                              <span className="text-gray-600 font-mono text-[7px] tracking-wider">ASN</span>
                              <div className="font-mono text-gray-300 truncate">AS{e.asn}{e.as_org ? ` · ${e.as_org}` : ''}</div>
                            </div>
                          )}
                          {e.is_anomaly !== undefined && (
                            <div className="glass-inset rounded p-1">
                              <span className="text-gray-600 font-mono text-[7px] tracking-wider">AI_CLASS</span>
                              <div className={`font-mono ${e.is_anomaly ? 'text-red-300' : 'text-green-300'}`}>{e.is_anomaly ? 'ANOMALOUS' : 'NORMAL'}</div>
                            </div>
                          )}
                          {e.anomaly_score !== undefined && (
                            <div className="glass-inset rounded p-1">
                              <span className="text-gray-600 font-mono text-[7px] tracking-wider">RISK</span>
                              <div className="font-mono text-cyan-300">{e.anomaly_score.toFixed(2)}</div>
                            </div>
                          )}
                        </div>
                      </motion.div>
                    )}

                    <div className="flex items-center justify-between mt-1 pl-6">
                      <div className="text-[8px] font-mono text-gray-700">{new Date(e.timestamp).toLocaleTimeString('en-US', { hour12: false })}</div>
                      {e.raw && <div className="text-[8px] text-gray-600 truncate max-w-[50%] ml-2">{e.raw}</div>}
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