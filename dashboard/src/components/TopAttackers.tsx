import React, { useState, useMemo } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import type { TopAttacker } from '../types';

interface Props {
  attackers: TopAttacker[];
  fullList?: boolean;
}

const ATTACK_TYPE_COLORS: Record<string, string> = {
  brute_force: '#ef4444', sql_injection: '#f59e0b', port_scan: '#3b82f6',
  credential_stuffing: '#8b5cf6', vulnerability_scan: '#06b6d4', botnet_beacon: '#10b981',
  directory_traversal: '#f97316', ransomware_probe: '#dc2626', data_exfiltration: '#ec4899',
  normal_traffic: '#6b7280',
};

function SeveritySparkline({ values, max }: { values: number[]; max: number }) {
  if (values.length === 0 || max === 0) return null;
  return (
    <div className="flex items-end gap-[1px] h-6">
      {values.map((v, i) => (
        <motion.div
          key={i}
          initial={{ height: 0 }}
          animate={{ height: `${(v / max) * 100}%` }}
          className="w-1 rounded-t"
          style={{ backgroundColor: v > max * 0.7 ? '#ef4444' : v > max * 0.3 ? '#f59e0b' : '#3b82f6' }}
          transition={{ duration: 0.4, delay: i * 0.02 }}
        />
      ))}
    </div>
  );
}

const COUNTRY_FLAGS: Record<string, string> = {
  CN: '🇨🇳', RU: '🇷🇺', US: '🇺🇸', NL: '🇳🇱', DE: '🇩🇪', BR: '🇧🇷', IN: '🇮🇳', KR: '🇰🇷',
  GB: '🇬🇧', FR: '🇫🇷', UA: '🇺🇦', IR: "🇮🇷", KP: '🇰🇵', HK: '🏴', SG: '🇸🇬', JP: '🇯🇵',
  CA: '🇨🇦', AU: '🇦🇺', IT: '🇮🇹', ES: '🇪🇸', TR: '🇹🇷', PL: '🇵🇱', SE: '🇸🇪', CH: '🇨🇭',
  IL: '🇮🇱', TW: '🇹🇼', TH: '🇹🇭', ID: '🇮🇩', VN: '🇻🇳', MX: '🇲🇽', AR: '🇦🇷', ZA: '🇿🇦',
};

function AttackerRow({ attacker, index, rank }: { attacker: TopAttacker; index: number; rank: number }) {
  const [expanded, setExpanded] = useState(false);

  const typeBreakdown = useMemo(() => {
    const counts: Record<string, number> = {};
    (attacker.attack_types || []).forEach((t) => { counts[t] = (counts[t] || 0) + 1; });
    return Object.entries(counts).sort((a, b) => b[1] - a[1]);
  }, [attacker.attack_types]);

  const maxTypeCount = Math.max(...typeBreakdown.map(([, c]) => c), 1);

  const rankColor = rank === 1 ? 'text-yellow-400' : rank === 2 ? 'text-gray-400' : rank === 3 ? 'text-amber-600' : 'text-gray-600';

  const daysActive = useMemo(() => {
    if (!attacker.first_seen || !attacker.last_seen) return 0;
    return Math.max(1, Math.ceil((new Date(attacker.last_seen).getTime() - new Date(attacker.first_seen).getTime()) / 86400000));
  }, [attacker.first_seen, attacker.last_seen]);

  const eventsPerDay = daysActive > 0 ? (attacker.count / daysActive).toFixed(1) : attacker.count;

  const countryCode = attacker.country?.toUpperCase() || '';

  return (
    <>
      <motion.tr
        initial={{ opacity: 0, x: -10 }}
        animate={{ opacity: 1, x: 0 }}
        transition={{ delay: index * 0.015 }}
        className="border-b border-white/[0.04] transition-colors cursor-pointer hover:bg-white/[0.02]"
        onClick={() => setExpanded(!expanded)}
      >
        <td className="py-2.5 text-center">
          <span className={`text-[11px] font-bold font-mono ${rankColor}`}>{rank}</span>
        </td>
        <td className="py-2.5 font-mono text-xs text-gray-200">
          <div className="flex items-center gap-1.5">
            {attacker.is_tor && (
              <span className="text-purple-400 text-[9px] bg-purple-500/10 px-1 py-0.5 rounded font-medium">TOR</span>
            )}
            {attacker.ip}
          </div>
        </td>
        <td className="py-2.5 text-right">
          <span className="font-mono text-sm font-bold text-white">{attacker.count}</span>
        </td>
        <td className="py-2.5 text-[10px] text-gray-500 hidden md:table-cell">
          {attacker.country
            ? <span>{COUNTRY_FLAGS[countryCode] || '🌍'} {attacker.country}</span>
            : '—'}
        </td>
        <td className="py-2.5 hidden sm:table-cell">
          <div className="flex items-center gap-1">
            <span className="text-[9px] text-gray-500 font-mono">
              {new Date(attacker.first_seen).toLocaleDateString([], { month: 'short', day: 'numeric' })}
            </span>
            <span className="text-gray-600 text-[8px]">({daysActive}d)</span>
          </div>
        </td>
        <td className="py-2.5 hidden lg:table-cell">
          <div className="flex flex-wrap gap-1">
            {(attacker.attack_types || []).slice(0, 3).map((t) => (
              <span key={t} className="glass-inset px-1.5 py-0.5 rounded text-[9px] text-gray-400">
                {typeof t === 'string' ? t.replace(/_/g, ' ') : ''}
              </span>
            ))}
            {(attacker.attack_types || []).length > 3 && (
              <span className="text-[9px] text-gray-600">+{attacker.attack_types.length - 3}</span>
            )}
          </div>
        </td>
        <td className="py-2.5 text-right text-[9px] text-gray-600">{expanded ? '▲' : '▼'}</td>
      </motion.tr>
      <AnimatePresence>
        {expanded && (
          <motion.tr
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
          >
            <td colSpan={7} className="p-0">
              <motion.div
                initial={{ height: 0 }}
                animate={{ height: 'auto' }}
                exit={{ height: 0 }}
                className="overflow-hidden"
              >
                <div className="glass rounded-lg mx-3 mb-2 p-3 border border-white/[0.04]">
                  <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                    <div>
                      <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-1.5">Activity</div>
                      <div className="text-[10px] text-gray-300">
                        {new Date(attacker.first_seen).toLocaleDateString()} — {new Date(attacker.last_seen).toLocaleDateString()}
                      </div>
                      <div className="text-[9px] text-gray-600 mt-0.5">
                        <span className="font-mono text-gray-400">{eventsPerDay}</span> events/day · <span className="font-mono text-gray-400">{daysActive}</span> days
                      </div>
                    </div>
                    <div>
                      <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-1.5">Attack Types</div>
                      <div className="flex gap-1 flex-wrap">
                        {typeBreakdown.slice(0, 5).map(([type, cnt]) => (
                          <div key={type} className="flex items-center gap-1">
                            <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: ATTACK_TYPE_COLORS[type] || '#6b7280' }} />
                            <span className="text-[9px] text-gray-400">{typeof type === 'string' ? type.replace(/_/g, ' ') : ''}</span>
                            <span className="text-[9px] text-gray-600 font-mono">{cnt}</span>
                          </div>
                        ))}
                        {typeBreakdown.length > 5 && (
                          <span className="text-[9px] text-gray-600">+{typeBreakdown.length - 5} more</span>
                        )}
                      </div>
                    </div>
                    <div>
                      <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-1.5">Totals</div>
                      <div className="text-sm font-bold font-mono text-white">{attacker.count} events</div>
                      <div className="text-[10px] text-gray-400">{typeBreakdown.length} attack types</div>
                    </div>
                    <div>
                      <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-1.5">Distribution</div>
                      <div className="space-y-0.5">
                        {typeBreakdown.slice(0, 4).map(([type, cnt]) => (
                          <div key={type} className="flex items-center gap-1 text-[9px]">
                            <div className="flex-1 h-1.5 rounded-full bg-white/[0.04] overflow-hidden">
                              <motion.div
                                initial={{ width: 0 }}
                                animate={{ width: `${(cnt / maxTypeCount) * 100}%` }}
                                className="h-full rounded-full"
                                style={{ backgroundColor: ATTACK_TYPE_COLORS[type] || '#6b7280' }}
                              />
                            </div>
                            <span className="w-6 text-right text-gray-600 font-mono">{cnt}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              </motion.div>
            </td>
          </motion.tr>
        )}
      </AnimatePresence>
    </>
  );
}

export default function TopAttackers({ attackers, fullList }: Props) {
  const list = useMemo(() => (fullList ? attackers : attackers.slice(0, 10)), [attackers, fullList]);
  const totalEvents = useMemo(() => list.reduce((s, a) => s + a.count, 0), [list]);
  const torCount = useMemo(() => list.filter((a) => a.is_tor).length, [list]);
  const avgPerAttacker = list.length > 0 ? Math.round(totalEvents / list.length) : 0;

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="card">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-semibold text-white">
            {fullList ? 'All Attackers' : 'Top Attackers'}
          </h2>
          <span className="text-[10px] text-gray-500 bg-white/[0.04] px-2 py-0.5 rounded-md font-mono">
            {list.length} IPs
          </span>
        </div>
        <div className="flex items-center gap-2 text-[9px] text-gray-600">
          <span>{totalEvents} events</span>
          <span className="text-gray-700">·</span>
          <span>{avgPerAttacker} avg/IP</span>
          {torCount > 0 && <span className="text-purple-400">· {torCount} TOR</span>}
        </div>
      </div>

      {list.length === 0 ? (
        <div className="flex flex-col items-center justify-center py-12 text-gray-500">
          <p className="text-sm">No attackers recorded yet</p>
          <p className="text-[10px] text-gray-600 mt-1">Attack data will appear here as events are processed.</p>
        </div>
      ) : (
        <div className="overflow-x-auto custom-scrollbar">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-gray-600 border-b border-white/[0.06]">
                <th className="text-center py-2.5 uppercase tracking-wider text-[9px] font-semibold w-8">#</th>
                <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold">IP</th>
                <th className="text-right py-2.5 uppercase tracking-wider text-[9px] font-semibold">Events</th>
                <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold hidden md:table-cell">Country</th>
                <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold hidden sm:table-cell">First Seen</th>
                <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold hidden lg:table-cell">Types</th>
                <th className="w-6" />
              </tr>
            </thead>
            <tbody>
              {list.map((a, i) => (
                <AttackerRow key={a.ip} attacker={a} index={i} rank={i + 1} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </motion.div>
  );
}