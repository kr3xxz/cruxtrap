import React, { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import type { HoneypotStatus as HStatus } from '../types';

interface Props {
  honeypots: HStatus[];
}

const icons: Record<string, string> = {
  ssh: '🔑', http: '🌐', ftp: '📂', waf: '🛡️',
};

const gradients: Record<string, string> = {
  ssh: 'from-green-500 to-emerald-600',
  http: 'from-blue-500 to-cyan-600',
  ftp: 'from-orange-500 to-amber-600',
};

const protocolColors: Record<string, string> = {
  ssh: 'bg-green-500/20 text-green-300 border-green-500/30',
  http: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  ftp: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
};

interface HoneypotCardProps {
  honeypot: HStatus;
  index: number;
  totalAttacks: number;
  maxAttacks: number;
}

function HoneypotCard({ honeypot, index, totalAttacks, maxAttacks }: HoneypotCardProps) {
  const [showDetail, setShowDetail] = useState(false);
  const grad = gradients[honeypot.name] || 'from-blue-500 to-cyan-500';
  const pct = maxAttacks > 0 ? Math.min((honeypot.attack_count / maxAttacks) * 100, 100) : 0;
  const share = totalAttacks > 0 ? ((honeypot.attack_count / totalAttacks) * 100).toFixed(1) : '0';

  return (
    <motion.div
      key={honeypot.name}
      initial={{ opacity: 0, y: 15 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: index * 0.04, duration: 0.3 }}
      whileHover={{ scale: 1.02, y: -2 }}
      onClick={() => setShowDetail(!showDetail)}
      className="relative glass rounded-xl p-3 overflow-hidden group border border-white/[0.04] cursor-pointer"
    >
      <div className={`absolute -inset-2 bg-gradient-to-r ${grad} opacity-0 group-hover:opacity-[0.03] blur-xl transition-opacity duration-500`} />

      <div className="flex items-center gap-2 mb-2.5">
        <motion.span
          animate={{ rotate: [0, 5, -5, 0] }}
          transition={{ duration: 4, repeat: Infinity, ease: 'easeInOut', delay: index * 0.3 }}
          className="text-base"
        >
          {icons[honeypot.name] || '🛡️'}
        </motion.span>
        <span className="font-semibold text-xs uppercase tracking-wider text-gray-200">{honeypot.name}</span>
        <motion.span
          animate={honeypot.status === 'active' ? { scale: [1, 1.3, 1] } : {}}
          transition={{ duration: 2, repeat: Infinity }}
          className={`ml-auto w-2 h-2 rounded-full ${honeypot.status === 'active' ? 'bg-green-500 shadow-lg shadow-green-500/40' : 'bg-gray-600'}`}
        />
      </div>

      <div className="flex items-baseline gap-1 mb-1">
        <span className="text-xl font-bold font-mono text-white">{honeypot.attack_count}</span>
        <span className="text-[10px] text-gray-600">attacks</span>
        <span className="ml-auto text-[10px] text-gray-600 font-mono">{share}%</span>
      </div>

      <div className="w-full h-1.5 rounded-full bg-white/[0.04] overflow-hidden">
        <motion.div
          initial={{ width: 0 }}
          animate={{ width: `${pct}%` }}
          transition={{ duration: 1, ease: 'easeOut' }}
          className={`h-full rounded-full bg-gradient-to-r ${grad}`}
        />
      </div>

      <div className="flex gap-1 mt-1.5 flex-wrap">
        <span className={`px-1 py-0.5 rounded text-[8px] font-medium border ${protocolColors[honeypot.name] || 'bg-gray-500/20 text-gray-400 border-gray-500/30'}`}>
          {honeypot.name.toUpperCase()}
        </span>
        <span className={`px-1 py-0.5 rounded text-[8px] font-medium border ${honeypot.status === 'active' ? 'bg-green-500/10 text-green-300 border-green-500/30' : 'bg-gray-500/10 text-gray-400 border-gray-500/30'}`}>
          {honeypot.status}
        </span>
      </div>

      {honeypot.top_ip && (
        <div className="mt-1.5 pt-1.5 border-t border-white/[0.04] text-[9px] text-gray-600 font-mono truncate flex items-center gap-1" title={honeypot.top_ip}>
          <svg className="w-2.5 h-2.5 text-gray-700 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0z" /></svg>
          {honeypot.top_ip}
        </div>
      )}
    </motion.div>
  );
}

export default function HoneypotStatus({ honeypots }: Props) {
  const totalAttacks = useMemo(() => honeypots.reduce((s, h) => s + h.attack_count, 0), [honeypots]);
  const maxAttacks = useMemo(() => Math.max(...honeypots.map((h) => h.attack_count), 1), [honeypots]);
  const activeCount = useMemo(() => honeypots.filter((h) => h.status === 'active').length, [honeypots]);
  const [sortBy, setSortBy] = useState<'name' | 'attacks'>('attacks');

  const sorted = useMemo(() => {
    const s = [...honeypots];
    if (sortBy === 'attacks') s.sort((a, b) => b.attack_count - a.attack_count);
    else s.sort((a, b) => a.name.localeCompare(b.name));
    return s;
  }, [honeypots, sortBy]);

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-semibold text-white">Honeypot Status</h2>
          <span className="text-[10px] text-gray-500 bg-white/[0.04] px-2 py-0.5 rounded-md font-mono">
            {totalAttacks} total
          </span>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setSortBy(sortBy === 'attacks' ? 'name' : 'attacks')}
            className="text-[9px] px-1.5 py-0.5 rounded bg-white/[0.04] text-gray-500 hover:text-gray-300 transition-all"
          >
            Sort: {sortBy === 'attacks' ? 'Attacks' : 'Name'}
          </button>
          <div className="flex items-center gap-1 text-xs text-gray-500">
            <span className={`w-1.5 h-1.5 rounded-full ${activeCount === honeypots.length ? 'bg-green-500' : 'bg-yellow-500'}`} />
            <span>{activeCount}/{honeypots.length} active</span>
          </div>
        </div>
      </div>

      {honeypots.length === 0 ? (
        <div className="flex flex-col items-center justify-center py-12 text-gray-500">
          <p className="text-sm">No honeypots configured</p>
        </div>
      ) : (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5">
          {sorted.map((h, i) => (
            <HoneypotCard key={h.name} honeypot={h} index={i} totalAttacks={totalAttacks} maxAttacks={maxAttacks} />
          ))}
        </div>
      )}
    </div>
  );
}