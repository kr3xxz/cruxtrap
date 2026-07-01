import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { api } from '../api/client';
import { useToast } from './Toast';
import type { TopAttacker } from '../types';

interface Props {
  attackers: TopAttacker[];
  fullList?: boolean;
}

function AttackerRow({ attacker, index }: { attacker: TopAttacker; index: number }) {
  const { addToast } = useToast();
  const [blocking, setBlocking] = useState(false);
  const [expanded, setExpanded] = useState(false);

  const handleBlock = async (e: React.MouseEvent) => {
    e.stopPropagation();
    setBlocking(true);
    try {
      await api.blockIP(attacker.ip, `Blocked from dashboard`, 1.0, 'manual', attacker.attack_types?.[0]);
      addToast({ type: 'success', title: 'IP Blocked', message: `${attacker.ip} has been blocked.` });
    } catch (err) {
      addToast({ type: 'error', title: 'Block Failed', message: String(err) });
    }
    setBlocking(false);
  };

  return (
    <motion.tr
      initial={{ opacity: 0, x: -10 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ delay: index * 0.025 }}
      className="border-b border-white/[0.04] transition-colors cursor-pointer"
      onClick={() => setExpanded(!expanded)}
    >
      <td className="py-2.5 font-mono text-xs text-gray-200">
        <div className="flex items-center gap-1.5">
          {attacker.is_tor && (
            <span className="text-purple-400 text-[10px] bg-purple-500/10 px-1 py-0.5 rounded" title="Tor Exit Node">TOR</span>
          )}
          {attacker.ip}
        </div>
      </td>
      <td className="py-2.5 text-right">
        <span className="font-mono text-sm font-bold text-white">{attacker.count}</span>
      </td>
      <td className="py-2.5 text-xs text-gray-400 hidden md:table-cell">{attacker.country || '—'}</td>
      <td className="py-2.5 hidden lg:table-cell">
        <div className="flex flex-wrap gap-1">
          {(attacker.attack_types || []).slice(0, 3).map((t) => (
            <span key={t} className="glass-inset px-1.5 py-0.5 rounded text-[9px] text-gray-400">
              {t}
            </span>
          ))}
          {(attacker.attack_types || []).length > 3 && (
            <span className="text-[9px] text-gray-600">+{attacker.attack_types.length - 3}</span>
          )}
        </div>
      </td>
      <td className="py-2.5 text-right">
        <motion.button
          whileHover={{ scale: 1.05 }}
          whileTap={{ scale: 0.95 }}
          onClick={handleBlock}
          disabled={blocking}
          className="px-2 py-1 rounded-lg text-[10px] font-medium bg-red-500/10 hover:bg-red-500/20 text-red-300 border border-red-500/20 transition-all disabled:opacity-50"
        >
          {blocking ? '...' : 'Block'}
        </motion.button>
      </td>
    </motion.tr>
  );
}

export default function TopAttackers({ attackers, fullList }: Props) {
  const list = fullList ? attackers : attackers.slice(0, 10);

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className="card"
    >
      <div className="flex items-center justify-between mb-4">
        <h2 className="text-lg font-semibold text-white">
          {fullList ? 'All Attackers' : 'Top Attackers'}
        </h2>
        <span className="text-[10px] text-gray-500 bg-white/[0.04] px-2 py-0.5 rounded-md">
          {list.length} IPs
        </span>
      </div>

      {list.length === 0 ? (
        <div className="flex flex-col items-center justify-center py-12 text-gray-500">
          <motion.div
            animate={{ y: [0, -6, 0] }}
            transition={{ duration: 3, repeat: Infinity }}
            className="text-5xl mb-3 opacity-50"
          >
            👤
          </motion.div>
          <p className="text-sm">No attackers recorded yet</p>
          <p className="text-[10px] text-gray-600 mt-1">Attack data will appear here as events are processed.</p>
        </div>
      ) : (
        <div className="overflow-x-auto custom-scrollbar">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-gray-600 border-b border-white/[0.06]">
                <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold">IP</th>
                <th className="text-right py-2.5 uppercase tracking-wider text-[9px] font-semibold">Events</th>
                <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold hidden md:table-cell">Country</th>
                <th className="text-left py-2.5 uppercase tracking-wider text-[9px] font-semibold hidden lg:table-cell">Types</th>
                <th className="text-right py-2.5 uppercase tracking-wider text-[9px] font-semibold">Action</th>
              </tr>
            </thead>
            <tbody>
              {list.map((a, i) => (
                <AttackerRow key={a.ip} attacker={a} index={i} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </motion.div>
  );
}
