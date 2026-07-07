import React from 'react';
import { motion } from 'framer-motion';
import type { HoneypotStatus as HStatus } from '../types';

interface Props {
  honeypots: HStatus[];
}

const icons: Record<string, string> = {
  ssh: '🔑', http: '🌐', ftp: '📁', mysql: '🗄️',
  telnet: '💻', rdp: '🖥️', smb: '📂', redis: '⚡',
  elasticsearch: '🔍', conpot: '🏭', 'docker-api': '🐳', smtp: '📧',
  waf: '🛡️',
};

const gradients: Record<string, string> = {
  ssh: 'from-green-500 to-emerald-600',
  http: 'from-blue-500 to-cyan-600',
  ftp: 'from-yellow-500 to-orange-600',
  mysql: 'from-orange-500 to-red-600',
  telnet: 'from-purple-500 to-pink-600',
  rdp: 'from-indigo-500 to-purple-600',
  smb: 'from-teal-500 to-green-600',
  redis: 'from-red-500 to-rose-600',
  elasticsearch: 'from-amber-500 to-yellow-600',
  conpot: 'from-slate-500 to-gray-600',
  'docker-api': 'from-sky-500 to-blue-600',
  smtp: 'from-violet-500 to-purple-600',
};

function MiniBar({ value, max, color }: { value: number; max: number; color: string }) {
  const pct = max > 0 ? Math.min((value / max) * 100, 100) : 0;
  return (
    <div className="w-full h-1 rounded-full bg-white/[0.04] overflow-hidden">
      <motion.div
        initial={{ width: 0 }}
        animate={{ width: `${pct}%` }}
        transition={{ duration: 1, ease: 'easeOut' }}
        className={`h-full rounded-full bg-gradient-to-r ${color}`}
      />
    </div>
  );
}

export default function HoneypotStatus({ honeypots }: Props) {
  const maxAttacks = Math.max(...honeypots.map((h) => h.attack_count), 1);
  const totalAttacks = honeypots.reduce((s, h) => s + h.attack_count, 0);

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-4">
        <h2 className="text-lg font-semibold text-white">Honeypot Status</h2>
        <div className="flex items-center gap-2 text-xs text-gray-500">
          <span className="status-dot active" />
          <span>{honeypots.filter((h) => h.status === 'active').length}/{honeypots.length} active</span>
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5">
        {honeypots.map((h, i) => {
          const grad = gradients[h.name] || 'from-blue-500 to-cyan-500';
          return (
            <motion.div
              key={h.name}
              initial={{ opacity: 0, y: 15 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: i * 0.04, duration: 0.3 }}
              whileHover={{ scale: 1.03, y: -2 }}
              className="relative glass rounded-xl p-3 overflow-hidden group border border-white/[0.04]"
            >
              {/* Hover glow */}
              <div className={`absolute -inset-2 bg-gradient-to-r ${grad} opacity-0 group-hover:opacity-[0.03] blur-xl transition-opacity duration-500`} />

              <div className="flex items-center gap-2 mb-2.5">
                <motion.span
                  animate={{ rotate: [0, 5, -5, 0] }}
                  transition={{ duration: 4, repeat: Infinity, ease: 'easeInOut', delay: i * 0.3 }}
                  className="text-base"
                >
                  {icons[h.name] || '🛡️'}
                </motion.span>
                <span className="font-semibold text-xs uppercase tracking-wider text-gray-200">{h.name}</span>
                <motion.span
                  animate={h.status === 'active' ? { scale: [1, 1.3, 1] } : {}}
                  transition={{ duration: 2, repeat: Infinity }}
                  className={`ml-auto w-2 h-2 rounded-full ${h.status === 'active' ? 'bg-green-500 shadow-lg shadow-green-500/40' : 'bg-gray-600'}`}
                />
              </div>

              <div className="flex items-baseline gap-1 mb-1">
                <span className="text-xl font-bold font-mono text-white">{h.attack_count}</span>
                <span className="text-[10px] text-gray-600">attacks</span>
              </div>

              <MiniBar value={h.attack_count} max={maxAttacks} color={grad} />

              <div className="text-[10px] text-gray-600 mt-1">
                {totalAttacks > 0 ? `${((h.attack_count / totalAttacks) * 100).toFixed(1)}%` : '0%'}
              </div>

              {h.top_ip && (
                <div className="mt-2 pt-2 border-t border-white/[0.04] text-[9px] text-gray-600 font-mono truncate" title={h.top_ip}>
                  Top: {h.top_ip}
                </div>
              )}
            </motion.div>
          );
        })}
      </div>
    </div>
  );
}
