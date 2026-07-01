import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import {
  LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
} from 'recharts';
import { api } from '../api/client';
import type { ReputationEntry } from '../types';

const LEVEL_COLORS: Record<string, string> = {
  neutral: '#6b7280', suspicious: '#f59e0b', malicious: '#ef4444', critical: '#dc2626',
};
const LEVEL_BADGES: Record<string, string> = {
  neutral: 'bg-gray-500/20 text-gray-300', suspicious: 'bg-yellow-500/20 text-yellow-300',
  malicious: 'bg-red-500/20 text-red-300', critical: 'bg-red-600/30 text-red-200',
};

export default function AttackerReputation() {
  const [attackers, setAttackers] = useState<ReputationEntry[]>([]);
  const [selected, setSelected] = useState<ReputationEntry | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.getTopReputation(20).then((data) => { setAttackers(data); setLoading(false); }).catch(() => setLoading(false));
  }, []);

  if (loading) return <div className="card"><h2 className="text-lg font-semibold mb-4 text-white">Attacker Reputation</h2><div className="skeleton h-[300px] rounded" /></div>;

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="space-y-4">
      <div className="card">
        <h2 className="text-lg font-semibold mb-4 text-white">Attacker Reputation Scores</h2>
        {attackers.length === 0 ? (
          <div className="text-center py-10 text-gray-500">
            <motion.div animate={{ y: [0, -5, 0] }} transition={{ duration: 3, repeat: Infinity }} className="text-4xl mb-2">📊</motion.div>
            <p>No reputation data yet.</p>
          </div>
        ) : (
          <div className="space-y-1">
            {attackers.map((a, i) => (
              <motion.div
                key={a.ip}
                initial={{ opacity: 0, x: -10 }}
                animate={{ opacity: 1, x: 0 }}
                transition={{ delay: i * 0.03 }}
                whileHover={{ scale: 1.005, x: 2 }}
                onClick={() => setSelected(selected?.ip === a.ip ? null : a)}
                className="glass rounded-xl p-3 border border-white/5 cursor-pointer flex items-center gap-4"
              >
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-0.5">
                    <span className={`w-2 h-2 rounded-full ${LEVEL_COLORS[a.level] ? `bg-[${LEVEL_COLORS[a.level]}]` : 'bg-gray-500'}`}
                      style={{ backgroundColor: LEVEL_COLORS[a.level] || '#6b7280' }} />
                    <span className="font-mono text-sm text-gray-200">{a.ip}</span>
                    <span className={`px-1.5 py-0.5 rounded text-[10px] ${LEVEL_BADGES[a.level] || LEVEL_BADGES.neutral}`}>{a.level}</span>
                  </div>
                  <div className="text-xs text-gray-500">
                    Score: {a.score.toFixed(1)} | Events: {a.total_events} | Campaigns: {a.campaign_participation}
                  </div>
                </div>
                <div className="text-right shrink-0">
                  <div className="text-lg font-bold font-mono" style={{ color: LEVEL_COLORS[a.level] || '#6b7280' }}>
                    {a.score.toFixed(0)}
                  </div>
                  <div className="text-[10px] text-gray-600">score</div>
                </div>
              </motion.div>
            ))}
          </div>
        )}
      </div>

      {selected && (
        <motion.div
          initial={{ opacity: 0, height: 0 }}
          animate={{ opacity: 1, height: 'auto' }}
          className="card overflow-hidden"
        >
          <h3 className="text-md font-semibold mb-4 text-white flex items-center gap-2">
            Score Timeline
            <span className="font-mono text-sm text-gray-400">{selected.ip}</span>
          </h3>
          {selected.score_history.length > 1 ? (
            <ResponsiveContainer width="100%" height={200}>
              <LineChart data={selected.score_history}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                <XAxis
                  dataKey="timestamp"
                  tick={{ fill: '#6b7280', fontSize: 10 }}
                  tickFormatter={(v) => new Date(v).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                  axisLine={false} tickLine={false}
                />
                <YAxis domain={[0, 100]} tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{ background: 'rgba(15,15,25,0.95)', border: '1px solid rgba(255,255,255,0.1)', borderRadius: '8px', color: '#e5e7eb', fontSize: '12px' }}
                />
                <Line type="monotone" dataKey="score" stroke="#3b82f6" strokeWidth={2} dot={{ fill: '#3b82f6', r: 3 }} />
              </LineChart>
            </ResponsiveContainer>
          ) : (
            <div className="text-center py-6 text-gray-500">
              <p>Not enough data points for timeline. Score: {selected.score.toFixed(1)}</p>
            </div>
          )}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mt-4">
            {[
              { label: 'Total Events', value: selected.total_events },
              { label: 'Attack Types', value: selected.unique_attack_types },
              { label: 'Campaigns', value: selected.campaign_participation },
              { label: 'Days Active', value: selected.days_active.toFixed(1) },
            ].map((s) => (
              <div key={s.label} className="glass rounded-lg p-2 text-center border border-white/5">
                <div className="text-lg font-bold text-white">{s.value}</div>
                <div className="text-[10px] text-gray-500 uppercase tracking-wider">{s.label}</div>
              </div>
            ))}
          </div>
        </motion.div>
      )}
    </motion.div>
  );
}
