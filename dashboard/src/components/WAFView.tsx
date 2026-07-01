import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { api } from '../api/client';
import type { AttackEvent } from '../types';

export default function WAFView() {
  const [events, setEvents] = useState<AttackEvent[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.getAttacks({ honeypot: 'waf', limit: '50' }).then((data) => {
      setEvents(data.items); setLoading(false);
    }).catch(() => setLoading(false));
  }, []);

  if (loading) return <div className="card"><h2 className="text-lg font-semibold mb-4 text-white">WAF Events</h2><div className="skeleton h-[200px] rounded" /></div>;

  const wafEvents = events.filter((e) => e.honeypot === 'waf');

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="card">
      <div className="flex items-center justify-between mb-4">
        <h2 className="text-lg font-semibold text-white">WAF Blocked Requests</h2>
        {wafEvents.length > 0 && (
          <motion.span
            animate={{ opacity: [1, 0.5, 1] }}
            transition={{ duration: 2, repeat: Infinity }}
            className="px-2 py-0.5 rounded text-xs bg-red-500/20 text-red-300 border border-red-500/30"
          >
            ● LIVE
          </motion.span>
        )}
      </div>
      {wafEvents.length === 0 ? (
        <div className="text-center py-10 text-gray-500">
          <motion.div animate={{ y: [0, -5, 0] }} transition={{ duration: 3, repeat: Infinity }} className="text-4xl mb-2">🛡️</motion.div>
          <p>No WAF events yet.</p>
          <p className="text-xs mt-2 text-gray-600">The WAF sits in front of the HTTP honeypot and blocks SQLi/XSS/LFI attempts.</p>
        </div>
      ) : (
        <div className="space-y-2">
          {wafEvents.slice(0, 50).map((e, i) => {
            const rules = (e.data as any)?.matched_rules || [];
            const types = (e.data as any)?.attack_types || [];
            return (
              <motion.div
                key={e.id} initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }}
                transition={{ delay: i * 0.03 }}
                className="glass rounded-xl p-3 border-l-4 border-orange-500/50 bg-gradient-to-r from-orange-500/10 to-transparent"
              >
                <div className="flex items-center gap-2 mb-1">
                  <span className="font-mono text-xs text-gray-200">{e.src_ip}</span>
                  {types.map((t: string) => (
                    <span key={t} className="px-1.5 py-0.5 rounded text-[10px] bg-orange-500/20 text-orange-300">{t}</span>
                  ))}
                </div>
                <div className="text-xs text-gray-500">
                  Path: {(e.data as any)?.path || 'unknown'} | Method: {(e.data as any)?.method || '?'}
                </div>
                {rules.length > 0 && (
                  <div className="flex flex-wrap gap-1 mt-1">
                    {rules.map((r: string) => (
                      <span key={r} className="px-1 py-0.5 rounded text-[10px] bg-white/5 text-gray-400">{r}</span>
                    ))}
                  </div>
                )}
                <div className="text-[10px] text-gray-600 mt-1">{new Date(e.timestamp).toLocaleString()}</div>
              </motion.div>
            );
          })}
        </div>
      )}
    </motion.div>
  );
}
