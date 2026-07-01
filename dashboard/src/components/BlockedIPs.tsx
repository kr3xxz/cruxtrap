import React, { useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { api } from '../api/client';
import type { BlockedIP } from '../types';

export default function BlockedIPs() {
  const [blocked, setBlocked] = useState<BlockedIP[]>([]);
  const [loading, setLoading] = useState(true);
  const [unblocking, setUnblocking] = useState<string | null>(null);

  useEffect(() => {
    api.getBlockedIPs().then((data) => { setBlocked(data); setLoading(false); }).catch(() => setLoading(false));
  }, []);

  const handleUnblock = async (ip: string) => {
    setUnblocking(ip);
    await api.unblockIP(ip);
    setBlocked((prev) => prev.filter((b) => b.ip !== ip));
    setUnblocking(null);
  };

  if (loading) {
    return <div className="card"><h2 className="text-lg font-semibold mb-4 text-white">Blocked IPs</h2><div className="skeleton h-[200px] rounded" /></div>;
  }

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="card">
      <h2 className="text-lg font-semibold mb-4 text-white flex items-center gap-2">
        Blocked IPs
        {blocked.length > 0 && (
          <motion.span
            animate={{ scale: [1, 1.2, 1] }}
            transition={{ duration: 2, repeat: Infinity }}
            className="px-2 py-0.5 rounded text-xs bg-red-500/20 text-red-300 border border-red-500/30"
          >
            {blocked.length} active
          </motion.span>
        )}
      </h2>
      {blocked.length === 0 ? (
        <div className="text-center py-10 text-gray-500">
          <motion.div animate={{ y: [0, -5, 0] }} transition={{ duration: 3, repeat: Infinity }} className="text-4xl mb-2">🛡️</motion.div>
          <p>No IPs currently blocked.</p>
          <p className="text-xs mt-2 text-gray-600">High-confidence attacks will be auto-blocked here.</p>
        </div>
      ) : (
        <div className="space-y-2">
          <AnimatePresence>
            {blocked.map((b, i) => (
              <motion.div
                key={b.ip}
                initial={{ opacity: 0, x: -20 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: 20 }}
                transition={{ delay: i * 0.03 }}
                className="glass rounded-xl p-3 border-l-4 border-red-500/50 bg-gradient-to-r from-red-500/10 to-transparent flex items-center justify-between"
              >
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-1">
                    <span className="font-mono text-sm text-gray-200">{b.ip}</span>
                    <span className="px-1.5 py-0.5 rounded text-[10px] bg-red-500/20 text-red-300">BLOCKED</span>
                    <span className="text-[10px] text-gray-500 uppercase">{b.source}</span>
                  </div>
                  <div className="text-xs text-gray-500 truncate">{b.reason}</div>
                  <div className="text-[10px] text-gray-600 mt-0.5">
                    {b.attack_type && <span className="mr-2">Type: {b.attack_type}</span>}
                    Confidence: {(b.confidence * 100).toFixed(0)}% | Events: {b.event_count}
                    {b.expires_at && <> | Expires: {new Date(b.expires_at).toLocaleString()}</>}
                  </div>
                </div>
                <motion.button
                  whileHover={{ scale: 1.05 }}
                  whileTap={{ scale: 0.95 }}
                  onClick={() => handleUnblock(b.ip)}
                  disabled={unblocking === b.ip}
                  className="ml-3 px-3 py-1.5 rounded-lg text-xs font-medium glass border border-white/10 text-gray-300 hover:text-white hover:border-green-500/50 disabled:opacity-50 transition-all shrink-0"
                >
                  {unblocking === b.ip ? '...' : 'Unblock'}
                </motion.button>
              </motion.div>
            ))}
          </AnimatePresence>
        </div>
      )}
    </motion.div>
  );
}
