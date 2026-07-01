import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { api } from '../api/client';
import type { MITREEntry } from '../types';

export default function MITREAttackMatrix() {
  const [matrix, setMatrix] = useState<Record<string, MITREEntry[]>>({});
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.getMITRE().then((data) => {
      setMatrix(data.matrix);
      setLoading(false);
    }).catch(() => setLoading(false));
  }, []);

  const tactics = Object.keys(matrix);

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className="card"
    >
      <h2 className="text-lg font-semibold mb-4 text-white">MITRE ATT&CK Matrix</h2>
      {loading ? (
        <div className="flex items-center justify-center h-[200px]">
          <div className="skeleton rounded w-full h-full" />
        </div>
      ) : tactics.length === 0 ? (
        <div className="text-center py-10 text-gray-500">
          <motion.div
            animate={{ y: [0, -5, 0] }}
            transition={{ duration: 3, repeat: Infinity }}
            className="text-4xl mb-2"
          >
            🛡️
          </motion.div>
          <p>No MITRE mappings yet. Events will be mapped as they arrive.</p>
        </div>
      ) : (
        <div className="overflow-x-auto custom-scrollbar">
          <div className="flex gap-3" style={{ minWidth: 800 }}>
            {tactics.map((tactic) => (
              <div key={tactic} className="flex-1 glass rounded-xl p-3 border border-white/5">
                <div className="text-xs font-medium text-gray-300 mb-3 text-center border-b border-white/10 pb-2 uppercase tracking-wider">
                  {tactic}
                </div>
                {matrix[tactic].map((entry, i) => (
                  <motion.div
                    key={i}
                    initial={{ opacity: 0, x: -10 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ delay: i * 0.03 }}
                    whileHover={{ scale: 1.02 }}
                    className="glass rounded-lg p-2 mb-1.5 text-xs border border-white/5"
                    style={{
                      opacity: entry.count > 0 ? 1 : 0.4,
                      borderLeftColor: entry.count > 0 ? '#3b82f6' : 'rgba(255,255,255,0.05)',
                      borderLeftWidth: 3,
                    }}
                  >
                    <div className="text-gray-200 font-medium">{entry.technique_name}</div>
                    <div className="text-gray-500 font-mono">{entry.technique_id}</div>
                    {entry.count > 0 && (
                      <div className="text-blue-400 mt-1 font-medium">{entry.count} detections</div>
                    )}
                  </motion.div>
                ))}
              </div>
            ))}
          </div>
        </div>
      )}
    </motion.div>
  );
}
