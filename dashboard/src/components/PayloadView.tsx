import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { api } from '../api/client';
import type { PayloadSample } from '../types';

export default function PayloadView() {
  const [payloads, setPayloads] = useState<PayloadSample[]>([]);
  const [stats, setStats] = useState<{ total_samples: number; malicious: number; unique_iocs: number } | null>(null);
  const [loading, setLoading] = useState(true);
  const [showMalicious, setShowMalicious] = useState(false);

  useEffect(() => {
    Promise.all([api.getPayloads(50, false), api.getPayloadStats()]).then(([p, s]) => {
      setPayloads(p); setStats(s); setLoading(false);
    }).catch(() => setLoading(false));
  }, []);

  if (loading) return <div className="card"><h2 className="text-lg font-semibold mb-4 text-white">Payload Analysis</h2><div className="skeleton h-[200px] rounded" /></div>;

  const filtered = showMalicious ? payloads.filter((p) => p.is_malicious) : payloads;

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
      <div className="card">
        <h2 className="text-lg font-semibold mb-4 text-white">Payload Analysis</h2>
        {stats && (
          <div className="grid grid-cols-3 gap-4 mb-4">
            {[
              { label: 'Total Samples', value: stats.total_samples, color: 'text-blue-400' },
              { label: 'Malicious', value: stats.malicious, color: 'text-red-400' },
              { label: 'Unique IOCs', value: stats.unique_iocs, color: 'text-purple-400' },
            ].map((s) => (
              <div key={s.label} className="glass rounded-xl p-3 text-center border border-white/5">
                <div className={`text-2xl font-bold ${s.color}`}>{s.value}</div>
                <div className="text-[10px] text-gray-500 uppercase tracking-wider">{s.label}</div>
              </div>
            ))}
          </div>
        )}
        <div className="flex items-center gap-2 mb-3">
          <motion.button
            whileHover={{ scale: 1.02 }} whileTap={{ scale: 0.98 }}
            onClick={() => setShowMalicious(!showMalicious)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium glass border transition-all ${showMalicious ? 'border-red-500/50 text-red-300' : 'border-white/10 text-gray-400'}`}
          >
            {showMalicious ? 'Showing Malicious Only' : 'All Samples'}
          </motion.button>
        </div>
        {filtered.length === 0 ? (
          <div className="text-center py-8 text-gray-500">
            <motion.div animate={{ y: [0, -5, 0] }} transition={{ duration: 3, repeat: Infinity }} className="text-4xl mb-2">🔬</motion.div>
            <p>No payload samples captured yet.</p>
            <p className="text-xs mt-2 text-gray-600">Uploads and commands to honeypots are scanned here.</p>
          </div>
        ) : (
          <div className="space-y-2">
            {filtered.map((p, i) => (
              <motion.div
                key={p.id} initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }}
                transition={{ delay: i * 0.03 }}
                className={`glass rounded-xl p-3 border-l-4 ${p.is_malicious ? 'border-red-500/50' : 'border-white/10'} ${p.is_malicious ? 'bg-gradient-to-r from-red-500/10 to-transparent' : ''}`}
              >
                <div className="flex items-center gap-2 mb-1">
                  <span className="font-mono text-xs text-gray-300 truncate">{p.file_hash_sha256.slice(0, 20)}...</span>
                  {p.is_malicious && <span className="px-1.5 py-0.5 rounded text-[10px] bg-red-500/20 text-red-300">MALICIOUS</span>}
                  <span className="text-xs text-gray-500 ml-auto">{p.honeypot}</span>
                </div>
                <div className="text-xs text-gray-500">
                  From: {p.src_ip} | Size: {(p.file_size / 1024).toFixed(1)} KB
                  {p.filename && <> | File: {p.filename}</>}
                </div>
                {p.yara_matches.length > 0 && (
                  <div className="flex flex-wrap gap-1 mt-1">
                    {p.yara_matches.map((y) => (
                      <span key={y} className="px-1 py-0.5 rounded text-[10px] bg-orange-500/20 text-orange-300">{y}</span>
                    ))}
                  </div>
                )}
                {p.iocs.length > 0 && (
                  <div className="mt-1 text-[10px] text-gray-600 truncate">
                    IOCs: {p.iocs.slice(0, 3).join(', ')}
                    {p.iocs.length > 3 && <> +{p.iocs.length - 3} more</>}
                  </div>
                )}
              </motion.div>
            ))}
          </div>
        )}
      </div>
    </motion.div>
  );
}
