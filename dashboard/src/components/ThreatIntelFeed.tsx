import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { api } from '../api/client';

export default function ThreatIntelFeed() {
  const [bundle, setBundle] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.getSTIX().then((data) => {
      setBundle(data.bundle);
      setLoading(false);
    }).catch(() => setLoading(false));
  }, []);

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className="card"
    >
      <h2 className="text-lg font-semibold mb-4 text-white">STIX Threat Intelligence Feed</h2>
      {loading ? (
        <div className="flex items-center justify-center h-[200px]">
          <div className="skeleton rounded w-full h-full" />
        </div>
      ) : bundle ? (
        <div>
          <div className="mb-4 flex items-center gap-4 text-sm text-gray-500">
            <span className="glass px-2 py-1 rounded text-xs">Type: {bundle.type}</span>
            <span className="glass px-2 py-1 rounded text-xs">Objects: {bundle.objects?.length || 0}</span>
          </div>
          <div className="overflow-x-auto custom-scrollbar">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-gray-500 border-b border-white/10">
                  <th className="text-left py-2 uppercase tracking-wider text-[10px]">Type</th>
                  <th className="text-left py-2 uppercase tracking-wider text-[10px]">Name</th>
                  <th className="text-left py-2 uppercase tracking-wider text-[10px]">ID</th>
                </tr>
              </thead>
              <tbody>
                {(bundle.objects || []).map((obj: any, i: number) => (
                  <motion.tr
                    key={i}
                    initial={{ opacity: 0, x: -10 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ delay: i * 0.02 }}
                    className="border-b border-white/5 hover:bg-white/[0.02] transition-colors"
                  >
                    <td className="py-2">
                      <span className="glass px-1.5 py-0.5 rounded text-xs text-gray-300">{obj.type}</span>
                    </td>
                    <td className="py-2 text-gray-200">{obj.name || obj.value || '—'}</td>
                    <td className="py-2 text-gray-500 font-mono text-xs">{obj.id}</td>
                  </motion.tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="text-center py-10 text-gray-500">
          <motion.div
            animate={{ y: [0, -5, 0] }}
            transition={{ duration: 3, repeat: Infinity }}
            className="text-4xl mb-2"
          >
            🌐
          </motion.div>
          <p>No STIX data available</p>
        </div>
      )}
    </motion.div>
  );
}
