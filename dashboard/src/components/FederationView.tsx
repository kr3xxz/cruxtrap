import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { api } from '../api/client';
import type { FederationPeer, Sighting } from '../types';

export default function FederationView() {
  const [peers, setPeers] = useState<FederationPeer[]>([]);
  const [sightings, setSightings] = useState<Sighting[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([api.getFederationPeers(), api.getSightings(30)]).then(([p, s]) => {
      setPeers(p); setSightings(s); setLoading(false);
    }).catch(() => setLoading(false));
  }, []);

  if (loading) return <div className="card"><h2 className="text-lg font-semibold mb-4 text-white">Federation</h2><div className="skeleton h-[200px] rounded" /></div>;

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
      <div className="card">
        <h2 className="text-lg font-semibold mb-4 text-white">Federation Peers</h2>
        {peers.length === 0 ? (
          <div className="text-center py-10 text-gray-500">
            <motion.div animate={{ y: [0, -5, 0] }} transition={{ duration: 3, repeat: Infinity }} className="text-4xl mb-2">🌐</motion.div>
            <p>No federation peers configured.</p>
            <p className="text-xs mt-2 text-gray-600">Add peers via the API to share sightings across honeypot instances.</p>
          </div>
        ) : (
          <div className="space-y-2">
            {peers.map((p, i) => (
              <motion.div
                key={p.id} initial={{ opacity: 0, x: -10 }} animate={{ opacity: 1, x: 0 }}
                transition={{ delay: i * 0.05 }} whileHover={{ scale: 1.005 }}
                className="glass rounded-xl p-3 border border-white/5 flex items-center justify-between"
              >
                <div>
                  <div className="flex items-center gap-2 mb-0.5">
                    <span className={`w-2 h-2 rounded-full ${p.is_active ? 'bg-green-500' : 'bg-gray-500'}`} />
                    <span className="font-medium text-white">{p.name}</span>
                    <span className="text-xs text-gray-500">{p.url}</span>
                  </div>
                  <div className="text-xs text-gray-600">
                    Sent: {p.total_sightings_sent} | Received: {p.total_sightings_received}
                    {p.last_seen && <> | Last: {new Date(p.last_seen).toLocaleString()}</>}
                  </div>
                </div>
              </motion.div>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <h2 className="text-lg font-semibold mb-4 text-white">Recent Sightings</h2>
        {sightings.length === 0 ? (
          <div className="text-center py-6 text-gray-500"><p>No sightings yet.</p></div>
        ) : (
          <div className="space-y-1">
            {sightings.map((s, i) => (
              <motion.div
                key={s.id} initial={{ opacity: 0 }} animate={{ opacity: 1 }}
                transition={{ delay: i * 0.02 }}
                className="glass rounded-lg p-2 border border-white/5 flex items-center gap-3 text-xs"
              >
                <span className="font-mono text-gray-200 w-32 truncate">{s.ip}</span>
                <span className="px-1.5 py-0.5 rounded bg-blue-500/20 text-blue-300">{s.attack_type}</span>
                <span className="text-gray-500">{s.honeypot}</span>
                <span className="text-gray-600">{s.source_peer}</span>
                <span className="ml-auto text-gray-600">{new Date(s.last_seen).toLocaleString()}</span>
              </motion.div>
            ))}
          </div>
        )}
      </div>
    </motion.div>
  );
}
