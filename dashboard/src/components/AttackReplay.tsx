import React, { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { api } from '../api/client';
import type { AttackEvent } from '../types';

export default function AttackReplay() {
  const [selectedEvent, setSelectedEvent] = useState<AttackEvent | null>(null);
  const [events, setEvents] = useState<AttackEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [filterHoneypot, setFilterHoneypot] = useState('');

  useEffect(() => {
    let cancelled = false;
    async function fetchEvents() {
      try {
        const params: Record<string, string> = { page_size: '50' };
        if (filterHoneypot) params.honeypot = filterHoneypot;
        const data = await api.getAttacks(params);
        if (!cancelled) setEvents(data.items.filter((e) => e.data?.command));
      } catch (err) {
        console.error('Failed to fetch session events:', err);
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    fetchEvents();
    return () => { cancelled = true; };
  }, [filterHoneypot]);

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className="card"
    >
      <h2 className="text-lg font-semibold mb-4 text-white">Session Replay</h2>
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-1">
          <div className="flex items-center gap-2 mb-2">
            <h3 className="text-sm font-medium text-gray-300">Session List</h3>
            <select
              value={filterHoneypot}
              onChange={(e) => setFilterHoneypot(e.target.value)}
              className="ml-auto text-[10px] bg-white/[0.04] border border-white/10 rounded px-1.5 py-0.5 text-gray-400"
            >
              <option value="">All</option>
              <option value="ssh">SSH</option>
              <option value="http">HTTP</option>
              <option value="ftp">FTP</option>
            </select>
          </div>
          {events.length === 0 ? (
            <div className="text-center py-8 text-gray-500">
              <p>No sessions to replay</p>
            </div>
          ) : (
            <div className="space-y-1 max-h-[500px] overflow-y-auto custom-scrollbar">
              {events.slice(0, 50).map((e) => (
                <motion.button
                  key={e.id}
                  initial={{ opacity: 0, x: -10 }}
                  animate={{ opacity: 1, x: 0 }}
                  whileHover={{ scale: 1.01, x: 2 }}
                  onClick={() => setSelectedEvent(e)}
                  className={`w-full text-left p-2 rounded text-xs border transition-all ${
                    selectedEvent?.id === e.id
                      ? 'glass border-blue-500/50'
                      : 'glass border-white/5 hover:border-white/20'
                  }`}
                >
                  <div className="font-mono text-gray-200">{e.src_ip}</div>
                  <div className="text-gray-500 truncate">{e.data?.command as string}</div>
                  <div className="text-gray-600">{new Date(e.timestamp).toLocaleTimeString()}</div>
                </motion.button>
              ))}
            </div>
          )}
        </div>
        <div className="lg:col-span-2">
          <h3 className="text-sm font-medium text-gray-300 mb-2">Replay Terminal</h3>
          <AnimatePresence mode="wait">
            {selectedEvent ? (
              <motion.div
                key={selectedEvent.id}
                initial={{ opacity: 0, scale: 0.95 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0, scale: 0.95 }}
                className="glass rounded-xl p-4 font-mono text-sm min-h-[400px] border border-white/5"
              >
                <div className="text-green-400 mb-2">
                  ── Session Replay: {selectedEvent.src_ip} ──
                </div>
                <div className="text-gray-400 mb-2">
                  Honeypot: {selectedEvent.honeypot} |
                  Type: {selectedEvent.event_type} |
                  Time: {new Date(selectedEvent.timestamp).toLocaleString()}
                </div>
                <div className="border-t border-white/5 my-2" />
                {selectedEvent.data?.command ? (
                  <div className="text-gray-200">
                    <span className="text-green-400">$ </span>
                    {selectedEvent.data.command as string}
                  </div>
                ) : (
                  <div className="text-gray-600">
                    No command data available for this session.
                  </div>
                )}
                {selectedEvent.raw && (
                  <div className="mt-4 text-gray-500 italic text-xs">
                    Raw: {selectedEvent.raw}
                  </div>
                )}
              </motion.div>
            ) : (
              <motion.div
                key="placeholder"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                className="glass rounded-xl p-4 font-mono text-sm min-h-[400px] flex items-center justify-center border border-white/5"
              >
                <div className="text-gray-600 text-center">
                  <motion.div
                    animate={{ y: [0, -5, 0] }}
                    transition={{ duration: 3, repeat: Infinity }}
                    className="text-3xl mb-2"
                  >
                    🎬
                  </motion.div>
                  Select a session from the list to replay
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </div>
    </motion.div>
  );
}
