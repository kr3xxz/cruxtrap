import React from 'react';
import { motion } from 'framer-motion';
import type { CanaryEvent, WSMessage } from '../types';

interface Props {
  events: CanaryEvent[];
  wsEvents: WSMessage[];
}

export default function CanaryAlerts({ events, wsEvents }: Props) {
  const wsCanaryEvents = wsEvents
    .filter((m) => m.type === 'canary_triggered')
    .map((m) => m.data as unknown as CanaryEvent);

  const all = [...wsCanaryEvents, ...events].slice(0, 50);

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className="card"
    >
      <h2 className="text-lg font-semibold mb-4 text-white flex items-center gap-2">
        Canary Alerts
        {all.some((e) => e.is_triggered) && (
          <motion.span
            animate={{ opacity: [1, 0.4, 1] }}
            transition={{ duration: 2, repeat: Infinity }}
            className="text-[10px] px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 border border-red-500/30"
          >
            ● LIVE
          </motion.span>
        )}
      </h2>

      {all.length === 0 ? (
        <div className="text-center py-10 text-gray-500">
          <motion.div
            animate={{ y: [0, -5, 0] }}
            transition={{ duration: 3, repeat: Infinity }}
            className="text-4xl mb-2"
          >
            🦜
          </motion.div>
          <p>No canary tokens triggered yet.</p>
          <p className="text-xs mt-2 text-gray-600">Canary tokens are deployed in FTP, HTTP, and SMB honeypots.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {all.map((e, i) => (
            <motion.div
              key={e.id || i}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: i * 0.03 }}
              whileHover={{ scale: 1.005, x: 2 }}
              className={`glass rounded-xl border-l-4 p-4 ${
                e.is_triggered
                  ? 'border-red-500/50 bg-gradient-to-r from-red-500/10 to-transparent'
                  : 'border-white/10'
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-2">
                  <motion.span
                    animate={e.is_triggered ? { rotate: [0, 10, -10, 0] } : {}}
                    transition={{ duration: 1, repeat: Infinity }}
                    className="text-lg"
                  >
                    {e.is_triggered ? '🔥' : '🟢'}
                  </motion.span>
                  <span className="font-medium text-white">{e.token_type}</span>
                </div>
                {e.is_triggered && (
                  <span className="badge-critical">TRIGGERED</span>
                )}
              </div>
              <div className="text-xs text-gray-500 font-mono mb-1">{e.token}</div>
              <div className="text-sm text-gray-300">
                {e.location} <span className="text-gray-600">on</span> {e.honeypot}
              </div>
              {e.description && (
                <div className="text-xs text-gray-500 mt-1">{e.description}</div>
              )}
              {e.triggered_by_ip && (
                <div className="text-xs text-red-300 mt-2">
                  Triggered by: {e.triggered_by_ip}
                  {e.triggered_at && ` at ${new Date(e.triggered_at).toLocaleString()}`}
                </div>
              )}
            </motion.div>
          ))}
        </div>
      )}
    </motion.div>
  );
}
