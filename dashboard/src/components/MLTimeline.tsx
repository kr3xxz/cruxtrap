import React, { useMemo } from 'react';
import { motion } from 'framer-motion';
import type { PredictionDetail } from '../types';

interface Props {
  predictions: PredictionDetail[];
  maxItems?: number;
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#ef4444', high: '#f97316', medium: '#f59e0b', low: '#3b82f6', info: '#6b7280',
};

export default function MLTimeline({ predictions, maxItems = 10 }: Props) {
  const sorted = useMemo(() => {
    const withTime = predictions.filter((p) => p.timestamp);
    return withTime.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()).slice(0, maxItems);
  }, [predictions, maxItems]);

  if (sorted.length === 0) {
    return (
      <div className="glass rounded-xl p-3 border border-white/[0.05]">
        <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2">Timeline</div>
        <div className="text-center py-4 text-gray-600 text-[10px]">No events in timeline</div>
      </div>
    );
  }

  return (
    <div className="glass rounded-xl p-3 border border-white/[0.05]">
      <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-3">Prediction Timeline</div>
      <div className="space-y-1.5">
        {sorted.map((p, i) => {
          const color = SEVERITY_COLORS[p.severity] || '#6b7280';
          const ts = p.timestamp ? new Date(p.timestamp) : null;
          const timeStr = ts ? ts.toLocaleTimeString() : '';
          return (
            <motion.div
              key={p.id}
              initial={{ opacity: 0, x: -10 }}
              animate={{ opacity: 1, x: 0 }}
              transition={{ delay: i * 0.03 }}
              className="flex items-start gap-2 text-[10px]"
            >
              <div className="flex flex-col items-center">
                <div className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: color }} />
                {i < sorted.length - 1 && <div className="w-px flex-1 bg-white/[0.04] my-0.5" />}
              </div>
              <div className="flex-1 min-w-0 pb-1.5">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-gray-500">{timeStr}</span>
                  <span className={`text-[8px] font-mono px-1 py-0.5 rounded`} style={{ backgroundColor: `${color}18`, color, border: `1px solid ${color}30` }}>
                    {p.attack_type.replace(/_/g, ' ')}
                  </span>
                  <span className="text-gray-600 ml-auto">{(p.confidence * 100).toFixed(0)}%</span>
                </div>
                <div className="text-gray-600 mt-0.5 truncate">
                  {p.src_ip} → {p.honeypot} · {p.event_type.replace(/_/g, ' ')}
                </div>
              </div>
            </motion.div>
          );
        })}
      </div>
    </div>
  );
}
