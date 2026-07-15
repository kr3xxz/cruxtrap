import React from 'react';
import { motion } from 'framer-motion';
import type { PerClassProb } from '../types';

const CLASS_COLORS: Record<string, string> = {
  brute_force: '#ef4444', sql_injection: '#f59e0b', port_scan: '#3b82f6',
  credential_stuffing: '#8b5cf6', vulnerability_scan: '#06b6d4', botnet_beacon: '#10b981',
  directory_traversal: '#f97316', ransomware_probe: '#dc2626', data_exfiltration: '#ec4899',
  normal_traffic: '#6b7280', scanning: '#3b82f6', anomaly: '#ef4444',
  credential_capture: '#8b5cf6', malware_delivery: '#dc2626', command_injection: '#f97316',
  exploitation: '#ef4444', reconnaissance: '#6b7280',
};

interface Props {
  distribution: PerClassProb[];
  predictedClass: string;
}

export default function MLProbabilityDistribution({ distribution, predictedClass }: Props) {
  if (!distribution || distribution.length === 0) {
    return (
      <div className="glass rounded-xl p-3 border border-white/[0.05]">
        <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2">Probability Distribution</div>
        <div className="text-center py-4 text-gray-600 text-[10px]">No probability data available</div>
      </div>
    );
  }

  const sorted = [...distribution].sort((a, b) => b.probability - a.probability);
  const maxProb = sorted[0]?.probability || 1;

  return (
    <div className="glass rounded-xl p-3 border border-white/[0.05]">
      <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2">Probability Distribution</div>
      <div className="space-y-1">
        {sorted.map((p, i) => {
          const color = CLASS_COLORS[p.class_name] || '#6b7280';
          const isPredicted = p.class_name === predictedClass;
          return (
            <div key={p.class_name} className={`flex items-center gap-2 text-[10px] ${isPredicted ? 'opacity-100' : 'opacity-60'}`}>
              <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: color }} />
              <span className="flex-1 text-gray-300 truncate">{p.class_name.replace(/_/g, ' ')}</span>
              <div className="w-20 h-2 rounded-full bg-white/[0.04] overflow-hidden">
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${(p.probability / maxProb) * 100}%` }}
                  transition={{ duration: 0.5, delay: i * 0.03 }}
                  className="h-full rounded-full"
                  style={{ backgroundColor: color }}
                />
              </div>
              <span className={`w-12 text-right font-mono ${isPredicted ? 'text-white' : 'text-gray-500'}`}>
                {(p.probability * 100).toFixed(1)}%
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
