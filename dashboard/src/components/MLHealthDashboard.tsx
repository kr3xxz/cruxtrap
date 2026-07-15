import React from 'react';
import { motion } from 'framer-motion';
import type { ModelHealth } from '../types';

export default function MLHealthDashboard({ health }: { health: ModelHealth }) {
  return (
    <div className="card">
      <h3 className="text-sm font-semibold text-white mb-3">Model Health</h3>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
        <div className="glass rounded-xl p-2 text-center border border-white/[0.04]">
          <div className="text-lg font-bold font-mono text-cyan-300">{health.prediction_count_24h}</div>
          <div className="text-[8px] text-gray-600 uppercase tracking-wider mt-0.5">Predictions (24h)</div>
        </div>
        <div className="glass rounded-xl p-2 text-center border border-white/[0.04]">
          <div className="text-lg font-bold font-mono" style={{ color: health.avg_confidence > 0.7 ? '#10b981' : health.avg_confidence > 0.4 ? '#f59e0b' : '#6b7280' }}>
            {(health.avg_confidence * 100).toFixed(1)}%
          </div>
          <div className="text-[8px] text-gray-600 uppercase tracking-wider mt-0.5">Avg Confidence</div>
        </div>
        <div className="glass rounded-xl p-2 text-center border border-white/[0.04]">
          <div className="text-lg font-bold font-mono text-yellow-300">{health.avg_inference_latency_ms.toFixed(2)}ms</div>
          <div className="text-[8px] text-gray-600 uppercase tracking-wider mt-0.5">Avg Latency</div>
        </div>
        <div className="glass rounded-xl p-2 text-center border border-white/[0.04]">
          <div className="text-lg font-bold font-mono" style={{ color: health.drift_score > 0.3 ? '#ef4444' : health.drift_score > 0.1 ? '#f59e0b' : '#10b981' }}>
            {(health.drift_score * 100).toFixed(1)}%
          </div>
          <div className="text-[8px] text-gray-600 uppercase tracking-wider mt-0.5">Drift Score</div>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4 mt-3">
        <div>
          <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-1.5">Confidence Distribution</div>
          <div className="space-y-1">
            {Object.entries(health.confidence_distribution).map(([bucket, count]) => {
              const total = Object.values(health.confidence_distribution).reduce((a, b) => a + b, 0);
              const pct = total > 0 ? (count / total) * 100 : 0;
              const colors: Record<string, string> = { low: '#3b82f6', medium: '#f59e0b', high: '#f97316', critical: '#ef4444' };
              return (
                <div key={bucket} className="flex items-center gap-2 text-[10px]">
                  <span className="w-14 text-gray-500 capitalize">{bucket}</span>
                  <div className="flex-1 h-2 rounded-full bg-white/[0.04] overflow-hidden">
                    <motion.div
                      initial={{ width: 0 }}
                      animate={{ width: `${pct}%` }}
                      className="h-full rounded-full"
                      style={{ backgroundColor: colors[bucket] || '#6b7280' }}
                      transition={{ duration: 0.5 }}
                    />
                  </div>
                  <span className="w-8 text-right text-gray-500 font-mono">{count}</span>
                </div>
              );
            })}
          </div>
        </div>

        <div>
          <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-1.5">Class Distribution</div>
          <div className="space-y-1 max-h-[120px] overflow-y-auto custom-scrollbar">
            {Object.entries(health.class_distribution).sort(([, a], [, b]) => b - a).map(([cls, count]) => {
              const total = Object.values(health.class_distribution).reduce((a, b) => a + b, 0);
              const pct = total > 0 ? (count / total) * 100 : 0;
              return (
                <div key={cls} className="flex items-center gap-2 text-[10px]">
                  <span className="flex-1 text-gray-400 truncate">{cls.replace(/_/g, ' ')}</span>
                  <div className="w-16 h-1.5 rounded-full bg-white/[0.04] overflow-hidden">
                    <motion.div
                      initial={{ width: 0 }}
                      animate={{ width: `${pct}%` }}
                      className="h-full rounded-full bg-gradient-to-r from-purple-500 to-pink-500"
                      transition={{ duration: 0.5 }}
                    />
                  </div>
                  <span className="w-6 text-right text-gray-500 font-mono">{count}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <div className="flex items-center gap-3 mt-3 text-[9px] text-gray-600">
        <span className={`flex items-center gap-1 ${health.ood_detected ? 'text-red-400' : 'text-green-400'}`}>
          <span className={`w-1.5 h-1.5 rounded-full ${health.ood_detected ? 'bg-red-400' : 'bg-green-400'}`} />
          OOD: {health.ood_samples_24h}
        </span>
        <span>Volume: {health.prediction_volume_per_hour}/hr</span>
        {health.last_drift_check && <span>Last drift check: {new Date(health.last_drift_check).toLocaleTimeString()}</span>}
      </div>
    </div>
  );
}
