import React from 'react';
import { motion } from 'framer-motion';
import type { AnalystRecommendation } from '../types';

interface Props {
  recommendation: AnalystRecommendation | null;
}

const PRIORITY_COLORS: Record<string, { bg: string; border: string; text: string; icon: string }> = {
  critical: { bg: 'bg-red-500/10', border: 'border-red-500/20', text: 'text-red-400', icon: '🚨' },
  high: { bg: 'bg-orange-500/10', border: 'border-orange-500/20', text: 'text-orange-400', icon: '⚠' },
  medium: { bg: 'bg-yellow-500/10', border: 'border-yellow-500/20', text: 'text-yellow-400', icon: '⚡' },
  low: { bg: 'bg-blue-500/10', border: 'border-blue-500/20', text: 'text-blue-400', icon: 'ℹ' },
  info: { bg: 'bg-gray-500/10', border: 'border-gray-500/20', text: 'text-gray-400', icon: '→' },
};

export default function MLAnalystRecommendations({ recommendation }: Props) {
  if (!recommendation) {
    return (
      <div className="glass rounded-xl p-3 border border-white/[0.05]">
        <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2">Analyst Recommendation</div>
        <div className="text-center py-4 text-gray-600 text-[10px]">No recommendation available</div>
      </div>
    );
  }

  const styles = PRIORITY_COLORS[recommendation.priority] || PRIORITY_COLORS.info;

  return (
    <motion.div
      initial={{ opacity: 0, x: -10 }}
      animate={{ opacity: 1, x: 0 }}
      className={`glass rounded-xl p-3 border ${styles.border} ${styles.bg}`}
    >
      <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2">Analyst Recommendation</div>
      <div className="flex items-start gap-2">
        <span className="text-sm">{styles.icon}</span>
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className={`text-[10px] font-semibold ${styles.text}`}>{recommendation.title}</span>
            <span className={`text-[8px] font-mono px-1.5 py-0.5 rounded-full ${styles.bg} ${styles.text} border ${styles.border}`}>
              {recommendation.priority.toUpperCase()}
            </span>
          </div>
          <p className="text-[10px] text-gray-400 leading-relaxed">{recommendation.description}</p>
          <div className="flex items-start gap-1.5 text-[9px] text-gray-500 mt-1 pt-1 border-t border-white/[0.04]">
            <span className="text-gray-600 shrink-0">→</span>
            <span>{recommendation.action}</span>
          </div>
        </div>
      </div>
    </motion.div>
  );
}
