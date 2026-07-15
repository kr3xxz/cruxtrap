import React, { useMemo } from 'react';
import { motion } from 'framer-motion';

interface FeatureItem {
  name?: string;
  feature?: string;
  importance?: number;
  mean_abs_shap?: number;
}

interface Props {
  features: FeatureItem[];
  maxItems?: number;
}

export default function MLFeatureImportance({ features, maxItems = 15 }: Props) {
  const sorted = useMemo(() => {
    const mapped = features.map((f) => ({
      name: f.name || f.feature || 'unknown',
      importance: f.importance ?? f.mean_abs_shap ?? 0,
    }));
    return mapped.sort((a, b) => b.importance - a.importance).slice(0, maxItems);
  }, [features, maxItems]);

  const maxImp = sorted[0]?.importance || 1;

  if (sorted.length === 0) {
    return (
      <div className="glass rounded-xl p-3 border border-white/[0.05]">
        <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2">Feature Importance</div>
        <div className="text-center py-4 text-gray-600 text-[10px]">No feature data available</div>
      </div>
    );
  }

  return (
    <div className="glass rounded-xl p-3 border border-white/[0.05]">
      <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2">Top {maxItems} Features</div>
      <div className="space-y-1">
        {sorted.map((f, i) => (
          <div key={f.name} className="flex items-center gap-2 text-[10px]">
            <span className="w-4 text-right text-gray-600 font-mono">{i + 1}</span>
            <span className="flex-1 truncate text-gray-300">{f.name.replace(/_/g, ' ')}</span>
            <div className="w-24 h-2 rounded-full bg-white/[0.04] overflow-hidden">
              <motion.div
                initial={{ width: 0 }}
                animate={{ width: `${(f.importance / maxImp) * 100}%` }}
                transition={{ duration: 1, delay: i * 0.03 }}
                className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-blue-500"
              />
            </div>
            <span className="w-12 text-right text-gray-500 font-mono">{(f.importance * 100).toFixed(1)}%</span>
          </div>
        ))}
      </div>
    </div>
  );
}
