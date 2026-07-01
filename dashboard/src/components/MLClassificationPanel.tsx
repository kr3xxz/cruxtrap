import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { api } from '../api/client';
import type { ModelInfo } from '../types';

export default function MLClassificationPanel() {
  const [modelInfo, setModelInfo] = useState<ModelInfo | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.getModelInfo().then((info) => {
      setModelInfo(info);
      setLoading(false);
    }).catch(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="card">
        <h2 className="text-lg font-semibold mb-4 text-white">ML Classification</h2>
        <div className="flex items-center justify-center h-[200px]">
          <div className="skeleton rounded w-full h-full" />
        </div>
      </div>
    );
  }

  if (!modelInfo || !modelInfo.loaded) {
    return (
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        className="card"
      >
        <h2 className="text-lg font-semibold mb-4 text-white">ML Classification</h2>
        <div className="text-center py-10 text-gray-500">
          <motion.div
            animate={{ y: [0, -5, 0] }}
            transition={{ duration: 3, repeat: Infinity }}
            className="text-4xl mb-2"
          >
            🧠
          </motion.div>
          <p>ML model not loaded.</p>
          <p className="text-xs mt-2 text-gray-600">
            Run <code className="glass px-1 rounded text-gray-300">python -m ml.train</code> to train the model.
          </p>
        </div>
      </motion.div>
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className="space-y-6"
    >
      <div className="card">
        <h2 className="text-lg font-semibold mb-4 text-white">ML Model Performance</h2>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
          {[
            { label: 'Accuracy', value: `${(modelInfo.accuracy * 100).toFixed(1)}%`, color: 'text-green-400' },
            { label: 'Classes', value: modelInfo.classes.length, color: 'text-blue-400' },
            { label: 'Features', value: modelInfo.feature_importance.length, color: 'text-yellow-400' },
            { label: 'Model Ready', value: modelInfo.loaded ? '✓' : '✗', color: modelInfo.loaded ? 'text-green-400' : 'text-red-400' },
          ].map((stat, i) => (
            <motion.div
              key={stat.label}
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ delay: i * 0.05 }}
              className="glass rounded-xl p-4 text-center border border-white/5"
            >
              <div className={`text-3xl font-bold ${stat.color}`}>
                {typeof stat.value === 'number' ? stat.value : stat.value}
              </div>
              <div className="text-xs text-gray-500 mt-1 uppercase tracking-wider">{stat.label}</div>
            </motion.div>
          ))}
        </div>
      </div>

      <div className="card">
        <h3 className="text-md font-semibold mb-4 text-white">Per-Class Metrics</h3>
        <div className="overflow-x-auto custom-scrollbar">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-gray-500 border-b border-white/10">
                <th className="text-left py-2 uppercase tracking-wider text-[10px]">Class</th>
                <th className="text-right py-2 uppercase tracking-wider text-[10px]">Precision</th>
                <th className="text-right py-2 uppercase tracking-wider text-[10px]">Recall</th>
                <th className="text-right py-2 uppercase tracking-wider text-[10px]">F1 Score</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(modelInfo.per_class_metrics).map(([cls, metrics], i) => (
                <motion.tr
                  key={cls}
                  initial={{ opacity: 0, x: -10 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ delay: i * 0.03 }}
                  className="border-b border-white/5 hover:bg-white/[0.02] transition-colors"
                >
                  <td className="py-2 text-gray-200">{cls}</td>
                  <td className="text-right py-2 text-gray-300">{(metrics.precision * 100).toFixed(1)}%</td>
                  <td className="text-right py-2 text-gray-300">{(metrics.recall * 100).toFixed(1)}%</td>
                  <td className="text-right py-2 text-gray-300">{(metrics.f1 * 100).toFixed(1)}%</td>
                </motion.tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <h3 className="text-md font-semibold mb-4 text-white">Top Features</h3>
        <div className="space-y-2">
          {modelInfo.feature_importance.slice(0, 15).map((f, i) => (
            <motion.div
              key={f.name}
              initial={{ opacity: 0, x: -10 }}
              animate={{ opacity: 1, x: 0 }}
              transition={{ delay: i * 0.03 }}
              className="flex items-center gap-3"
            >
              <span className="text-xs text-gray-600 w-6 text-right font-mono">{i + 1}.</span>
              <span className="text-sm text-gray-200 flex-1">{f.name}</span>
              <div className="flex-1 glass rounded h-4 overflow-hidden border border-white/5">
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${f.importance * 100}%` }}
                  transition={{ duration: 1, delay: i * 0.05 }}
                  className="bg-gradient-to-r from-blue-500 to-blue-400 h-full rounded"
                />
              </div>
              <span className="text-xs text-gray-500 w-16 text-right font-mono">
                {(f.importance * 100).toFixed(1)}%
              </span>
            </motion.div>
          ))}
        </div>
      </div>
    </motion.div>
  );
}
