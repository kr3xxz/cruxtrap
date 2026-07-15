import React from 'react';
import { motion } from 'framer-motion';
import type { ModelInfo } from '../types';

const statClass = 'glass rounded-xl p-3 text-center border border-white/5';

export default function MLModelOverview({ model }: { model: ModelInfo }) {
  const stats = [
    { label: 'Accuracy', value: `${(model.accuracy * 100).toFixed(1)}%`, color: 'text-green-400' },
    { label: 'Precision', value: `${(model.precision * 100).toFixed(1)}%`, color: 'text-cyan-400' },
    { label: 'Recall', value: `${(model.recall * 100).toFixed(1)}%`, color: 'text-blue-400' },
    { label: 'F1 Score', value: `${(model.f1_score * 100).toFixed(1)}%`, color: 'text-purple-400' },
    { label: 'ROC AUC', value: model.roc_auc ? `${(model.roc_auc * 100).toFixed(1)}%` : 'N/A', color: 'text-yellow-400' },
    { label: 'Inference', value: `${model.inference_time_ms.toFixed(2)}ms`, color: 'text-orange-400' },
    { label: 'Classes', value: model.classes.length, color: 'text-blue-400' },
    { label: 'Features', value: model.features_used, color: 'text-yellow-400' },
    { label: 'Samples', value: model.training_samples.toLocaleString(), color: 'text-green-400' },
    { label: 'Status', value: model.model_status, color: model.loaded ? 'text-green-400' : 'text-red-400' },
  ];

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-4">
        <div>
          <h2 className="text-lg font-semibold text-white">{model.model_name}</h2>
          <span className="text-[9px] text-gray-600 font-mono">v{model.model_version} · {model.model_type}</span>
        </div>
        <div className="flex items-center gap-2">
          <span className={`inline-flex items-center gap-1 text-[9px] font-mono px-2 py-0.5 rounded-full ${model.loaded ? 'bg-green-500/10 text-green-400 border border-green-500/20' : 'bg-red-500/10 text-red-400 border border-red-500/20'}`}>
            <span className={`w-1.5 h-1.5 rounded-full ${model.loaded ? 'bg-green-400' : 'bg-red-400'}`} />
            {model.loaded ? 'Active' : 'Inactive'}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
        {stats.map((stat, i) => (
          <motion.div
            key={stat.label}
            initial={{ opacity: 0, scale: 0.9 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ delay: i * 0.03 }}
            className={statClass}
          >
            <div className={`text-lg font-bold ${stat.color}`}>{stat.value}</div>
            <div className="text-[9px] text-gray-500 mt-0.5 uppercase tracking-wider">{stat.label}</div>
          </motion.div>
        ))}
      </div>

      {model.training_date && model.training_date !== 'Not Yet Evaluated' && (
        <div className="flex items-center gap-3 mt-3 text-[9px] text-gray-600">
          <span>Trained: {model.training_date}</span>
          <span>Dataset: {model.training_dataset}</span>
          {model.last_retrained && <span>Last retrain: {model.last_retrained}</span>}
        </div>
      )}
    </div>
  );
}
