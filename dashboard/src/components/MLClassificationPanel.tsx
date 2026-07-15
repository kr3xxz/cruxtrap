import React, { useEffect, useState, useMemo, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { api } from '../api/client';
import { usePolling } from '../hooks/usePolling';
import type { ModelInfo, ModelHealth, PredictionDetail } from '../types';
import MLModelOverview from './MLModelOverview';
import MLHealthDashboard from './MLHealthDashboard';
import MLFeatureImportance from './MLFeatureImportance';
import MLTimeline from './MLTimeline';
import MLPredictionDetail from './MLPredictionDetail';

const CLASS_COLORS: Record<string, string> = {
  brute_force: '#ef4444', sql_injection: '#f59e0b', port_scan: '#3b82f6',
  scanning: '#3b82f6', anomaly: '#ef4444',
  credential_capture: '#8b5cf6', malware_delivery: '#dc2626', command_injection: '#f97316',
  exploitation: '#ef4444', reconnaissance: '#6b7280',
};

function ClassificationBadge({ attackType, size = 'sm' }: { attackType: string; size?: 'sm' | 'md' }) {
  const color = CLASS_COLORS[attackType] || '#6b7280';
  return (
    <span
      className={`inline-flex items-center gap-1 rounded font-mono ${
        size === 'sm' ? 'text-[9px] px-1 py-0.5' : 'text-xs px-2 py-1'
      }`}
      style={{ backgroundColor: `${color}18`, color, border: `1px solid ${color}30` }}
    >
      <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: color }} />
      {attackType.replace(/_/g, ' ')}
    </span>
  );
}

function PredictionFeedCard({
  pred,
  selected,
  onSelect,
}: {
  pred: PredictionDetail;
  selected: boolean;
  onSelect: (id: string) => void;
}) {
  const color = CLASS_COLORS[pred.attack_type] || '#6b7280';
  const ts = pred.timestamp ? new Date(pred.timestamp).toLocaleTimeString() : '';

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      className={`glass rounded-xl p-3 border cursor-pointer transition-all ${
        selected ? 'border-cyan-500/40 bg-cyan-500/5' : 'border-white/[0.05] hover:border-white/[0.1]'
      }`}
      onClick={() => onSelect(pred.id)}
    >
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 min-w-0 flex-1">
          <span className="text-[9px] font-mono text-gray-600 truncate">{pred.honeypot}</span>
          <span className="text-gray-700">·</span>
          <span className="text-[9px] text-gray-500 truncate">{pred.event_type.replace(/_/g, ' ')}</span>
          {pred.is_anomaly && <span className="text-[8px] text-red-500 font-mono">⚠ ANOM</span>}
        </div>
        <ClassificationBadge attackType={pred.attack_type} />
      </div>
      <div className="flex items-center justify-between mt-1">
        <span className="text-[10px] font-mono text-gray-400 truncate">{pred.src_ip}</span>
        <span className="text-[9px] font-mono text-gray-600">{ts}</span>
      </div>
      <div className="flex items-center gap-1.5 mt-1">
        <div className="flex-1 h-1 rounded-full bg-white/[0.04] overflow-hidden">
          <motion.div
            initial={{ width: 0 }}
            animate={{ width: `${pred.confidence * 100}%` }}
            className="h-full rounded-full"
            style={{ background: `linear-gradient(90deg, ${color}66, ${color})` }}
            transition={{ duration: 0.5 }}
          />
        </div>
        <span className="text-[8px] text-gray-600 font-mono w-9 text-right">{(pred.confidence * 100).toFixed(0)}%</span>
      </div>
    </motion.div>
  );
}

export default function MLClassificationPanel() {
  const [modelInfo, setModelInfo] = useState<ModelInfo | null>(null);
  const [health, setHealth] = useState<ModelHealth | null>(null);
  const [predictions, setPredictions] = useState<PredictionDetail[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [attackFilter, setAttackFilter] = useState<string>('');

  const fetchModelInfo = useCallback(async () => {
    try {
      const info = await api.getModelInfo();
      setModelInfo(info);
      setLoading(false);
    } catch {
      setLoading(false);
    }
  }, []);

  const fetchHealth = useCallback(async () => {
    try {
      setHealth(await api.getMLHealth());
    } catch { /* ignore */ }
  }, []);

  const fetchPredictions = useCallback(async () => {
    try {
      setPredictions(await api.getMLPredictions(50, attackFilter || undefined));
    } catch { /* ignore */ }
  }, [attackFilter]);

  useEffect(() => { fetchModelInfo(); }, [fetchModelInfo]);
  useEffect(() => { fetchHealth(); }, [fetchHealth]);
  useEffect(() => { fetchPredictions(); }, [fetchPredictions]);

  usePolling(fetchHealth, 30000);
  usePolling(fetchPredictions, 15000);

  const selectedPrediction = useMemo(
    () => predictions.find((p) => p.id === selectedId) || null,
    [predictions, selectedId],
  );

  const attackTypeCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    predictions.forEach((p) => {
      counts[p.attack_type] = (counts[p.attack_type] || 0) + 1;
    });
    return Object.entries(counts).sort(([, a], [, b]) => b - a);
  }, [predictions]);

  const distinctAttackTypes = useMemo(() => {
    return Array.from(new Set(predictions.map((p) => p.attack_type).filter(Boolean))) as string[];
  }, [predictions]);

  if (loading) {
    return (
      <div className="card">
        <h2 className="text-lg font-semibold mb-4 text-white">ML Classification Engine</h2>
        <div className="skeleton h-[400px] w-full rounded-xl" />
      </div>
    );
  }

  if (!modelInfo || !modelInfo.loaded) {
    return (
      <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="card">
        <h2 className="text-lg font-semibold mb-4 text-white">ML Classification Engine</h2>
        <div className="text-center py-10 text-gray-500">
          <p>ML model not loaded.</p>
          <p className="text-[10px] mt-2 text-gray-600">Run <code className="glass px-1 rounded text-gray-300">python -m ml.train</code> to train the model.</p>
        </div>
      </motion.div>
    );
  }

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="space-y-4">
      <MLModelOverview model={modelInfo} />
      {health && <MLHealthDashboard health={health} />}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 space-y-4">
          <div className="card">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-white">Recent Predictions</h3>
              <div className="flex items-center gap-2">
                <select
                  value={attackFilter}
                  onChange={(e) => setAttackFilter(e.target.value)}
                  className="input text-[10px] py-0.5 w-auto"
                >
                  <option value="">All types</option>
                  {distinctAttackTypes.map((t) => (
                    <option key={t} value={t}>{t.replace(/_/g, ' ')}</option>
                  ))}
                </select>
                <span className="text-[9px] text-gray-600 font-mono">{predictions.length} events</span>
              </div>
            </div>

            <div className="space-y-1.5 max-h-[500px] overflow-y-auto custom-scrollbar">
              {predictions.length > 0 ? (
                predictions.slice(0, 30).map((p) => (
                  <PredictionFeedCard key={p.id} pred={p} selected={p.id === selectedId} onSelect={setSelectedId} />
                ))
              ) : (
                <div className="text-center py-8 text-gray-600">
                  <div className="text-3xl mb-2">🧠</div>
                  <p className="text-[10px]">No predictions available</p>
                </div>
              )}
            </div>
          </div>

          {selectedPrediction && (
            <div className="card">
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-sm font-semibold text-white">Prediction Detail</h3>
                <button
                  onClick={() => setSelectedId(null)}
                  className="text-[9px] text-gray-600 hover:text-white"
                >
                  Close
                </button>
              </div>
              <MLPredictionDetail detail={selectedPrediction} />
            </div>
          )}
        </div>

        <div className="space-y-4">
          <MLFeatureImportance features={modelInfo.feature_importance} />

          <div className="card">
            <h3 className="text-sm font-semibold text-white mb-3">Attack Type Distribution</h3>
            <div className="space-y-1.5">
              {attackTypeCounts.slice(0, 8).map(([type, count]) => {
                const maxCount = attackTypeCounts[0]?.[1] || 1;
                const color = CLASS_COLORS[type] || '#6b7280';
                return (
                  <div key={type} className="flex items-center gap-2 text-[10px]">
                    <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: color }} />
                    <span className="flex-1 text-gray-400 truncate">{type.replace(/_/g, ' ')}</span>
                    <div className="w-16 h-2 rounded-full bg-white/[0.04] overflow-hidden">
                      <motion.div
                        initial={{ width: 0 }}
                        animate={{ width: `${(count / maxCount) * 100}%` }}
                        className="h-full rounded-full"
                        style={{ backgroundColor: color }}
                        transition={{ duration: 0.5 }}
                      />
                    </div>
                    <span className="w-8 text-right text-gray-500 font-mono">{count}</span>
                  </div>
                );
              })}
              {attackTypeCounts.length === 0 && (
                <div className="text-center py-4 text-gray-600 text-[10px]">No classification data</div>
              )}
            </div>
          </div>

          <MLTimeline predictions={predictions} />
        </div>
      </div>
    </motion.div>
  );
}
