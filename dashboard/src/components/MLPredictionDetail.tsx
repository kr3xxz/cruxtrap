import React, { useMemo } from 'react';
import { motion } from 'framer-motion';
import { useNavigate } from 'react-router-dom';
import type { PredictionDetail as PredictionDetailType } from '../types';
import MLProbabilityDistribution from './MLProbabilityDistribution';
import MLAnalystRecommendations from './MLAnalystRecommendations';

const CLASS_COLORS: Record<string, string> = {
  brute_force: '#ef4444', sql_injection: '#f59e0b', port_scan: '#3b82f6',
  scanning: '#3b82f6', anomaly: '#ef4444',
  credential_capture: '#8b5cf6', malware_delivery: '#dc2626', command_injection: '#f97316',
  exploitation: '#ef4444', reconnaissance: '#6b7280',
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#ef4444', high: '#f97316', medium: '#f59e0b', low: '#3b82f6', info: '#6b7280',
};

const CATEGORY_COLORS: Record<string, string> = {
  time: '#3b82f6', connection: '#10b981', honeypot: '#8b5cf6', event_type: '#f59e0b',
  credential: '#ec4899', payload: '#f97316', raw: '#6b7280', historical: '#06b6d4', other: '#6b7280',
};

interface Props {
  detail: PredictionDetailType;
}

export default function MLPredictionDetail({ detail }: Props) {
  const navigate = useNavigate();
  const attackColor = CLASS_COLORS[detail.attack_type] || '#6b7280';
  const severityColor = SEVERITY_COLORS[detail.severity] || '#6b7280';
  const ts = detail.timestamp ? new Date(detail.timestamp).toLocaleString() : '';

  const topFeatures = useMemo(() => {
    return [...detail.feature_contributions].sort((a, b) => Math.abs(b.impact) - Math.abs(a.impact));
  }, [detail.feature_contributions]);

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      className="space-y-3"
    >
      <div className="glass rounded-xl p-3 border border-white/[0.05]">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
          <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
            <div className="text-[8px] text-gray-600 uppercase">Attack Type</div>
            <div className="text-xs font-mono mt-0.5" style={{ color: attackColor }}>
              {detail.attack_type.replace(/_/g, ' ')}
            </div>
          </div>
          <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
            <div className="text-[8px] text-gray-600 uppercase">Confidence</div>
            <div className="text-xs font-mono text-white mt-0.5">{(detail.confidence * 100).toFixed(1)}%</div>
          </div>
          <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
            <div className="text-[8px] text-gray-600 uppercase">Severity</div>
            <div className="text-xs font-mono mt-0.5" style={{ color: severityColor }}>
              {detail.severity.toUpperCase()}
            </div>
          </div>
          <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
            <div className="text-[8px] text-gray-600 uppercase">Stage</div>
            <div className="text-xs font-mono text-cyan-300 mt-0.5">{detail.attack_stage.replace(/_/g, ' ')}</div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 mt-2 text-[9px] text-gray-600">
          <span>IP: {detail.src_ip}</span>
          {detail.dst_ip && detail.dst_ip !== 'unknown' && <><span>·</span><span>Dst: {detail.dst_ip}</span></>}
          <span>·</span><span>Honeypot: {detail.honeypot}</span>
        </div>

        <div className="flex flex-wrap gap-2 mt-3 pt-3 border-t border-white/[0.06]">
          {!detail.orphaned && detail.session_id && (
            <button
              onClick={() => navigate(`/sessions/${detail.session_id}?prediction=${detail.id}`)}
              className="px-3 py-1.5 bg-cyan-600/80 hover:bg-cyan-500 rounded-lg text-white text-xs flex items-center gap-1.5 transition-all"
            >
              <span>&#9654;</span> Replay Session
            </button>
          )}
          {!detail.orphaned && detail.investigation_id && (
            <button
              onClick={() => navigate(`/investigation/${detail.investigation_id}`)}
              className="px-3 py-1.5 bg-blue-600/80 hover:bg-blue-500 rounded-lg text-white text-xs flex items-center gap-1.5 transition-all"
            >
              Open Investigation
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <MLProbabilityDistribution distribution={detail.probability_distribution} predictedClass={detail.attack_type} />
        <MLAnalystRecommendations recommendation={detail.analyst_recommendation} />
      </div>

      {detail.mitre_tactics.length > 0 && (
        <div className="glass rounded-xl p-3 border border-white/[0.05]">
          <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2">MITRE ATT&CK Mapping</div>
          <div className="flex flex-wrap gap-1.5">
            {detail.mitre_tactics.map((t) => (
              <span key={t} className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-red-500/10 text-red-400 border border-red-500/20">
                {t}
              </span>
            ))}
            {detail.mitre_techniques.map((t) => (
              <span key={t} className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-purple-500/10 text-purple-400 border border-purple-500/20">
                {t}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Behavior Evolution Timeline */}
      {(detail.prediction_evolution && detail.prediction_evolution.length > 0) && (
        <div className="glass rounded-xl p-3 border border-white/[0.05]">
          <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2">Behavior Evolution</div>
          <div className="space-y-2">
            {detail.prediction_evolution.slice(-10).map((entry, i) => (
              <div key={i} className="flex items-center gap-2 text-[10px]">
                <div className="w-2 h-2 rounded-full shrink-0"
                  style={{
                    backgroundColor: entry.stage === detail.behavior_stage ? '#22d3ee' : '#6b7280',
                    opacity: i < detail.prediction_evolution!.length - 1 ? 0.4 : 1,
                  }}
                />
                <span className="w-24 font-mono text-gray-400 truncate">{entry.stage.replace(/_/g, ' ')}</span>
                <div className="flex-1 h-1.5 rounded-full bg-white/[0.04] overflow-hidden">
                  <div
                    className="h-full rounded-full transition-all"
                    style={{
                      width: `${entry.confidence * 100}%`,
                      backgroundColor: entry.confidence > 0.7 ? '#22d3ee' : entry.confidence > 0.3 ? '#f59e0b' : '#6b7280',
                    }}
                  />
                </div>
                <span className="w-10 text-right font-mono text-gray-500">{(entry.confidence * 100).toFixed(0)}%</span>
                <span className="text-gray-600 w-8 text-right">e{entry.event_count}</span>
              </div>
            ))}
          </div>
          {detail.behavior_stage && (
            <div className="mt-2 pt-2 border-t border-white/[0.06] flex items-center gap-2 text-[9px]">
              <span className="text-gray-600">Current stage:</span>
              <span className="text-cyan-300 font-mono">{detail.behavior_stage.replace(/_/g, ' ')}</span>
              <span className="text-gray-600">|</span>
              <span className="text-gray-600">Confidence:</span>
              <span className="text-white font-mono">{(detail.behavior_stage_confidence || 0 * 100).toFixed(1)}%</span>
              {detail.predicted_next_stage && (
                <>
                  <span className="text-gray-600">|</span>
                  <span className="text-gray-600">Next predicted:</span>
                  <span className="text-purple-400 font-mono">{detail.predicted_next_stage.replace(/_/g, ' ')}</span>
                </>
              )}
            </div>
          )}
        </div>
      )}

      {topFeatures.length > 0 && (
        <div className="glass rounded-xl p-3 border border-white/[0.05]">
          <div className="flex items-center justify-between mb-2">
            <span className="text-[9px] text-gray-600 uppercase tracking-wider">Feature Impact (SHAP)</span>
            <div className="flex gap-2 text-[8px]">
              <span className="text-red-400">→ attack</span>
              <span className="text-blue-400">→ normal</span>
            </div>
          </div>
          <div className="space-y-1 max-h-[240px] overflow-y-auto custom-scrollbar">
            {topFeatures.slice(0, 15).map((fv, i) => {
              const pct = Math.min(Math.abs(fv.impact) * 2, 100);
              const catColor = CATEGORY_COLORS[fv.category] || '#6b7280';
              return (
                <div key={fv.feature} className="flex items-center gap-2 text-[10px]">
                  <span className="w-5 text-right text-gray-600 font-mono">{i + 1}.</span>
                  <div className="flex items-center gap-1 flex-1 min-w-0">
                    <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: catColor }} />
                    <span className="truncate text-gray-300">{fv.feature.replace(/_/g, ' ')}</span>
                  </div>
                  <div className="w-28 h-2.5 rounded-full bg-white/[0.04] overflow-hidden relative">
                    {fv.impact >= 0 ? (
                      <motion.div
                        initial={{ width: 0 }}
                        animate={{ width: `${pct}%` }}
                        className="h-full rounded-full bg-gradient-to-r from-red-500/80 to-red-500"
                        style={{ marginLeft: `${100 - pct}%` }}
                      />
                    ) : (
                      <motion.div
                        initial={{ width: 0 }}
                        animate={{ width: `${pct}%` }}
                        className="h-full rounded-full bg-gradient-to-r from-blue-500 to-blue-500/80"
                      />
                    )}
                  </div>
                  <span className="w-14 text-right font-mono" style={{ color: fv.impact >= 0 ? '#ef4444' : '#3b82f6' }}>
                    {fv.impact >= 0 ? '+' : ''}{fv.impact.toFixed(3)}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div className="glass rounded-xl p-3 border border-white/[0.05]">
        <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-1">Explanation</div>
        <p className="text-[10px] text-gray-400 leading-relaxed">{detail.explanation_plain}</p>
        {detail.session_id && (
          <p className="text-[9px] text-gray-600 mt-1">Session: {detail.session_id}</p>
        )}
      </div>
    </motion.div>
  );
}
