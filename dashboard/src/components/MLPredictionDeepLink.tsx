import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { useParams, useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import type { PredictionDetail } from '../types';

function EvidenceDrawer({ prediction, onClose }: { prediction: PredictionDetail; onClose: () => void }) {
  return (
    <motion.div
      initial={{ x: '100%' }}
      animate={{ x: 0 }}
      exit={{ x: '100%' }}
      transition={{ type: 'spring', damping: 30, stiffness: 300 }}
      className="fixed right-0 top-0 h-full w-full max-w-lg bg-gray-900/95 backdrop-blur-xl border-l border-gray-700/50 shadow-2xl z-50 overflow-y-auto"
    >
      <div className="p-6 space-y-6">
        <div className="flex justify-between items-center">
          <h2 className="text-lg font-semibold text-white">Evidence Drawer</h2>
          <button onClick={onClose} className="text-gray-400 hover:text-white text-xl">&times;</button>
        </div>

        {prediction.explanation_plain && (
          <div className="glass rounded-xl p-4">
            <h3 className="text-sm font-medium text-gray-300 mb-2">Analyst Explanation</h3>
            <p className="text-sm text-gray-400">{prediction.explanation_plain}</p>
          </div>
        )}

        {prediction.evidence_chain && prediction.evidence_chain.length > 0 && (
          <div className="glass rounded-xl p-4">
            <h3 className="text-sm font-medium text-gray-300 mb-2">Evidence Chain</h3>
            <div className="space-y-2">
              {prediction.evidence_chain.map((ev, i) => (
                <div key={i} className="flex items-start gap-2 text-sm">
                  <span className="text-cyan-400 mt-0.5">&#9679;</span>
                  <div>
                    <p className="text-gray-200">{ev.evidence}</p>
                    <p className="text-gray-500 text-xs">{ev.contributes_to} (confidence: {(ev.value * 100).toFixed(0)}%)</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {prediction.feature_contributions && prediction.feature_contributions.length > 0 && (
          <div className="glass rounded-xl p-4">
            <h3 className="text-sm font-medium text-gray-300 mb-2">Feature Importance (SHAP)</h3>
            <div className="space-y-1">
              {prediction.feature_contributions.slice(0, 10).map((f, i) => (
                <div key={i} className="flex items-center gap-2 text-sm">
                  <span className="text-gray-400 w-32 truncate" title={f.feature}>{f.feature}</span>
                  <div className="flex-1 bg-gray-700 rounded-full h-2">
                    <div
                      className={`h-2 rounded-full ${f.impact > 0 ? 'bg-red-500' : 'bg-blue-500'}`}
                      style={{ width: `${Math.min(Math.abs(f.impact) * 100, 100)}%` }}
                    />
                  </div>
                  <span className="text-gray-500 w-16 text-right">{f.impact.toFixed(3)}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {prediction.mitre_tactics && prediction.mitre_tactics.length > 0 && (
          <div className="glass rounded-xl p-4">
            <h3 className="text-sm font-medium text-gray-300 mb-2">MITRE ATT&CK</h3>
            <div className="flex flex-wrap gap-2">
              {prediction.mitre_tactics.map((t, i) => (
                <span key={i} className="px-2 py-1 bg-blue-500/20 text-blue-300 rounded text-xs">{t}</span>
              ))}
              {prediction.mitre_techniques.map((t, i) => (
                <span key={i} className="px-2 py-1 bg-purple-500/20 text-purple-300 rounded text-xs">{t}</span>
              ))}
            </div>
          </div>
        )}

        {prediction.attack_type && (
          <div className="glass rounded-xl p-4">
            <h3 className="text-sm font-medium text-gray-300 mb-2">ML Analysis</h3>
            <div className="grid grid-cols-2 gap-3 text-sm">
              <div><span className="text-gray-500">Model:</span> <span className="text-gray-200">{prediction.model_used}</span></div>
              <div><span className="text-gray-500">Stage:</span> <span className="text-gray-200">{prediction.behavior_stage || prediction.attack_stage}</span></div>
              <div><span className="text-gray-500">Next Stage:</span> <span className="text-gray-200">{prediction.predicted_next_stage || 'N/A'}</span></div>
              <div><span className="text-gray-500">Risk Score:</span> <span className="text-gray-200">{prediction.risk_score?.toFixed(3)}</span></div>
            </div>
          </div>
        )}
      </div>
    </motion.div>
  );
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
  medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  low: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  info: 'bg-gray-500/20 text-gray-300 border-gray-500/30',
};

export default function MLPredictionDeepLink() {
  const { predictionId } = useParams<{ predictionId: string }>();
  const navigate = useNavigate();
  const [prediction, setPrediction] = useState<PredictionDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showEvidence, setShowEvidence] = useState(false);

  useEffect(() => {
    if (!predictionId) return;
    setLoading(true);
    setError(null);
    api.getMLPredictionDetail(predictionId)
      .then(setPrediction)
      .catch((e) => setError(e.message || 'Prediction not found'))
      .finally(() => setLoading(false));
  }, [predictionId]);

  if (loading) {
    return (
      <div className="flex items-center justify-center py-20">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-cyan-400" />
      </div>
    );
  }

  if (error || !prediction) {
    return (
      <div className="glass rounded-xl p-8 text-center">
        <div className="text-4xl mb-4">🔍</div>
        <h2 className="text-xl font-semibold text-white mb-2">Prediction Not Found</h2>
        <p className="text-gray-400 mb-4">{error || 'This prediction may have expired or been removed.'}</p>
        <button onClick={() => navigate('/')} className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 rounded-lg text-white text-sm">
          Return to Dashboard
        </button>
      </div>
    );
  }

  const severityColor = SEVERITY_COLORS[prediction.severity] || SEVERITY_COLORS.info;

  return (
    <div className="space-y-6">
      {/* Breadcrumb */}
      <div className="flex items-center gap-2 text-sm text-gray-500 mb-2">
        <button onClick={() => navigate('/')} className="hover:text-cyan-400">Dashboard</button>
        <span>/</span>
        <button onClick={() => window.location.hash = 'ml'} className="hover:text-cyan-400">ML</button>
        <span>/</span>
        <span className="text-gray-300">{prediction.id.slice(0, 12)}...</span>
      </div>

      {/* Header */}
      <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="glass rounded-xl p-6">
        <div className="flex items-start justify-between mb-4">
          <div>
            <div className="flex items-center gap-3 mb-2">
              <span className={`px-3 py-1 rounded-full text-sm font-medium border ${severityColor}`}>
                {prediction.severity.toUpperCase()}
              </span>
              <h1 className="text-2xl font-bold text-white">{prediction.attack_type.replace(/_/g, ' ')}</h1>
            </div>
            <p className="text-gray-400 text-sm">
              {prediction.honeypot.toUpperCase()} · {prediction.event_type} · {prediction.timestamp?.slice(0, 19).replace('T', ' ')}
            </p>
          </div>
          <div className="text-right">
            <div className="text-3xl font-bold text-white">{(prediction.confidence * 100).toFixed(0)}%</div>
            <div className="text-xs text-gray-500">Confidence</div>
          </div>
        </div>

        {/* Stats Grid */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
          <div className="glass rounded-lg p-3">
            <div className="text-xs text-gray-500">Source IP</div>
            <div className="text-sm font-mono text-cyan-300">{prediction.src_ip}</div>
          </div>
          <div className="glass rounded-lg p-3">
            <div className="text-xs text-gray-500">Attack Stage</div>
            <div className="text-sm text-gray-200">{prediction.behavior_stage || prediction.attack_stage}</div>
          </div>
          {prediction.session_id && (
            <div className="glass rounded-lg p-3">
              <div className="text-xs text-gray-500">Session ID</div>
              <div className="text-sm font-mono text-gray-200 truncate">{prediction.session_id.slice(0, 16)}...</div>
            </div>
          )}
          {prediction.campaign_id && (
            <div className="glass rounded-lg p-3">
              <div className="text-xs text-gray-500">Campaign ID</div>
              <div className="text-sm font-mono text-gray-200 truncate">{prediction.campaign_id.slice(0, 16)}...</div>
            </div>
          )}
          {prediction.investigation_id && (
            <div className="glass rounded-lg p-3">
              <div className="text-xs text-gray-500">Investigation ID</div>
              <div className="text-sm font-mono text-gray-200 truncate">{prediction.investigation_id.slice(0, 16)}...</div>
            </div>
          )}
        </div>

        {/* Action Buttons */}
        <div className="flex flex-wrap gap-3">
          {prediction.session_id && (
            <button
              onClick={() => navigate(`/sessions/${prediction.session_id}?prediction=${prediction.id}`)}
              className="px-4 py-2 bg-cyan-600/80 hover:bg-cyan-500 rounded-lg text-white text-sm flex items-center gap-2 transition-all"
            >
              <span>&#9654;</span> Replay Session
            </button>
          )}
          {prediction.campaign_id && (
            <button
              onClick={() => navigate(`/campaign/${prediction.campaign_id}?from=ml&prediction=${prediction.id}`)}
              className="px-4 py-2 bg-purple-600/80 hover:bg-purple-500 rounded-lg text-white text-sm flex items-center gap-2 transition-all"
            >
              Open Campaign
            </button>
          )}
          {prediction.investigation_id && (
            <button
              onClick={() => navigate(`/investigation/${prediction.investigation_id}`)}
              className="px-4 py-2 bg-blue-600/80 hover:bg-blue-500 rounded-lg text-white text-sm flex items-center gap-2 transition-all"
            >
              Open Investigation
            </button>
          )}
          <button
            onClick={() => {
              if (prediction.session_id) {
                navigate(`/sessions/${prediction.session_id}?prediction=${prediction.id}&highlight=${prediction.timeline_position || 0}`);
              }
            }}
            className="px-4 py-2 bg-emerald-600/80 hover:bg-emerald-500 rounded-lg text-white text-sm flex items-center gap-2 transition-all"
          >
            Jump To Timeline
          </button>
          <button
            onClick={() => setShowEvidence(true)}
            className="px-4 py-2 bg-amber-600/80 hover:bg-amber-500 rounded-lg text-white text-sm flex items-center gap-2 transition-all"
          >
            View Evidence
          </button>
          {prediction.event_ids && prediction.event_ids.length > 0 && (
            <button
              onClick={() => window.open(`/api/attacks/${prediction.event_ids[0]}`, '_blank')}
              className="px-4 py-2 bg-gray-600/80 hover:bg-gray-500 rounded-lg text-white text-sm flex items-center gap-2 transition-all"
            >
              View Raw Event
            </button>
          )}
        </div>
      </motion.div>

      {/* Behavior Evolution */}
      {prediction.stage_history && prediction.stage_history.length > 0 && (
        <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.1 }} className="glass rounded-xl p-6">
          <h2 className="text-lg font-semibold text-white mb-4">Behavior Stage Progression</h2>
          <div className="space-y-3">
            {prediction.stage_history.map((stage, i) => (
              <div key={i} className="flex items-center gap-4">
                <div className={`w-3 h-3 rounded-full ${i === prediction.stage_history!.length - 1 ? 'bg-cyan-400 animate-pulse' : 'bg-gray-600'}`} />
                <div className="flex-1">
                  <div className="flex justify-between items-center">
                    <span className="text-sm font-medium text-gray-200">{stage.stage.replace(/_/g, ' ')}</span>
                    <span className="text-xs text-gray-500">{(stage.confidence * 100).toFixed(0)}%</span>
                  </div>
                  <div className="bg-gray-700 rounded-full h-1.5 mt-1">
                    <div className="bg-cyan-500 h-1.5 rounded-full" style={{ width: `${stage.confidence * 100}%` }} />
                  </div>
                  <div className="text-xs text-gray-500 mt-0.5">
                    {stage.transition} · {stage.event_count} events · {stage.timestamp?.slice(0, 19)?.replace('T', ' ')}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </motion.div>
      )}

      {/* Attacker Profile */}
      {prediction.attacker_profile && (
        <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.2 }} className="glass rounded-xl p-6">
          <h2 className="text-lg font-semibold text-white mb-4">Attacker Profile</h2>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
            <div className="glass rounded-lg p-3">
              <div className="text-gray-500">Type</div>
              <div className="text-gray-200 font-medium">{prediction.attacker_profile.attacker_type}</div>
            </div>
            <div className="glass rounded-lg p-3">
              <div className="text-gray-500">Skill Level</div>
              <div className="text-gray-200 font-medium">{prediction.attacker_profile.skill_level}</div>
            </div>
            <div className="glass rounded-lg p-3">
              <div className="text-gray-500">Automation Confidence</div>
              <div className="text-gray-200 font-medium">{(prediction.attacker_profile.automation_confidence * 100).toFixed(0)}%</div>
            </div>
            <div className="glass rounded-lg p-3">
              <div className="text-gray-500">Likely Tool</div>
              <div className="text-gray-200 font-medium">{prediction.attacker_profile.likely_tool}</div>
            </div>
          </div>
          {prediction.attacker_profile.estimated_objectives?.length > 0 && (
            <div className="mt-4">
              <div className="text-sm text-gray-500 mb-2">Estimated Objectives</div>
              <div className="flex flex-wrap gap-2">
                {prediction.attacker_profile.estimated_objectives.map((obj, i) => (
                  <span key={i} className="px-2 py-1 bg-red-500/20 text-red-300 rounded text-xs">{obj}</span>
                ))}
              </div>
            </div>
          )}
        </motion.div>
      )}

      {/* MITRE */}
      {(prediction.mitre_tactics?.length > 0 || prediction.mitre_techniques?.length > 0) && (
        <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.3 }} className="glass rounded-xl p-6">
          <h2 className="text-lg font-semibold text-white mb-4">MITRE ATT&CK Mapping</h2>
          <div className="flex flex-wrap gap-2">
            {prediction.mitre_tactics.map((t, i) => (
              <span key={i} className="px-3 py-1.5 bg-blue-500/20 text-blue-300 rounded-lg text-sm border border-blue-500/30">{t}</span>
            ))}
            {prediction.mitre_techniques.map((t, i) => (
              <span key={i} className="px-3 py-1.5 bg-purple-500/20 text-purple-300 rounded-lg text-sm border border-purple-500/30">{t}</span>
            ))}
          </div>
        </motion.div>
      )}

      {/* Evidence Drawer */}
      {showEvidence && (
        <EvidenceDrawer prediction={prediction} onClose={() => setShowEvidence(false)} />
      )}
    </div>
  );
}
