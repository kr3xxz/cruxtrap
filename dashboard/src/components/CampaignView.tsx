import React, { useState, useMemo, useCallback, useRef, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { useParams, useSearchParams, useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import type { Campaign, CampaignStats, ChangeFeedEntry } from '../types';

interface Props {
  campaigns: Campaign[];
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
}

const INVESTIGATION_STATUS_CONFIG: Record<string, { label: string; color: string; bg: string; border: string; dot: string }> = {
  new: { label: 'NEW', color: 'text-emerald-300', bg: 'bg-emerald-500/15', border: 'border-emerald-500/30', dot: 'bg-emerald-400' },
  active: { label: 'ACTIVE', color: 'text-blue-300', bg: 'bg-blue-500/15', border: 'border-blue-500/30', dot: 'bg-blue-400' },
  updated: { label: 'UPDATED', color: 'text-amber-300', bg: 'bg-amber-500/15', border: 'border-amber-500/30', dot: 'bg-amber-400' },
  stale: { label: 'STALE', color: 'text-gray-400', bg: 'bg-gray-500/15', border: 'border-gray-500/30', dot: 'bg-gray-400' },
  closed: { label: 'CLOSED', color: 'text-gray-600', bg: 'bg-gray-500/8', border: 'border-gray-500/15', dot: 'bg-gray-600' },
  merged: { label: 'MERGED', color: 'text-purple-300', bg: 'bg-purple-500/15', border: 'border-purple-500/30', dot: 'bg-purple-400' },
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'text-red-400 bg-red-500/15 border-red-500/30',
  high: 'text-orange-400 bg-orange-500/15 border-orange-500/30',
  medium: 'text-yellow-400 bg-yellow-500/15 border-yellow-500/30',
  low: 'text-blue-400 bg-blue-500/15 border-blue-500/30',
  info: 'text-gray-400 bg-gray-500/15 border-gray-500/30',
};

const HONEYPOT_ICONS: Record<string, string> = { ssh: '🔐', http: '🌐', ftp: '📂', databases: '🗃️', unknown: '❓' };

const STATUS_LIFECYCLE_OPTIONS = ['investigation', 'contained', 'resolved', 'monitoring', 'closed'];

const FILTER_OPTIONS = {
  status: [
    { value: 'all', label: 'All Statuses' },
    { value: 'active_new', label: '🟢 Active / New' },
    { value: 'updated', label: '🟡 Updated' },
    { value: 'new', label: '🆕 New' },
    { value: 'stale_closed', label: '⚪ Archived' },
    { value: 'closed', label: '⚫ Closed' },
  ],
  risk: [
    { value: 'all', label: 'All Risk' },
    { value: 'critical', label: '🔴 Critical' },
    { value: 'high', label: '🟠 High' },
    { value: 'medium', label: '🟡 Medium' },
    { value: 'low', label: '🟢 Low' },
  ],
  time: [
    { value: 'all', label: 'Any Time' },
    { value: '1', label: 'Last Hour' },
    { value: '6', label: 'Last 6 Hours' },
    { value: '24', label: 'Last 24 Hours' },
    { value: '72', label: 'Last 3 Days' },
    { value: '168', label: 'Last 7 Days' },
  ],
};

function ageDisplay(seconds: number): string {
  if (seconds < 10) return 'just now';
  if (seconds < 60) return `${seconds}s`;
  const mins = Math.floor(seconds / 60);
  if (mins < 60) return `${mins}m ${seconds % 60}s`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ${mins % 60}m`;
  const days = Math.floor(hours / 24);
  return `${days}d`;
}

function formatTime(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch { return iso; }
}

function formatDate(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleDateString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  } catch { return iso; }
}

function riskBar(score: number) {
  const pct = Math.min(100, Math.max(0, score * 100));
  const color = score >= 0.8 ? 'bg-red-500' : score >= 0.6 ? 'bg-orange-500' : score >= 0.4 ? 'bg-yellow-500' : score >= 0.2 ? 'bg-blue-500' : 'bg-gray-500';
  return { pct, color };
}

function InvestigationCard({ campaign, isNewest, onNavigate }: { campaign: Campaign; isNewest: boolean; onNavigate?: (tab: string, params?: Record<string, string>) => void }) {
  const [expanded, setExpanded] = useState(false);
  const [lifecycle, setLifecycle] = useState(campaign.investigation_status === 'new' ? 'investigation' : campaign.investigation_status === 'closed' ? 'closed' : 'investigation');
  const [justUpdated, setJustUpdated] = useState(false);
  const [pulse, setPulse] = useState(false);
  const cardRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (campaign.investigation_status === 'updated' || campaign.investigation_status === 'new') {
      setJustUpdated(true);
      setPulse(true);
      const t1 = setTimeout(() => setPulse(false), 3000);
      const t2 = setTimeout(() => setJustUpdated(false), 15000);
      return () => { clearTimeout(t1); clearTimeout(t2); };
    }
  }, [campaign.last_activity]);

  useEffect(() => {
    if (isNewest && cardRef.current) {
      cardRef.current.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  }, [isNewest]);

  const handleStatusChange = useCallback(async (newStatus: string) => {
    setLifecycle(newStatus);
    try {
      await api.updateCampaignStatus(campaign.id, newStatus);
    } catch { /* ignore */ }
  }, [campaign.id]);

  const invStatus = INVESTIGATION_STATUS_CONFIG[campaign.investigation_status] || INVESTIGATION_STATUS_CONFIG.active;
  const severityClass = SEVERITY_COLORS[campaign.severity] || SEVERITY_COLORS.info;
  const risk = riskBar(campaign.risk_score);
  const behaviorPct = Math.min(100, campaign.behavior_score * 100);

  const feed = campaign.change_feed || [];
  const phases = campaign.phases || [];
  const tools = campaign.tools_detected || [];
  const objectives = campaign.objectives || [];
  const mitreTechs = campaign.mitre_techniques || [];

  return (
    <motion.div
      ref={cardRef}
      layout
      initial={{ opacity: 0, y: 30, scale: 0.97 }}
      animate={{
        opacity: 1, y: 0, scale: 1,
        boxShadow: justUpdated ? ['0 0 0 rgba(0,245,255,0)', '0 0 30px rgba(0,245,255,0.2)', '0 0 0 rgba(0,245,255,0)'] : undefined,
      }}
      transition={{ duration: 0.4, ease: 'easeOut' }}
      className={`glass rounded-2xl border border-white/[0.06] overflow-hidden ${pulse ? 'ring-2 ring-cyan-400/40' : ''}`}
    >
      {/* Header bar */}
      <div
        className="px-5 py-3.5 flex items-start justify-between gap-3 cursor-pointer hover:bg-white/[0.02] transition-colors"
        onClick={() => setExpanded(!expanded)}
      >
        <div className="flex-1 min-w-0 space-y-1.5">
          {/* Row 1: Investigation ID + Status + Time */}
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-[10px] font-bold text-cyan-300 tracking-wider">
              {campaign.investigation_id || 'INV-PENDING'}
            </span>
            <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold ${invStatus.bg} ${invStatus.color} ${invStatus.border} border flex items-center gap-1`}>
              <span className={`w-1.5 h-1.5 rounded-full ${invStatus.dot} ${justUpdated ? 'animate-ping' : ''}`} />
              {justUpdated && campaign.investigation_status === 'new' ? 'NEW' : justUpdated ? 'UPDATED' : invStatus.label}
            </span>
            {justUpdated && (
              <motion.span
                initial={{ opacity: 0, scale: 0.5 }}
                animate={{ opacity: 1, scale: 1 }}
                className="text-[9px] font-mono text-amber-300 bg-amber-500/10 px-1.5 py-0.5 rounded border border-amber-500/20"
              >
                Just Updated
              </motion.span>
            )}
            {campaign.severity !== 'info' && (
              <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold ${severityClass} border`}>
                {campaign.severity.toUpperCase()}
              </span>
            )}
          </div>

          {/* Row 2: Title + Attacker IP */}
          <div className="flex items-center gap-2 flex-wrap">
            <h3 className="text-sm font-semibold text-white truncate max-w-[300px]">{campaign.name}</h3>
            <span
              className="font-mono text-[11px] text-gray-300 hover:text-cyan-300 cursor-pointer transition-colors"
              onClick={(e) => { e.stopPropagation(); onNavigate?.('dossier', { ip: campaign.attacker_ip }); }}
            >
              {campaign.attacker_ip}
            </span>
            {campaign.multi_ip_linked && campaign.attacker_ips && campaign.attacker_ips.length > 1 && (
              <span className="text-[9px] text-purple-300 bg-purple-500/10 px-1.5 py-0.5 rounded font-mono border border-purple-500/20">
                +{campaign.attacker_ips.length - 1}
              </span>
            )}
          </div>

          {/* Row 3: Timestamps + Activity */}
          <div className="flex items-center gap-3 text-[10px] font-mono text-gray-500 flex-wrap">
            <span>Started: <span className="text-gray-300">{formatTime(campaign.start_time)}</span></span>
            <span>Last: <span className="text-gray-300">{campaign.last_activity_age || formatTime(campaign.last_activity)}</span></span>
            <span className="text-cyan-400/70">Age: {ageDisplay(campaign.age_seconds)}</span>
          </div>

          {/* Row 4: Summary chips */}
          <div className="flex items-center gap-2 flex-wrap text-[9px] font-mono">
            {campaign.objective && campaign.objective !== 'Unknown' && (
              <span className="text-purple-300 bg-purple-500/8 px-1.5 py-0.5 rounded border border-purple-500/10">
                🎯 {campaign.objective.length > 40 ? campaign.objective.slice(0, 40) + '…' : campaign.objective}
              </span>
            )}
            {campaign.honeypots_touched.map(h => (
              <span key={h} className="text-gray-400 bg-white/[0.03] px-1.5 py-0.5 rounded border border-white/[0.06]">
                {HONEYPOT_ICONS[h] || '🖥️'} {h}
              </span>
            ))}
          </div>

          {/* Row 5: Score bars */}
          <div className="grid grid-cols-3 gap-3 pt-1">
            <div>
              <div className="flex justify-between text-[8px] text-gray-600 font-mono mb-0.5">
                <span>Risk</span><span>{(campaign.risk_score * 100).toFixed(0)}%</span>
              </div>
              <div className="h-1 rounded-full bg-[rgba(0,245,255,0.05)] overflow-hidden">
                <motion.div initial={{ width: 0 }} animate={{ width: `${risk.pct}%` }} transition={{ duration: 0.8 }} className={`h-full rounded-full ${risk.color}`} />
              </div>
            </div>
            <div>
              <div className="flex justify-between text-[8px] text-gray-600 font-mono mb-0.5">
                <span>Behavior</span><span>{behaviorPct.toFixed(0)}%</span>
              </div>
              <div className="h-1 rounded-full bg-[rgba(0,245,255,0.05)] overflow-hidden">
                <motion.div initial={{ width: 0 }} animate={{ width: `${behaviorPct}%` }} transition={{ duration: 0.8 }} className="h-full rounded-full bg-cyan-500" />
              </div>
            </div>
            <div>
              <div className="flex justify-between text-[8px] text-gray-600 font-mono mb-0.5">
                <span>Confidence</span><span>{(campaign.severity_score * 100).toFixed(0)}%</span>
              </div>
              <div className="h-1 rounded-full bg-[rgba(0,245,255,0.05)] overflow-hidden">
                <motion.div initial={{ width: 0 }} animate={{ width: `${campaign.severity_score * 100}%` }} transition={{ duration: 0.8 }} className="h-full rounded-full bg-violet-500" />
              </div>
            </div>
          </div>
        </div>

        {/* Right: Counts + Expand */}
        <div className="flex flex-col items-end gap-1.5 shrink-0">
          <div className="flex items-center gap-2 text-[10px] font-mono text-gray-500">
            <span title="Sessions">{campaign.session_ids.length} 📝</span>
            <span title="Commands">{campaign.command_count} ⌨️</span>
            <span title="Files">{campaign.file_count} 📄</span>
          </div>
          <div className="flex items-center gap-1 text-[10px] font-mono text-gray-500">
            <span title="Credentials">{campaign.credential_count} 🔑</span>
            <span title="Payloads">{campaign.payload_count} 📦</span>
          </div>
          <div className="flex items-center gap-2 mt-1">
            <select
              value={lifecycle}
              onChange={(e) => handleStatusChange(e.target.value)}
              className="input text-[9px] w-auto font-mono py-0.5"
              onClick={(e) => e.stopPropagation()}
            >
              {STATUS_LIFECYCLE_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>{opt.toUpperCase()}</option>
              ))}
            </select>
            <span className="text-gray-600 text-sm">{expanded ? '▲' : '▼'}</span>
          </div>
        </div>
      </div>

      {/* Expanded Details */}
      <AnimatePresence>
        {expanded && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            className="overflow-hidden border-t border-white/[0.04]"
          >
            <div className="p-5 space-y-4">
              {/* Investigation Summary */}
              {campaign.summary && (
                <div className="glass rounded-xl p-3.5 border border-white/[0.04]">
                  <div className="text-[9px] text-gray-600 font-mono tracking-wider uppercase mb-1.5">Investigation Summary</div>
                  <p className="text-[11px] text-gray-300 leading-relaxed">{campaign.summary}</p>
                </div>
              )}

              {/* Key Metrics */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
                {[
                  { label: 'Risk Score', value: `${(campaign.risk_score * 100).toFixed(0)}%`, color: risk.color.replace('bg-', 'text-') },
                  { label: 'Behavior Score', value: `${behaviorPct.toFixed(0)}%`, color: 'text-cyan-300' },
                  { label: 'Confidence', value: `${(campaign.severity_score * 100).toFixed(0)}%`, color: 'text-violet-300' },
                  { label: 'Coherence', value: `${((campaign.coherence || 0) * 100).toFixed(0)}%`, color: 'text-emerald-300' },
                  { label: 'Events', value: campaign.event_count.toString(), color: 'text-gray-200' },
                  { label: 'Sessions', value: campaign.session_ids.length.toString(), color: 'text-gray-200' },
                  { label: 'Commands', value: campaign.command_count.toString(), color: 'text-yellow-300' },
                  { label: 'Files', value: campaign.file_count.toString(), color: 'text-orange-300' },
                ].map(m => (
                  <div key={m.label} className="glass rounded-lg p-2.5 text-center border border-white/[0.04]">
                    <div className="text-[8px] text-gray-600 font-mono tracking-wider">{m.label}</div>
                    <div className={`text-sm font-bold font-mono ${m.color}`}>{m.value}</div>
                  </div>
                ))}
              </div>

              {/* Grid: Honeypots + Tools + Objectives */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="glass rounded-xl p-3 border border-white/[0.04]">
                  <div className="text-[9px] text-gray-600 font-mono uppercase mb-2">Honeypots</div>
                  <div className="flex flex-wrap gap-1.5">
                    {campaign.honeypots_touched.map(h => (
                      <span key={h} className="glass-inset px-2 py-0.5 rounded text-[10px] font-mono text-gray-300 flex items-center gap-1">{HONEYPOT_ICONS[h] || '🖥️'} {h}</span>
                    ))}
                  </div>
                </div>
                <div className="glass rounded-xl p-3 border border-white/[0.04]">
                  <div className="text-[9px] text-gray-600 font-mono uppercase mb-2">Tools ({tools.length})</div>
                  <div className="flex flex-wrap gap-1.5">
                    {tools.map(t => (
                      <span key={t} className="px-1.5 py-0.5 rounded text-[9px] font-mono border text-yellow-300 bg-yellow-500/10 border-yellow-500/20">{t}</span>
                    ))}
                  </div>
                </div>
                <div className="glass rounded-xl p-3 border border-white/[0.04]">
                  <div className="text-[9px] text-gray-600 font-mono uppercase mb-2">Objectives</div>
                  <div className="flex flex-wrap gap-1.5">
                    {objectives.length > 0 ? objectives.map(o => (
                      <span key={o} className="px-1.5 py-0.5 rounded text-[9px] font-mono border text-cyan-300 bg-cyan-500/10 border-cyan-500/20">{typeof o === 'string' ? o.replace(/_/g, ' ') : ''}</span>
                    )) : <span className="text-[9px] text-gray-600">No objectives detected</span>}
                  </div>
                </div>
              </div>

              {/* MITRE Techniques */}
              {mitreTechs.length > 0 && (
                <div className="glass rounded-xl p-3 border border-white/[0.04]">
                  <div className="text-[9px] text-gray-600 font-mono uppercase mb-2">MITRE Techniques ({mitreTechs.length})</div>
                  <div className="flex flex-wrap gap-1.5">
                    {mitreTechs.map(t => (
                      <span key={t} className="px-1.5 py-0.5 rounded text-[9px] font-mono border text-red-300 bg-red-500/10 border-red-500/20">{t}</span>
                    ))}
                  </div>
                </div>
              )}

              {/* Attack Phases + Gantt */}
              {phases.length > 0 && (
                <div className="glass rounded-xl p-3 border border-white/[0.04]">
                  <div className="text-[9px] text-gray-600 font-mono uppercase mb-2">Kill Chain ({phases.length} phases)</div>
                  <div className="flex flex-wrap gap-1.5 mb-2">
                    {phases.map(p => (
                      <span key={p} className="px-1.5 py-0.5 rounded text-[9px] font-mono border text-purple-300 bg-purple-500/10 border-purple-500/20">
                        {typeof p === 'string' ? p.replace(/_/g, ' ') : String(p)}
                      </span>
                    ))}
                  </div>
                  <div className="flex gap-0.5 h-2 rounded-full overflow-hidden bg-[rgba(0,245,255,0.03)]">
                    {phases.map((p, i) => (
                      <motion.div
                        key={p}
                        initial={{ width: 0 }}
                        animate={{ width: `${100 / phases.length}%` }}
                        className="h-full"
                        style={{ background: `hsl(${260 + i * 20}, 70%, 55%)` }}
                        title={typeof p === 'string' ? p.replace(/_/g, ' ') : String(p)}
                      />
                    ))}
                  </div>
                </div>
              )}

              {/* Change Feed */}
              {feed.length > 0 && (
                <div className="glass rounded-xl p-3 border border-white/[0.04]">
                  <div className="text-[9px] text-gray-600 font-mono uppercase mb-2">Change Feed ({feed.length} events)</div>
                  <div className="max-h-48 overflow-y-auto custom-scrollbar space-y-1">
                    {feed.map((entry: ChangeFeedEntry, i: number) => (
                      <motion.div
                        key={i}
                        initial={{ opacity: 0, x: -10 }}
                        animate={{ opacity: 1, x: 0 }}
                        transition={{ delay: i * 0.03 }}
                        className="flex items-center gap-2 text-[10px] font-mono py-0.5"
                      >
                        <span className="text-gray-600 w-12 shrink-0">{formatTime(entry.timestamp)}</span>
                        <span className="w-1.5 h-1.5 rounded-full bg-cyan-500/40 shrink-0" />
                        <span className={entry.type === 'system' ? 'text-cyan-300' : entry.type === 'command' ? 'text-yellow-300' : 'text-gray-300'}>
                          {entry.event}
                        </span>
                      </motion.div>
                    ))}
                  </div>
                </div>
              )}

              {/* Behaviour Timeline */}
              {campaign.timeline.length > 0 && (
                <div className="glass rounded-xl p-3 border border-white/[0.04]">
                  <div className="text-[9px] text-gray-600 font-mono uppercase mb-2">Behaviour Timeline</div>
                  <div className="space-y-1">
                    {campaign.timeline.map((t, i) => (
                      <motion.div
                        key={i}
                        initial={{ opacity: 0, x: -5 }}
                        animate={{ opacity: 1, x: 0 }}
                        transition={{ delay: i * 0.02 }}
                        className="flex items-center gap-2"
                      >
                        <div className="flex flex-col items-center">
                          <div className={`w-2 h-2 rounded-full ${t.attack_type && t.attack_type !== 'unknown' ? 'bg-red-400' : 'bg-gray-600'}`} />
                          {i < campaign.timeline.length - 1 && <div className="w-px h-3 bg-gray-700" />}
                        </div>
                        <div className="flex-1 flex items-center gap-2 text-[10px] font-mono py-0.5">
                          <span className="text-gray-500 w-14 shrink-0">{formatTime(t.timestamp)}</span>
                          <span className="text-gray-400">{HONEYPOT_ICONS[t.honeypot] || '🖥️'}</span>
                          <span className="text-gray-300">{typeof t.event_type === 'string' ? t.event_type.replace(/_/g, ' ') : ''}</span>
                          {typeof t.attack_type === 'string' && t.attack_type !== 'unknown' && (
                            <span className="text-[8px] text-red-300 bg-red-500/10 px-1 rounded border border-red-500/20">
                              {t.attack_type.replace(/_/g, ' ')}
                            </span>
                          )}
                        </div>
                      </motion.div>
                    ))}
                  </div>
                </div>
              )}

              {/* Session IDs */}
              {campaign.session_ids.length > 0 && (
                <div className="glass rounded-xl p-3 border border-white/[0.04]">
                  <div className="text-[9px] text-gray-600 font-mono uppercase mb-2">Sessions ({campaign.session_ids.length})</div>
                  <div className="flex flex-wrap gap-1.5">
                    {campaign.session_ids.slice(0, 30).map(sid => (
                      <span
                        key={sid}
                        className="text-[8px] font-mono text-gray-500 bg-white/[0.03] px-1.5 py-0.5 rounded border border-white/[0.04] cursor-pointer hover:text-cyan-300"
                        onClick={() => onNavigate?.('sessions', { session_id: sid })}
                      >
                        {sid.slice(0, 12)}…
                      </span>
                    ))}
                    {campaign.session_ids.length > 30 && (
                      <span className="text-[8px] text-gray-600">+{campaign.session_ids.length - 30} more</span>
                    )}
                  </div>
                </div>
              )}

              {/* Analyst Actions */}
              <div className="flex flex-wrap gap-2 pt-1">
                <button onClick={() => onNavigate?.('sessions', { session_id: campaign.session_ids[0] })} className="text-[9px] font-mono px-2.5 py-1 rounded glass-inset text-cyan-300 hover:bg-cyan-500/10 transition-colors border border-cyan-500/20">
                  ▶ Open Replay
                </button>
                <button onClick={() => onNavigate?.('dossier', { ip: campaign.attacker_ip })} className="text-[9px] font-mono px-2.5 py-1 rounded glass-inset text-gray-300 hover:bg-white/5 transition-colors border border-white/[0.08]">
                  👤 View Attacker
                </button>
                <button onClick={() => { navigator.clipboard.writeText(campaign.investigation_id); }} className="text-[9px] font-mono px-2.5 py-1 rounded glass-inset text-gray-300 hover:bg-white/5 transition-colors border border-white/[0.08]">
                  📋 Copy ID
                </button>
                <button onClick={() => { navigator.clipboard.writeText(JSON.stringify(campaign, null, 2)); }} className="text-[9px] font-mono px-2.5 py-1 rounded glass-inset text-gray-300 hover:bg-white/5 transition-colors border border-white/[0.08]">
                  📤 Export JSON
                </button>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </motion.div>
  );
}

export default function CampaignView({ campaigns, onNavigate }: Props) {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [filters, setFilters] = useState<Record<string, string>>({
    status: 'all',
    risk: 'all',
    time: 'all',
  });
  const [searchQuery, setSearchQuery] = useState('');
  const [sortBy, setSortBy] = useState('last_activity');

  const filtered = useMemo(() => {
    let result = [...campaigns];

    // Search
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      result = result.filter(c =>
        c.investigation_id.toLowerCase().includes(q) ||
        c.name.toLowerCase().includes(q) ||
        c.attacker_ip.toLowerCase().includes(q) ||
        (c.summary || '').toLowerCase().includes(q)
      );
    }

    result.sort((a, b) => {
      if (sortBy === 'last_activity') {
        return new Date(b.last_activity || b.created_at).getTime() - new Date(a.last_activity || a.created_at).getTime();
      }
      if (sortBy === 'risk') return b.risk_score - a.risk_score;
      if (sortBy === 'behavior') return b.behavior_score - a.behavior_score;
      if (sortBy === 'confidence') return b.severity_score - a.severity_score;
      if (sortBy === 'events') return b.event_count - a.event_count;
      if (sortBy === 'created') return new Date(b.created_at || b.start_time).getTime() - new Date(a.created_at || a.start_time).getTime();
      return 0;
    });

    return result;
  }, [campaigns, searchQuery, sortBy]);

  // Empty state
  if (campaigns.length === 0) {
    return (
      <div className="card">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold text-white">Investigations</h2>
        </div>
        <div className="flex flex-col items-center justify-center py-14 text-gray-500">
          <motion.div animate={{ y: [0, -8, 0], rotate: [0, -5, 5, 0] }} transition={{ duration: 4, repeat: Infinity }} className="text-6xl mb-4 opacity-40">🕵️</motion.div>
          <p className="text-sm font-medium text-gray-400">No investigations yet</p>
          <p className="text-[11px] text-gray-600 mt-1.5 max-w-sm text-center">Investigations are created automatically when attacker activity is detected across honeypots. Generate some attack traffic to see them here.</p>
        </div>
      </div>
    );
  }

  const totalSessions = campaigns.reduce((s, c) => s + c.session_ids.length, 0);
  const totalCommands = campaigns.reduce((s, c) => s + c.command_count, 0);

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-semibold text-white">🔍 Investigations</h2>
          <span className="text-[10px] text-gray-500 bg-white/[0.04] px-2 py-0.5 rounded-md font-mono">{campaigns.length} open</span>
        </div>
      </div>

      {/* Filters Bar */}
      <div className="flex items-center gap-2 flex-wrap">
        <input
          type="text"
          placeholder="Search investigation ID, IP, name..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          className="input text-[10px] font-mono py-1.5 flex-1 min-w-[200px] max-w-xs"
        />
        <select value={filters.status} onChange={(e) => setFilters(f => ({ ...f, status: e.target.value }))} className="input text-[10px] w-auto font-mono py-1.5">
          {FILTER_OPTIONS.status.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <select value={filters.risk} onChange={(e) => setFilters(f => ({ ...f, risk: e.target.value }))} className="input text-[10px] w-auto font-mono py-1.5">
          {FILTER_OPTIONS.risk.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <select value={filters.time} onChange={(e) => setFilters(f => ({ ...f, time: e.target.value }))} className="input text-[10px] w-auto font-mono py-1.5">
          {FILTER_OPTIONS.time.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <select value={sortBy} onChange={(e) => setSortBy(e.target.value)} className="input text-[10px] w-auto font-mono py-1.5">
          <option value="last_activity">Last Activity</option>
          <option value="risk">Risk Score</option>
          <option value="behavior">Behavior Score</option>
          <option value="confidence">Confidence</option>
          <option value="events">Most Events</option>
          <option value="created">Newest</option>
        </select>
      </div>

      {/* Investigation Cards */}
      <div className="space-y-3">
        {filtered.map((c, i) => (
          <InvestigationCard key={c.id} campaign={c} isNewest={i === 0} onNavigate={onNavigate} />
        ))}
      </div>

      {filtered.length === 0 && (
        <div className="text-center py-10 text-gray-500 text-sm font-mono">
          No investigations match the current filters
        </div>
      )}
    </div>
  );
}

// ── Campaign Deep Link Page ─────────────────────────────────────────────

export function CampaignDeepLink() {
  const { campaignId } = useParams<{ campaignId: string }>();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const [campaign, setCampaign] = useState<Campaign | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState(true);
  const cardRef = useRef<HTMLDivElement>(null);

  const fromML = searchParams.get('from') === 'ml';

  useEffect(() => {
    if (!campaignId) return;
    setLoading(true);
    setError(null);
    api.getCampaigns({ search: campaignId, page_size: '1' })
      .then((res) => {
        const found = res.items.find((c) => c.id === campaignId);
        if (!found) throw new Error('Campaign not found');
        setCampaign(found);
      })
      .catch((e) => setError(e.message || 'Campaign not found'))
      .finally(() => setLoading(false));
  }, [campaignId]);

  useEffect(() => {
    if (campaign && cardRef.current) {
      setTimeout(() => {
        cardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }, 300);
    }
  }, [campaign]);

  if (loading) {
    return (
      <div className="flex items-center justify-center py-20">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-cyan-400" />
      </div>
    );
  }

  if (error || !campaign) {
    return (
      <div className="glass rounded-xl p-8 text-center">
        <div className="text-4xl mb-4">🔍</div>
        <h2 className="text-xl font-semibold text-white mb-2">Campaign Not Found</h2>
        <p className="text-gray-400 mb-4">{error || 'This campaign may have been removed.'}</p>
        <button onClick={() => navigate('/')} className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 rounded-lg text-white text-sm">
          Return to Dashboard
        </button>
      </div>
    );
  }

  const statusConfig = INVESTIGATION_STATUS_CONFIG[campaign.investigation_status] || INVESTIGATION_STATUS_CONFIG.new;
  const sevColor = SEVERITY_COLORS[campaign.severity] || SEVERITY_COLORS.info;

  return (
    <div className="space-y-6">
      {/* Breadcrumb */}
      <div className="flex items-center gap-2 text-sm text-gray-500">
        <button onClick={() => navigate('/')} className="hover:text-cyan-400">Dashboard</button>
        <span>/</span>
        <button onClick={() => window.location.hash = 'campaigns'} className="hover:text-cyan-400">Campaigns</button>
        <span>/</span>
        <span className="text-gray-300">{campaign.name || campaignId?.slice(0, 16)}</span>
      </div>

      {/* Opened from ML banner */}
      {fromML && (
        <motion.div
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          className="bg-cyan-500/10 border border-cyan-500/30 rounded-xl p-3 text-sm text-cyan-300 flex items-center gap-2"
        >
          <span className="text-lg">&#9432;</span>
          Opened from ML Prediction — this campaign was linked to a machine learning classification result
        </motion.div>
      )}

      {/* Campaign card (expanded) */}
      <motion.div
        ref={cardRef}
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        className={`glass rounded-xl border ${statusConfig.border} overflow-hidden`}
      >
        {/* Animated highlight pulse */}
        <motion.div
          initial={{ opacity: 0.6 }}
          animate={{ opacity: [0.6, 0, 0.6] }}
          transition={{ duration: 2, repeat: 3 }}
          className="absolute inset-0 bg-cyan-400/5 pointer-events-none"
        />

        {/* Header */}
        <div className="p-5 relative z-10" onClick={() => setExpanded(!expanded)}>
          <div className="flex items-start justify-between">
            <div className="flex items-center gap-3 flex-wrap">
              <span className={`px-2 py-0.5 rounded text-xs font-bold border ${statusConfig.border} ${statusConfig.color}`}>
                {statusConfig.label}
              </span>
              <span className={`px-2 py-0.5 rounded text-xs font-bold border ${sevColor}`}>
                {campaign.severity.toUpperCase()}
              </span>
              <span className="text-white font-semibold">{campaign.name || 'Unnamed Campaign'}</span>
            </div>
            <div className="flex items-center gap-2 text-xs text-gray-500">
              <span>{campaign.age_seconds > 0 ? `${Math.floor(campaign.age_seconds / 60)}m ago` : 'just now'}</span>
            </div>
          </div>
        </div>

        {/* Expanded content */}
        <motion.div
          initial={false}
          animate={{ height: expanded ? 'auto' : 0, opacity: expanded ? 1 : 0 }}
          className="overflow-hidden"
        >
          <div className="px-5 pb-5 space-y-4">
            {campaign.summary && <p className="text-sm text-gray-400">{campaign.summary}</p>}

            {/* Metrics grid */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <div className="glass rounded-lg p-2.5 text-center">
                <div className="text-lg font-bold text-white">{campaign.event_count}</div>
                <div className="text-xs text-gray-500">Sessions</div>
              </div>
              <div className="glass rounded-lg p-2.5 text-center">
                <div className="text-lg font-bold text-white">{campaign.command_count}</div>
                <div className="text-xs text-gray-500">Commands</div>
              </div>
              <div className="glass rounded-lg p-2.5 text-center">
                <div className="text-lg font-bold text-white">{campaign.credential_count}</div>
                <div className="text-xs text-gray-500">Credentials</div>
              </div>
              <div className="glass rounded-lg p-2.5 text-center">
                <div className="text-lg font-bold text-white">{campaign.file_count}</div>
                <div className="text-xs text-gray-500">Files</div>
              </div>
            </div>

            {/* Risk/Behavior bars */}
            <div className="grid grid-cols-2 gap-4">
              <div>
                <div className="flex justify-between text-xs text-gray-500 mb-1">
                  <span>Risk Score</span>
                  <span>{campaign.risk_score.toFixed(2)}</span>
                </div>
                <div className="bg-gray-700 rounded-full h-2">
                  <div
                    className="bg-gradient-to-r from-yellow-500 to-red-500 h-2 rounded-full"
                    style={{ width: `${Math.min(campaign.risk_score * 100, 100)}%` }}
                  />
                </div>
              </div>
              <div>
                <div className="flex justify-between text-xs text-gray-500 mb-1">
                  <span>Behavior Score</span>
                  <span>{campaign.behavior_score.toFixed(2)}</span>
                </div>
                <div className="bg-gray-700 rounded-full h-2">
                  <div
                    className="bg-gradient-to-r from-blue-500 to-cyan-500 h-2 rounded-full"
                    style={{ width: `${Math.min(campaign.behavior_score * 100, 100)}%` }}
                  />
                </div>
              </div>
            </div>

            {/* Navigation buttons */}
            <div className="flex flex-wrap gap-2 pt-2 border-t border-gray-700/50">
              {campaign.session_ids && campaign.session_ids.length > 0 && (
                <button
                  onClick={() => navigate(`/sessions/${campaign.session_ids[0]}?campaign=${campaign.id}`)}
                  className="px-3 py-1.5 bg-cyan-600/80 hover:bg-cyan-500 rounded-lg text-white text-xs flex items-center gap-1.5 transition-all"
                >
                  <span>&#9654;</span> Replay Session
                </button>
              )}
              {campaign.investigation_id && (
                <button
                  onClick={() => navigate(`/investigation/${campaign.investigation_id}`)}
                  className="px-3 py-1.5 bg-blue-600/80 hover:bg-blue-500 rounded-lg text-white text-xs flex items-center gap-1.5 transition-all"
                >
                  Open Investigation
                </button>
              )}
              {campaign.attacker_ip && (
                <button
                  onClick={() => window.location.hash = `dossier?ip=${campaign.attacker_ip}`}
                  className="px-3 py-1.5 bg-purple-600/80 hover:bg-purple-500 rounded-lg text-white text-xs flex items-center gap-1.5 transition-all"
                >
                  Attacker Profile
                </button>
              )}
              <button
                onClick={() => window.location.hash = `sessions?campaign_id=${campaign.id}`}
                className="px-3 py-1.5 bg-emerald-600/80 hover:bg-emerald-500 rounded-lg text-white text-xs flex items-center gap-1.5 transition-all"
              >
                View Sessions
              </button>
            </div>

            {/* Tags/chips */}
            <div className="flex flex-wrap gap-1.5">
              {campaign.honeypots_touched.map((hp) => (
                <span key={hp} className="px-2 py-0.5 bg-gray-700/50 rounded text-xs text-gray-400">{HONEYPOT_ICONS[hp] || '❓'} {hp}</span>
              ))}
              {campaign.tools_detected.slice(0, 5).map((t) => (
                <span key={t} className="px-2 py-0.5 bg-amber-500/10 text-amber-300 rounded text-xs">&#9881; {t}</span>
              ))}
              {campaign.objectives.slice(0, 3).map((o) => (
                <span key={o} className="px-2 py-0.5 bg-red-500/10 text-red-300 rounded text-xs">{o.replace(/_/g, ' ')}</span>
              ))}
            </div>
          </div>
        </motion.div>
      </motion.div>
    </div>
  );
}
