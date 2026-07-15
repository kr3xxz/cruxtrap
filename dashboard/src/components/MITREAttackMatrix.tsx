import React, { useEffect, useState, useMemo, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { api } from '../api/client';
import { usePolling } from '../hooks/usePolling';
import { useTimeRange, timeRangeMs } from '../context/TimeRangeContext';
import type { MITREEntry, AttackEvent } from '../types';

const TACTIC_COLORS: Record<string, string> = {
  'Reconnaissance': 'from-blue-600/20',
  'Resource Development': 'from-gray-600/20',
  'Initial Access': 'from-red-600/20',
  'Execution': 'from-orange-600/20',
  'Persistence': 'from-yellow-600/20',
  'Privilege Escalation': 'from-amber-600/20',
  'Defense Evasion': 'from-green-600/20',
  'Credential Access': 'from-purple-600/20',
  'Discovery': 'from-cyan-600/20',
  'Lateral Movement': 'from-pink-600/20',
  'Collection': 'from-indigo-600/20',
  'Command and Control': 'from-violet-600/20',
  'Exfiltration': 'from-rose-600/20',
  'Impact': 'from-red-800/20',
};

const TACTIC_ACCENTS: Record<string, string> = {
  'Reconnaissance': 'border-blue-500', 'Resource Development': 'border-gray-500',
  'Initial Access': 'border-red-500', 'Execution': 'border-orange-500',
  'Persistence': 'border-yellow-500', 'Privilege Escalation': 'border-amber-500',
  'Defense Evasion': 'border-green-500', 'Credential Access': 'border-purple-500',
  'Discovery': 'border-cyan-500', 'Lateral Movement': 'border-pink-500',
  'Collection': 'border-indigo-500', 'Command and Control': 'border-violet-500',
  'Exfiltration': 'border-rose-500', 'Impact': 'border-red-700',
};

const TACTIC_GLOWS: Record<string, string> = {
  'Reconnaissance': 'shadow-blue-500/10', 'Resource Development': 'shadow-gray-500/10',
  'Initial Access': 'shadow-red-500/10', 'Execution': 'shadow-orange-500/10',
  'Persistence': 'shadow-yellow-500/10', 'Privilege Escalation': 'shadow-amber-500/10',
  'Defense Evasion': 'shadow-green-500/10', 'Credential Access': 'shadow-purple-500/10',
  'Discovery': 'shadow-cyan-500/10', 'Lateral Movement': 'shadow-pink-500/10',
  'Collection': 'shadow-indigo-500/10', 'Command and Control': 'shadow-violet-500/10',
  'Exfiltration': 'shadow-rose-500/10', 'Impact': 'shadow-red-800/10',
};

const TECHNIQUE_SEVERITY = (count: number): { color: string; label: string; hex: string; bar: string } => {
  if (count >= 50) return { color: 'border-l-red-500', label: 'Critical', hex: 'text-red-400', bar: 'bg-red-500' };
  if (count >= 20) return { color: 'border-l-orange-500', label: 'High', hex: 'text-orange-400', bar: 'bg-orange-500' };
  if (count >= 5) return { color: 'border-l-yellow-500', label: 'Medium', hex: 'text-yellow-400', bar: 'bg-yellow-500' };
  if (count > 0) return { color: 'border-l-blue-500', label: 'Low', hex: 'text-blue-400', bar: 'bg-blue-500' };
  return { color: 'border-l-white/5', label: 'None', hex: 'text-gray-600', bar: 'bg-gray-600' };
};

const TECHNIQUE_TO_ATTACK_TYPES: Record<string, string[]> = {
  'T1190': ['sql_injection', 'vulnerability_scan', 'directory_traversal'],
  'T1193': ['vulnerability_scan'],
  'T1195': ['vulnerability_scan'],
  'T1110': ['brute_force'],
  'T1110.001': ['brute_force'],
  'T1110.003': ['brute_force'],
  'T1110.004': ['brute_force'],
  'T1078': ['brute_force', 'privilege_escalation'],
  'T1078.001': ['brute_force'],
  'T1078.002': ['brute_force'],
  'T1078.003': ['brute_force'],
  'T1046': ['port_scan'],
  'T1040': ['port_scan'],
  'T1016': ['port_scan'],
  'T1049': ['port_scan'],
  'T1057': ['port_scan'],
  'T1082': ['vulnerability_scan'],
  'T1083': ['directory_traversal'],
  'T1033': ['port_scan'],
  'T1059': ['privilege_escalation'],
  'T1059.004': ['privilege_escalation'],
  'T1059.006': ['privilege_escalation'],
  'T1204': ['normal_traffic'],
  'T1204.001': ['normal_traffic'],
  'T1204.002': ['normal_traffic'],
  'T1053': ['privilege_escalation'],
  'T1053.005': ['privilege_escalation'],
  'T1136': ['privilege_escalation'],
  'T1098': ['privilege_escalation'],
  'T1548': ['privilege_escalation'],
  'T1548.001': ['privilege_escalation'],
  'T1548.002': ['privilege_escalation'],
  'T1036': ['normal_traffic'],
  'T1562.001': ['privilege_escalation'],
  'T1027': ['normal_traffic'],
  'T1140': ['normal_traffic'],
  'T1555': ['brute_force'],
  'T1555.003': ['brute_force'],
  'T1003': ['brute_force'],
  'T1003.001': ['brute_force'],
  'T1003.003': ['brute_force'],
  'T1003.008': ['directory_traversal'],
  'T1111': ['brute_force'],
  'T1552': ['directory_traversal'],
  'T1552.001': ['directory_traversal'],
  'T1552.004': ['directory_traversal'],
  'T1574': ['privilege_escalation'],
  'T1574.006': ['privilege_escalation'],
  'T1574.002': ['privilege_escalation'],
  'T1055': ['privilege_escalation'],
  'T1055.001': ['privilege_escalation'],
  'T1055.012': ['privilege_escalation'],
  'T1218': ['normal_traffic'],
  'T1218.011': ['normal_traffic'],
  'T1005': ['directory_traversal'],
  'T1119': ['directory_traversal'],
  'T1071': ['normal_traffic'],
  'T1071.001': ['normal_traffic'],
  'T1071.004': ['normal_traffic'],
  'T1095': ['normal_traffic'],
  'T1573': ['normal_traffic'],
  'T1573.001': ['normal_traffic'],
  'T1573.002': ['normal_traffic'],
  'T1001': ['normal_traffic'],
  'T1048': ['normal_traffic'],
  'T1041': ['normal_traffic'],
  'T1567': ['normal_traffic'],
  'T1537': ['normal_traffic'],
  'T1499': ['ransomware_probe'],
  'T1499.001': ['ransomware_probe'],
  'T1499.002': ['ransomware_probe'],
  'T1498': ['ransomware_probe'],
  'T1498.001': ['ransomware_probe'],
  'T1498.002': ['ransomware_probe'],
  'T1490': ['ransomware_probe'],
  'T1485': ['ransomware_probe'],
  'T1486': ['ransomware_probe'],
  'T1210': ['vulnerability_scan'],
  'T1505': ['vulnerability_scan'],
  'T1505.003': ['sql_injection'],
  'T1068': ['privilege_escalation'],
  'T1069': ['port_scan'],
  'T1069.001': ['port_scan'],
  'T1069.002': ['port_scan'],
  'T1087': ['port_scan', 'brute_force'],
  'T1087.001': ['port_scan', 'brute_force'],
  'T1087.002': ['port_scan', 'brute_force'],
  'T1614': ['port_scan'],
  'T1614.001': ['port_scan'],
  'T1217': ['vulnerability_scan'],
};

interface TechniqueDetailProps {
  techniqueId: string;
  techniqueName: string;
  tactic: string;
  count: number;
  realCount: number;
  onClose: () => void;
}

function TechniqueDetail({ techniqueId, techniqueName, tactic, count, realCount, onClose }: TechniqueDetailProps) {
  const [events, setEvents] = useState<AttackEvent[]>([]);
  const [loadingEvents, setLoadingEvents] = useState(true);

  useEffect(() => {
    const attackTypes = TECHNIQUE_TO_ATTACK_TYPES[techniqueId] || [];
    if (attackTypes.length === 0) {
      setLoadingEvents(false);
      return;
    }
    Promise.all(
      attackTypes.map((at) =>
        api.getAttacks({ attack_type: at, page_size: '20', sort_by: 'timestamp', sort_order: 'desc' })
      )
    ).then((results) => {
      const seen = new Set<string>();
      const merged: AttackEvent[] = [];
      for (const r of results) {
        for (const e of r.items || []) {
          if (!seen.has(e.id)) {
            seen.add(e.id);
            merged.push(e);
          }
        }
      }
      merged.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
      setEvents(merged.slice(0, 20));
      setLoadingEvents(false);
    }).catch(() => setLoadingEvents(false));
  }, [techniqueId]);

  const topIps = useMemo(() => {
    const ipCounts: Record<string, number> = {};
    events.forEach((e) => {
      ipCounts[e.src_ip] = (ipCounts[e.src_ip] || 0) + 1;
    });
    return Object.entries(ipCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([ip, cnt]) => ({ ip, count: cnt }));
  }, [events]);

  const sev = TECHNIQUE_SEVERITY(realCount > 0 ? realCount : count);
  const displayCount = realCount > 0 ? realCount : count;
  const noMappedData = TECHNIQUE_TO_ATTACK_TYPES[techniqueId] === undefined;

  const timeAgo = (ts: string) => {
    const diff = Date.now() - new Date(ts).getTime();
    if (diff < 60000) return 'NOW';
    if (diff < 3600000) return `${Math.floor(diff / 60000)}m`;
    if (diff < 86400000) return `${Math.floor(diff / 3600000)}h`;
    return `${Math.floor(diff / 86400000)}d`;
  };

  return (
    <motion.div
      initial={{ opacity: 0, height: 0 }}
      animate={{ opacity: 1, height: 'auto' }}
      exit={{ opacity: 0, height: 0 }}
      className="overflow-hidden"
    >
      <div className="glass rounded-xl p-4 border border-white/[0.06] mt-2">
        <div className="flex items-start justify-between mb-3">
          <div className="flex-1 min-w-0">
            <h3 className="text-sm font-semibold text-white mb-1 truncate">{techniqueName}</h3>
            <div className="flex items-center gap-2 text-[10px] flex-wrap">
              <span className="font-mono text-cyan-400">{techniqueId}</span>
              <span className="text-gray-600">|</span>
              <span className="text-gray-400">{tactic}</span>
              <span className="text-gray-600">|</span>
              <span className={`${sev.hex} font-medium`}>{sev.label} ({displayCount} detections)</span>
              {realCount > 0 && (
                <>
                  <span className="text-gray-600">|</span>
                  <span className="text-emerald-400">{realCount} real events</span>
                </>
              )}
            </div>
          </div>
          <button onClick={onClose} className="btn-ghost text-xs text-gray-500 hover:text-white shrink-0 ml-2">✕</button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mt-3">
          <div className="glass rounded-lg p-2.5 border border-white/[0.04]">
            <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-1.5 flex items-center gap-1.5">
              <svg className="w-3 h-3 text-gray-600" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0z" /></svg>
              Top Source IPs
            </div>
            {noMappedData ? (
              <div className="flex flex-col items-center justify-center py-4 text-center">
                <svg className="w-6 h-6 text-gray-700 mb-1" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" /></svg>
                <p className="text-[10px] text-gray-600">Technique requires pipeline mapping for event correlation</p>
              </div>
            ) : loadingEvents ? (
              <div className="space-y-1.5">
                {[1,2,3].map((i) => <div key={i} className="skeleton h-4 w-full rounded" />)}
              </div>
            ) : topIps.length > 0 ? (
              <div className="space-y-1">
                {topIps.map(({ ip, count: cnt }) => (
                  <div key={ip} className="flex items-center justify-between text-[10px] py-0.5 border-b border-white/[0.03] last:border-0">
                    <div className="flex items-center gap-2 min-w-0 flex-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-cyan-500/60 shrink-0" />
                      <span className="font-mono text-gray-300 truncate">{ip}</span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0 ml-2">
                      <span className="text-gray-500 font-mono">{cnt}</span>
                      <span className="text-[9px] text-gray-600">events</span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="flex flex-col items-center justify-center py-4 text-center">
                <svg className="w-6 h-6 text-gray-700 mb-1" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" /></svg>
                <p className="text-[10px] text-gray-600">No matching events</p>
              </div>
            )}
          </div>

          <div className="glass rounded-lg p-2.5 border border-white/[0.04]">
            <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-1.5 flex items-center gap-1.5">
              <svg className="w-3 h-3 text-gray-600" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" /></svg>
              Recent Events
            </div>
            {noMappedData ? (
              <div className="flex flex-col items-center justify-center py-4 text-center">
                <svg className="w-6 h-6 text-gray-700 mb-1" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" /></svg>
                <p className="text-[10px] text-gray-600">Technique requires pipeline mapping</p>
              </div>
            ) : loadingEvents ? (
              <div className="space-y-1.5">
                {[1,2,3].map((i) => <div key={i} className="skeleton h-4 w-full rounded" />)}
              </div>
            ) : events.length > 0 ? (
              <div className="space-y-1 max-h-[140px] overflow-y-auto custom-scrollbar">
                {events.slice(0, 5).map((e, i) => (
                  <div key={e.id || i} className="flex items-center justify-between text-[10px] py-0.5 border-b border-white/[0.03] last:border-0">
                    <div className="flex items-center gap-2 min-w-0 flex-1">
                      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                        e.severity === 'critical' ? 'bg-red-500' :
                        e.severity === 'high' ? 'bg-orange-500' :
                        e.severity === 'medium' ? 'bg-yellow-500' : 'bg-blue-500'
                      }`} />
                      <span className="text-gray-300 truncate font-medium">{e.honeypot}</span>
                      <span className="text-gray-600 truncate hidden sm:inline">{e.attack_type}</span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0 ml-2">
                      <span className="text-gray-600 text-[9px]">{timeAgo(e.timestamp)}</span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="flex flex-col items-center justify-center py-4 text-center">
                <svg className="w-6 h-6 text-gray-700 mb-1" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" /></svg>
                <p className="text-[10px] text-gray-600">No recent events</p>
              </div>
            )}
          </div>
        </div>

        {displayCount > 0 && (
          <div className="mt-2">
            <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-1 flex items-center gap-1.5">
              <svg className="w-3 h-3 text-gray-600" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 7h8m0 0v8m0-8l-8 8-4-4-6 6" /></svg>
              Detection Intensity
            </div>
            <div className="glass rounded-lg h-3 overflow-hidden border border-white/[0.04]">
              <motion.div
                initial={{ width: 0 }}
                animate={{ width: `${Math.min((displayCount / 100) * 100, 100)}%` }}
                transition={{ duration: 1, ease: 'easeOut' }}
                className={`h-full rounded ${sev.bar}`}
              />
            </div>
          </div>
        )}
      </div>
    </motion.div>
  );
}

const ATTACK_TYPES = ['brute_force', 'sql_injection', 'port_scan', 'directory_traversal', 'vulnerability_scan', 'ransomware_probe', 'privilege_escalation', 'normal_traffic'] as const;

const TACTIC_DESCRIPTIONS: Record<string, string> = {
  'Reconnaissance': 'Adversary is gathering info to plan attack vectors',
  'Resource Development': 'Building infrastructure and capabilities',
  'Initial Access': 'Gaining foothold into the environment',
  'Execution': 'Running malicious code',
  'Persistence': 'Maintaining access across restarts',
  'Privilege Escalation': 'Gaining higher-level permissions',
  'Defense Evasion': 'Avoiding detection',
  'Credential Access': 'Stealing account credentials',
  'Discovery': 'Mapping the internal environment',
  'Lateral Movement': 'Moving through the network',
  'Collection': 'Gathering target data',
  'Command and Control': 'Communicating with compromised systems',
  'Exfiltration': 'Stealing data out',
  'Impact': 'Manipulating, interrupting, or destroying systems',
};

export default function MITREAttackMatrix() {
  const [matrix, setMatrix] = useState<Record<string, MITREEntry[]>>({});
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [attackTypeCounts, setAttackTypeCounts] = useState<Record<string, number>>({});
  const [selectedTechnique, setSelectedTechnique] = useState<{ techniqueId: string; techniqueName: string; tactic: string; count: number; realCount: number } | null>(null);
  const [expandedTactic, setExpandedTactic] = useState<string | null>(null);

  const { range } = useTimeRange();
  const hours = Math.ceil(timeRangeMs(range) / 3600000);

  const fetchData = useCallback(async () => {
    try {
      const [matrixData, ...typeCounts] = await Promise.all([
        api.getMITRE(),
        ...ATTACK_TYPES.map((at) =>
          api.getAttacks({ attack_type: at, page_size: '1', hours: String(hours) }).then((r) => [at, r.total] as const)
        ),
      ]);
      setMatrix(matrixData.matrix);
      const counts: Record<string, number> = {};
      typeCounts.forEach(([at, total]) => { counts[at] = total; });
      setAttackTypeCounts(counts);
      setLoading(false);
    } catch {
      setLoading(false);
    }
  }, [hours]);

  usePolling(fetchData, 60000);

  const getRealCount = useCallback((techniqueId: string): number => {
    const attackTypes = TECHNIQUE_TO_ATTACK_TYPES[techniqueId] || [];
    let total = 0;
    for (const at of attackTypes) {
      total += attackTypeCounts[at] || 0;
    }
    return total / Math.max(attackTypes.length, 1);
  }, [attackTypeCounts]);

  const tactics = Object.keys(matrix);

  const totalTechniques = useMemo(() =>
    tactics.reduce((sum, t) => sum + matrix[t].length, 0), [tactics, matrix]);
  const coveredTechniques = useMemo(() =>
    tactics.reduce((sum, t) => sum + matrix[t].filter((e) => getRealCount(e.technique_id) > 0).length, 0), [tactics, matrix, getRealCount]);
  const coveragePct = totalTechniques > 0 ? (coveredTechniques / totalTechniques) * 100 : 0;
  const totalDetections = useMemo(() =>
    tactics.reduce((sum, t) => sum + matrix[t].reduce((s, e) => s + getRealCount(e.technique_id), 0), 0), [tactics, matrix, getRealCount]);

  const filteredMatrix = useMemo(() => {
    if (!search) return matrix;
    const q = search.toLowerCase();
    const result: Record<string, MITREEntry[]> = {};
    for (const tactic of tactics) {
      const filtered = matrix[tactic].filter(
        (e) => e.technique_name.toLowerCase().includes(q) || e.technique_id.toLowerCase().includes(q) || e.tactic.toLowerCase().includes(q)
      );
      if (filtered.length > 0) result[tactic] = filtered;
    }
    return result;
  }, [matrix, search, tactics]);

  const sortedTactics = useMemo(() => {
    const keys = Object.keys(filteredMatrix);
    return keys.sort((a, b) => {
      const countA = filteredMatrix[a].reduce((s, e) => s + getRealCount(e.technique_id), 0);
      const countB = filteredMatrix[b].reduce((s, e) => s + getRealCount(e.technique_id), 0);
      return countB - countA;
    });
  }, [filteredMatrix, getRealCount]);

  const attackTypeColors: Record<string, string> = {
    brute_force: '#ef4444', sql_injection: '#f59e0b', port_scan: '#3b82f6',
    vulnerability_scan: '#06b6d4', directory_traversal: '#f97316',
    ransomware_probe: '#dc2626', privilege_escalation: '#8b5cf6', normal_traffic: '#6b7280',
  };

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="space-y-4">
      <div className="card">
        <div className="flex items-center justify-between flex-wrap gap-2 mb-4">
          <h2 className="text-lg font-semibold text-white">MITRE ATT&CK Matrix</h2>
          <div className="flex items-center gap-2">
            <input
              type="text"
              placeholder="Search techniques..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="input w-44 text-xs"
            />
          </div>
        </div>

        {!loading && tactics.length > 0 && (
          <div className="grid grid-cols-2 md:grid-cols-5 gap-2 mb-4">
            <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
              <div className="text-[8px] text-gray-600 uppercase tracking-wider">Coverage</div>
              <div className="text-sm font-bold font-mono text-white">{coveragePct.toFixed(0)}%</div>
              <div className="text-[8px] text-gray-600">{coveredTechniques}/{totalTechniques} techniques</div>
              <div className="mt-1 h-1 rounded-full bg-white/[0.04] overflow-hidden">
                <motion.div initial={{ width: 0 }} animate={{ width: `${coveragePct}%` }} className="h-full rounded-full bg-gradient-to-r from-blue-500 via-cyan-400 to-teal-400" transition={{ duration: 1.5, ease: 'easeOut' }} />
              </div>
            </div>
            <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
              <div className="text-[8px] text-gray-600 uppercase tracking-wider">Detections ({hours}h)</div>
              <div className="text-sm font-bold font-mono text-cyan-300">{totalDetections}</div>
              <div className="text-[8px] text-gray-600">across {tactics.length} tactics</div>
            </div>
            <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
              <div className="text-[8px] text-gray-600 uppercase tracking-wider">Tactics</div>
              <div className="text-sm font-bold font-mono text-purple-300">{tactics.length}</div>
              <div className="text-[8px] text-gray-600">14 total in framework</div>
            </div>
            <div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
              <div className="text-[8px] text-gray-600 uppercase tracking-wider">Techniques</div>
              <div className="text-sm font-bold font-mono text-yellow-300">{totalTechniques}</div>
              <div className="text-[8px] text-gray-600">{coveredTechniques} observed</div>
            </div>
<div className="glass rounded-lg p-2 text-center border border-white/[0.04]">
                <div className="text-[8px] text-gray-600 uppercase tracking-wider">Most Active Tactic</div>
                <div className="text-xs font-bold font-mono text-rose-300">{sortedTactics[0] || '—'}</div>
                <div className="text-[8px] text-gray-600">{sortedTactics[0] ? `${filteredMatrix[sortedTactics[0]].reduce((s, e) => s + getRealCount(e.technique_id), 0)} detections` : ''}</div>
              </div>
          </div>
        )}
      </div>

      {loading ? (
        <div className="card">
          <div className="skeleton h-[400px] w-full rounded-xl" />
        </div>
      ) : sortedTactics.length === 0 ? (
        <div className="card">
          <div className="text-center py-10 text-gray-500">
            <motion.div animate={{ y: [0, -5, 0] }} transition={{ duration: 3, repeat: Infinity }} className="text-4xl mb-2">🛡️</motion.div>
            <p>{search ? 'No techniques match your search.' : 'No MITRE mappings yet. Events will be mapped as they arrive.'}</p>
          </div>
        </div>
      ) : (
        <div className="space-y-3">
          {sortedTactics.map((tactic) => {
            const tacticCount = filteredMatrix[tactic].reduce((s, e) => s + getRealCount(e.technique_id), 0);
            const tacticCovered = filteredMatrix[tactic].filter((e) => getRealCount(e.technique_id) > 0).length;
            const techniqueCount = filteredMatrix[tactic].length;
            const maxByTactic = Math.max(...sortedTactics.map((t) => filteredMatrix[t].reduce((s, e) => s + getRealCount(e.technique_id), 0)), 1);
            const tacticPct = (tacticCount / maxByTactic) * 100;
            const isExpanded = expandedTactic === tactic;
            const accent = TACTIC_ACCENTS[tactic] || 'border-gray-600';
            const glow = TACTIC_GLOWS[tactic] || 'shadow-gray-500/10';
            const description = TACTIC_DESCRIPTIONS[tactic] || '';

            return (
              <motion.div
                key={tactic}
                layout
                className={`glass rounded-xl border-l-4 ${accent} border border-white/[0.04] overflow-hidden shadow-sm ${glow}`}
              >
                <div
                  className="p-4 cursor-pointer select-none"
                  onClick={() => {
                    setExpandedTactic(isExpanded ? null : tactic);
                    setSelectedTechnique(null);
                  }}
                >
                  <div className="flex items-center justify-between">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-0.5">
                        <h3 className="text-sm font-semibold text-white">{tactic}</h3>
                        <span className="text-[9px] text-gray-500 font-mono bg-white/[0.03] px-1.5 py-0.5 rounded border border-white/[0.04]">
                          {tacticCovered}/{techniqueCount}
                        </span>
                      </div>
                      <p className="text-[10px] text-gray-600 mt-0.5">{description}</p>
                    </div>

                    <div className="flex items-center gap-3 shrink-0 ml-4">
                      <div className="text-right hidden sm:block">
                        <div className="text-xs font-mono font-bold" style={{ color: tacticCount > 0 ? (tacticCount >= 50 ? '#f87171' : tacticCount >= 20 ? '#fb923c' : '#38bdf8') : '#6b7280' }}>
                          {tacticCount}
                        </div>
                        <div className="text-[8px] text-gray-600">detections</div>
                      </div>
                      <div className="w-16 h-1.5 rounded-full bg-white/[0.04] overflow-hidden">
                        <div className="h-full rounded-full bg-gradient-to-r from-cyan-500/80 to-cyan-400" style={{ width: `${tacticPct}%` }} />
                      </div>
                      <motion.div
                        animate={{ rotate: isExpanded ? 180 : 0 }}
                        transition={{ duration: 0.2 }}
                        className="text-gray-600 text-xs"
                      >
                        ▼
                      </motion.div>
                    </div>
                  </div>

                  <div className="flex gap-1 mt-2">
                    {filteredMatrix[tactic].slice(0, 8).map((entry) => {
                      const rc = getRealCount(entry.technique_id);
                      return (
                        <div
                          key={entry.technique_id}
                          className={`h-1.5 flex-1 rounded-full ${rc > 0 ? 'bg-cyan-500/60' : 'bg-white/[0.04]'}`}
                          title={`${entry.technique_name}: ${rc} detections`}
                        />
                      );
                    })}
                    {techniqueCount > 5 && (
                      <div className="h-1.5 rounded-full bg-white/[0.02] flex items-center justify-center" style={{ width: (techniqueCount - 5) * 20 + 12 }}>
                        <span className="text-[6px] text-gray-700">+{techniqueCount - 5}</span>
                      </div>
                    )}
                  </div>
                </div>

                <AnimatePresence>
                  {isExpanded && (
                    <motion.div
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: 'auto', opacity: 1 }}
                      exit={{ height: 0, opacity: 0 }}
                      className="overflow-hidden"
                    >
                      <div className="border-t border-white/[0.04]" />
                      <div className="p-3 space-y-1 max-h-[500px] overflow-y-auto custom-scrollbar">
                        {filteredMatrix[tactic].map((entry, i) => {
                          const realCount = getRealCount(entry.technique_id);
                          const sev = TECHNIQUE_SEVERITY(realCount > 0 ? realCount : entry.count);
                          return (
                            <div key={entry.technique_id || i}>
                              <motion.div
                                initial={{ opacity: 0, x: -10 }}
                                animate={{ opacity: 1, x: 0 }}
                                transition={{ delay: i * 0.015 }}
                                onClick={() => setSelectedTechnique(
                                  selectedTechnique?.techniqueId === entry.technique_id
                                    ? null
                                    : { techniqueId: entry.technique_id, techniqueName: entry.technique_name, tactic, count: entry.count, realCount }
                                )}
                                className={`glass rounded-lg p-3 text-xs border border-white/5 cursor-pointer transition-all hover:bg-white/[0.06] ${realCount > 0 ? '' : 'opacity-40'}`}
                                style={{ borderLeftWidth: 3, borderLeftColor: realCount > 0 ? (sev.color ? (sev.color.includes('red') ? '#ef4444' : sev.color.includes('orange') ? '#fb923c' : sev.color.includes('yellow') ? '#facc15' : '#3b82f6') : '#4b5563') : 'transparent' }}
                              >
                                <div className="flex items-center justify-between">
                                  <div className="flex items-center gap-2 min-w-0 flex-1">
                                    <span className="text-gray-200 font-medium truncate">{entry.technique_name}</span>
                                    <span className="text-gray-600 font-mono text-[9px]">{entry.technique_id}</span>
                                  </div>
                                  {realCount > 0 && (
                                    <span className="text-[9px] font-semibold text-emerald-400 whitespace-nowrap ml-2">{realCount} events</span>
                                  )}
                                </div>
                              </motion.div>
                              {selectedTechnique?.techniqueId === entry.technique_id && (
                                <TechniqueDetail
                                  techniqueId={entry.technique_id}
                                  techniqueName={entry.technique_name}
                                  tactic={tactic}
                                  count={entry.count}
                                  realCount={realCount}
                                  onClose={() => setSelectedTechnique(null)}
                                />
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </motion.div>
            );
          })}
        </div>
      )}
    </motion.div>
  );
}