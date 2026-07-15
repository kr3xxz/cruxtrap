import React, { useEffect, useState, useMemo, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { api } from '../api/client';
import { usePolling } from '../hooks/usePolling';
import type { STIXObject } from '../types';

const STIX_TYPE_META: Record<string, { label: string; color: string; icon: string }> = {
  indicator: { label: 'Indicator', color: 'text-orange-300 bg-orange-500/10 border-orange-500/20', icon: '🚩' },
  'attack-pattern': { label: 'Attack Pattern', color: 'text-red-300 bg-red-500/10 border-red-500/20', icon: '⚔️' },
  campaign: { label: 'Campaign', color: 'text-purple-300 bg-purple-500/10 border-purple-500/20', icon: '🎯' },
  'threat-actor': { label: 'Threat Actor', color: 'text-cyan-300 bg-cyan-500/10 border-cyan-500/20', icon: '🕵️' },
  malware: { label: 'Malware', color: 'text-green-300 bg-green-500/10 border-green-500/20', icon: '🦠' },
  'observed-data': { label: 'Observed Data', color: 'text-blue-300 bg-blue-500/10 border-blue-500/20', icon: '📡' },
  identity: { label: 'Identity', color: 'text-yellow-300 bg-yellow-500/10 border-yellow-500/20', icon: '👤' },
  relationship: { label: 'Relationship', color: 'text-gray-300 bg-gray-500/10 border-gray-500/20', icon: '🔗' },
  tool: { label: 'Tool', color: 'text-pink-300 bg-pink-500/10 border-pink-500/20', icon: '🔧' },
  report: { label: 'Report', color: 'text-indigo-300 bg-indigo-500/10 border-indigo-500/20', icon: '📄' },
  'course-of-action': { label: 'Course of Action', color: 'text-teal-300 bg-teal-500/10 border-teal-500/20', icon: '🛡️' },
};

const TLP_COLORS: Record<string, string> = {
  red: 'text-red-300 bg-red-500/10 border-red-500/30',
  amber: 'text-amber-300 bg-amber-500/10 border-amber-500/30',
  green: 'text-green-300 bg-green-500/10 border-green-500/30',
  white: 'text-gray-300 bg-gray-500/10 border-gray-500/30',
  clear: 'text-gray-300 bg-gray-500/10 border-gray-500/30',
};

const CVSS_SEVERITY = (score?: number): { label: string; color: string } => {
  if (!score) return { label: 'N/A', color: 'text-gray-500' };
  if (score >= 9) return { label: 'Critical', color: 'text-red-400' };
  if (score >= 7) return { label: 'High', color: 'text-orange-400' };
  if (score >= 4) return { label: 'Medium', color: 'text-yellow-400' };
  return { label: 'Low', color: 'text-blue-400' };
};

function getTypeMeta(type: string) {
  return STIX_TYPE_META[type] || { label: type, color: 'text-gray-300 bg-gray-500/10 border-gray-500/20', icon: '📦' };
}

function IOCBadge({ value, type }: { value: string; type: string }) {
  const iocTypes: Record<string, { short: string; color: string }> = {
    ipv4: { short: 'IP', color: 'text-cyan-300 bg-cyan-500/10 border-cyan-500/30' },
    domain: { short: 'DOM', color: 'text-blue-300 bg-blue-500/10 border-blue-500/30' },
    url: { short: 'URL', color: 'text-purple-300 bg-purple-500/10 border-purple-500/30' },
    hash: { short: 'HASH', color: 'text-amber-300 bg-amber-500/10 border-amber-500/30' },
    email: { short: 'EMAIL', color: 'text-pink-300 bg-pink-500/10 border-pink-500/30' },
    hostname: { short: 'HOST', color: 'text-green-300 bg-green-500/10 border-green-500/30' },
  };
  const meta = iocTypes[type] || { short: 'IOC', color: 'text-gray-300 bg-gray-500/10 border-gray-500/30' };
  return (
    <span className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[9px] font-mono border ${meta.color}`}>
      {value}
    </span>
  );
}

function extractIOCs(text: string): Array<{ value: string; type: string }> {
  const iocs: Array<{ value: string; type: string }> = [];
  const ipv4Regex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  const domainRegex = /\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b/g;
  iocs.push(...[...text.matchAll(ipv4Regex)].map((m) => ({ value: m[0], type: 'ipv4' })));
  iocs.push(...[...text.matchAll(domainRegex)].filter((m) => !ipv4Regex.test(m[0])).map((m) => ({ value: m[0], type: 'domain' })));
  return iocs;
}

function STIXObjectCard({ obj, expanded, onToggle }: { obj: STIXObject; expanded: boolean; onToggle: () => void }) {
  const meta = getTypeMeta(obj.type);
  const hasDetail = obj.description || obj.pattern || obj.valid_from || obj.confidence !== undefined || obj.labels?.length;
  const descriptionText = obj.description || obj.pattern || '';
  const iocs = descriptionText ? extractIOCs(descriptionText) : [];

  const tlp = obj.labels?.find((l: string) => l.startsWith('TLP:'))?.replace('TLP:', '').toLowerCase() || '';

  return (
    <motion.div layout className="glass rounded-xl border border-white/[0.04] overflow-hidden">
      <div className="flex items-center justify-between p-3 cursor-pointer hover:bg-white/[0.02] transition-colors" onClick={onToggle}>
        <div className="flex items-center gap-2 flex-1 min-w-0">
          <span>{meta.icon}</span>
          <span className={`px-1.5 py-0.5 rounded text-[9px] font-medium border ${meta.color}`}>{meta.label}</span>
          <span className="text-[11px] text-gray-200 truncate">{obj.name || obj.value || '—'}</span>
          {tlp && (
            <span className={`px-1 py-0.5 rounded text-[8px] font-medium border ${TLP_COLORS[tlp] || TLP_COLORS.clear}`}>
              TLP:{tlp.toUpperCase()}
            </span>
          )}
          {obj.severity && (
            <span className={`px-1 py-0.5 rounded text-[8px] font-medium ${obj.severity === 'high' || obj.severity === 'critical' ? 'bg-red-500/10 text-red-300 border border-red-500/20' : 'bg-yellow-500/10 text-yellow-300 border border-yellow-500/20'}`}>
              {obj.severity.charAt(0).toUpperCase() + obj.severity.slice(1)}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <span className="text-[8px] text-gray-600 font-mono hidden md:inline">{obj.id?.split('--')[0]}...</span>
          {hasDetail && <span className="text-gray-500 text-[10px]">{expanded ? '▲' : '▼'}</span>}
        </div>
      </div>
      <AnimatePresence>
        {expanded && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            className="overflow-hidden"
          >
            <div className="border-t border-white/[0.04] p-3 space-y-2 text-[10px]">
              {obj.description && (
                <div>
                  <span className="text-gray-600 uppercase tracking-wider text-[8px]">Description</span>
                  <p className="text-gray-300 mt-0.5 whitespace-pre-wrap">{obj.description}</p>
                </div>
              )}
              {obj.pattern && (
                <div>
                  <span className="text-gray-600 uppercase tracking-wider text-[8px]">Pattern</span>
                  <code className="block text-cyan-300 mt-0.5 font-mono text-[9px] break-all bg-white/[0.03] p-1.5 rounded">{obj.pattern}</code>
                </div>
              )}
              {iocs.length > 0 && (
                <div>
                  <span className="text-gray-600 uppercase tracking-wider text-[8px]">Extracted IOCs ({iocs.length})</span>
                  <div className="flex gap-1 mt-0.5 flex-wrap">
                    {iocs.slice(0, 10).map((ioc, idx) => (
                      <IOCBadge key={`${ioc.value}-${idx}`} value={ioc.value} type={ioc.type} />
                    ))}
                    {iocs.length > 10 && (
                      <span className="text-gray-600 text-[9px]">+{iocs.length - 10} more</span>
                    )}
                  </div>
                </div>
              )}
              <div className="grid grid-cols-2 gap-2">
                {obj.valid_from && (
                  <div>
                    <span className="text-gray-600 uppercase tracking-wider text-[8px]">Valid From</span>
                    <div className="text-gray-300 mt-0.5">{new Date(obj.valid_from).toLocaleString()}</div>
                  </div>
                )}
                {obj.confidence !== undefined && (
                  <div>
                    <span className="text-gray-600 uppercase tracking-wider text-[8px]">Confidence</span>
                    <div className="mt-0.5">
                      <div className="h-1.5 rounded-full bg-white/[0.04] w-full overflow-hidden">
                        <motion.div
                          initial={{ width: 0 }}
                          animate={{ width: `${obj.confidence}%` }}
                          className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-blue-500"
                        />
                      </div>
                      <span className="text-gray-400 text-[9px]">{obj.confidence}%</span>
                    </div>
                  </div>
                )}
                {obj.created && (
                  <div>
                    <span className="text-gray-600 uppercase tracking-wider text-[8px]">Created</span>
                    <div className="text-gray-300 mt-0.5">{new Date(obj.created).toLocaleDateString()}</div>
                  </div>
                )}
                {obj.modified && (
                  <div>
                    <span className="text-gray-600 uppercase tracking-wider text-[8px]">Modified</span>
                    <div className="text-gray-300 mt-0.5">{new Date(obj.modified).toLocaleDateString()}</div>
                  </div>
                )}
              </div>
              {obj.labels && obj.labels.length > 0 && (
                <div>
                  <span className="text-gray-600 uppercase tracking-wider text-[8px]">Labels</span>
                  <div className="flex gap-1 mt-0.5 flex-wrap">
                    {obj.labels.map((l) => (
                      <span key={l} className="px-1 py-0.5 rounded text-[8px] bg-white/[0.04] text-gray-400">{l}</span>
                    ))}
                  </div>
                </div>
              )}
              <div className="text-[8px] text-gray-600 font-mono pt-1 border-t border-white/[0.04]">{obj.id}</div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </motion.div>
  );
}

export default function ThreatIntelFeed() {
  const [bundle, setBundle] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const fetchIntel = useCallback(async () => {
    try {
      const data = await api.getSTIX();
      setBundle(data.bundle);
      setLoading(false);
    } catch {
      setLoading(false);
    }
  }, []);

  usePolling(fetchIntel, 120000);

  const objects: STIXObject[] = useMemo(() => {
    if (!bundle?.objects) return [];
    return bundle.objects.map((obj: any) => ({
      type: obj.type || 'unknown',
      id: obj.id || '',
      name: obj.name,
      value: obj.value || obj.name,
      description: obj.description,
      pattern: obj.pattern,
      valid_from: obj.valid_from,
      confidence: obj.confidence,
      severity: obj.severity,
      labels: obj.labels || obj.granular_markings?.map((m: any) => m.marking_ref),
      created: obj.created,
      modified: obj.modified,
    }));
  }, [bundle]);

  const types = useMemo(() => {
    const t = new Set(objects.map((o) => o.type));
    return ['all', ...Array.from(t).sort()];
  }, [objects]);

  const filtered = useMemo(() => {
    let result = objects;
    if (typeFilter !== 'all') result = result.filter((o) => o.type === typeFilter);
    if (search) {
      const q = search.toLowerCase();
      result = result.filter(
        (o) =>
          (o.name && o.name.toLowerCase().includes(q)) ||
          (o.value && o.value.toLowerCase().includes(q)) ||
          o.id.toLowerCase().includes(q) ||
          (o.description && o.description.toLowerCase().includes(q))
      );
    }
    return result;
  }, [objects, typeFilter, search]);

  const typeCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    objects.forEach((o) => { counts[o.type] = (counts[o.type] || 0) + 1; });
    return counts;
  }, [objects]);

  const objectsByConfidence = useMemo(() => {
    if (objects.length === 0) return { high: 0, medium: 0, low: 0 };
    const high = objects.filter((o) => (o.confidence || 0) >= 80).length;
    const medium = objects.filter((o) => (o.confidence || 0) >= 50 && (o.confidence || 0) < 80).length;
    const low = objects.filter((o) => (o.confidence || 0) < 50).length;
    return { high, medium, low };
  }, [objects]);

  const indicators = objects.filter((o) => o.type === 'indicator');
  const attackPatterns = objects.filter((o) => o.type === 'attack-pattern');
  const campaigns = objects.filter((o) => o.type === 'campaign');
  const malware = objects.filter((o) => o.type === 'malware');
  const threatActors = objects.filter((o) => o.type === 'threat-actor');

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="space-y-4">
      <div className="card">
        <div className="flex items-center justify-between flex-wrap gap-2 mb-3">
          <div className="flex items-center gap-3">
            <h2 className="text-lg font-semibold text-white">Threat Intelligence Feed</h2>
            <span className="text-[10px] text-gray-500 bg-white/[0.04] px-2 py-0.5 rounded-md font-mono">
              {objects.length} objects
            </span>
          </div>
          <div className="flex gap-2">
            <input
              type="text"
              placeholder="Search objects..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="input w-40 text-xs"
            />
            <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="input w-28 text-xs">
              {types.map((t) => (
                <option key={t} value={t}>{t === 'all' ? 'All Types' : t} ({typeCounts[t] || objects.length})</option>
              ))}
            </select>
          </div>
        </div>

        {!loading && objects.length > 0 && (
          <>
            <div className="grid grid-cols-2 md:grid-cols-5 gap-2 mb-3">
              {[
                { label: 'Indicators', count: indicators.length, icon: '🚩', color: 'text-orange-400' },
                { label: 'Attack Patterns', count: attackPatterns.length, icon: '⚔️', color: 'text-red-400' },
                { label: 'Campaigns', count: campaigns.length, icon: '🎯', color: 'text-purple-400' },
                { label: 'Malware', count: malware.length, icon: '🦠', color: 'text-green-400' },
                { label: 'Threat Actors', count: threatActors.length, icon: '🕵️', color: 'text-cyan-400' },
              ].map((cat) => (
                <div
                  key={cat.label}
                  className={`glass rounded-lg p-2 text-center border border-white/[0.04] cursor-pointer transition-all ${typeFilter === cat.label.toLowerCase().replace(' ', '-') ? 'ring-1 ring-cyan-500/30' : ''}`}
                  onClick={() => setTypeFilter(typeFilter === cat.label.toLowerCase().replace(' ', '-') ? 'all' : cat.label.toLowerCase().replace(' ', '-'))}
                >
                  <div className={`text-lg ${cat.color}`}>{cat.icon}</div>
                  <div className="text-[9px] text-gray-600 uppercase mt-0.5">{cat.label}</div>
                  <div className={`text-sm font-bold font-mono ${cat.color}`}>{cat.count}</div>
                </div>
              ))}
            </div>
            <div className="grid grid-cols-3 gap-2 mb-2">
              <div className="glass rounded-lg p-1.5 text-center border border-white/[0.04]">
                <div className="text-[8px] text-gray-600 uppercase">High Confidence</div>
                <div className="text-xs font-bold font-mono text-green-400">{objectsByConfidence.high}</div>
              </div>
              <div className="glass rounded-lg p-1.5 text-center border border-white/[0.04]">
                <div className="text-[8px] text-gray-600 uppercase">Medium</div>
                <div className="text-xs font-bold font-mono text-yellow-400">{objectsByConfidence.medium}</div>
              </div>
              <div className="glass rounded-lg p-1.5 text-center border border-white/[0.04]">
                <div className="text-[8px] text-gray-600 uppercase">Low</div>
                <div className="text-xs font-bold font-mono text-gray-400">{objectsByConfidence.low}</div>
              </div>
            </div>
          </>
        )}
      </div>

      {loading ? (
        <div className="card">
          <div className="skeleton h-[300px] w-full rounded-xl" />
        </div>
      ) : filtered.length === 0 ? (
        <div className="card">
          <div className="text-center py-10 text-gray-500">
            <p>{search || typeFilter !== 'all' ? 'No objects match your filters.' : 'No STIX intelligence data available.'}</p>
          </div>
        </div>
      ) : (
        <div className="card">
          <div className="flex items-center justify-between mb-3">
            <span className="text-[10px] text-gray-500">
              Showing {filtered.length} of {objects.length} objects
              {typeFilter !== 'all' && <span> (type: {typeFilter})</span>}
            </span>
            <span className="text-[9px] text-gray-600 font-mono">{bundle?.type || 'STIX bundle'}</span>
          </div>
          <div className="space-y-1">
            {filtered.slice(0, 50).map((obj, i) => (
              <STIXObjectCard
                key={obj.id || i}
                obj={obj}
                expanded={expandedId === (obj.id || String(i))}
                onToggle={() => setExpandedId(expandedId === (obj.id || String(i)) ? null : (obj.id || String(i)))}
              />
            ))}
            {filtered.length > 50 && (
              <div className="text-center text-[10px] text-gray-600 py-2">
                + {filtered.length - 50} more objects (use search/filter to narrow)
              </div>
            )}
          </div>
        </div>
      )}
    </motion.div>
  );
}