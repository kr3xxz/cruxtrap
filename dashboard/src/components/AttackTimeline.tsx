import React, { useEffect, useState, useMemo, useCallback, useRef } from 'react';
import { motion } from 'framer-motion';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer, CartesianGrid, ReferenceArea,
} from 'recharts';
import { api } from '../api/client';
import type { TimelinePoint } from '../types';
import { useTimeRange, timeRangeMs } from '../context/TimeRangeContext';
import { usePolling } from '../hooks/usePolling';

const KNOWN_TYPES = [
  'brute_force', 'sql_injection', 'port_scan', 'credential_stuffing',
  'vulnerability_scan', 'botnet_beacon', 'directory_traversal',
  'ransomware_probe', 'data_exfiltration', 'normal_traffic',
];

const TYPE_COLORS: Record<string, string> = {
  brute_force: '#ef4444',
  sql_injection: '#f59e0b',
  port_scan: '#3b82f6',
  credential_stuffing: '#8b5cf6',
  vulnerability_scan: '#06b6d4',
  botnet_beacon: '#10b981',
  directory_traversal: '#f97316',
  ransomware_probe: '#dc2626',
  data_exfiltration: '#ec4899',
  normal_traffic: '#6b7280',
  unknown: '#4b5563',
};

function formatTime(ts: string): string {
  try {
    return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  } catch { return ts; }
}

export default function AttackTimeline() {
  const { range } = useTimeRange();
  const [raw, setRaw] = useState<TimelinePoint[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [zoomStart, setZoomStart] = useState<number | null>(null);
  const [zoomEnd, setZoomEnd] = useState<number | null>(null);
  const [zoomDomain, setZoomDomain] = useState<[number, number] | null>(null);
  const chartRef = useRef<HTMLDivElement>(null);

  const fetch = useCallback(async () => {
    try {
      const hours = Math.ceil(timeRangeMs(range) / 3600000);
      const data = await api.getTimeline(Math.max(hours, 1));
      setRaw(data);
      setError(null);
    } catch (e: any) {
      setError(e.message);
    }
  }, [range]);

  useEffect(() => { fetch(); }, [fetch]);
  usePolling(fetch, 60000);

  const timestampsMemo = useMemo(() => {
    if (raw.length === 0) return [];
    return [...new Set(raw.map((d) => d.timestamp))].sort();
  }, [raw]);

  const allTypesMemo = useMemo(() => {
    if (raw.length === 0) return KNOWN_TYPES;
    return [...new Set([...KNOWN_TYPES, ...raw.map((d) => d.attack_type)])];
  }, [raw]);

  const chartDataMemo = useMemo(() => {
    if (raw.length === 0) return [];
    const timestamps = [...new Set(raw.map((d) => d.timestamp))].sort();
    const allTypes = [...new Set([...KNOWN_TYPES, ...raw.map((d) => d.attack_type)])];
    const bucketMap = new Map<string, Record<string, number>>();
    for (const ts of timestamps) {
      const b: Record<string, number> = {};
      for (const t of allTypes) b[t] = 0;
      bucketMap.set(ts, b);
    }
    for (const d of raw) {
      const b = bucketMap.get(d.timestamp);
      if (b) b[d.attack_type] = (b[d.attack_type] || 0) + d.count;
    }
    return timestamps.map((ts) => {
      const bucket = bucketMap.get(ts)!;
      const point: Record<string, string | number> = { time: formatTime(ts), ts, total: 0 };
      for (const t of allTypes) {
        const v = bucket[t] || 0;
        point[t] = v;
        point.total = (point.total as number) + v;
      }
      return point;
    });
  }, [raw]);

  const handleMouseDown = useCallback((e: any) => {
    if (e?.activeLabel) {
      const idx = chartDataMemo.findIndex((d) => d.time === e.activeLabel);
      if (idx >= 0) setZoomStart(idx);
    }
  }, [chartDataMemo]);

  const handleMouseUp = useCallback(() => {
    if (zoomStart !== null && zoomEnd !== null) {
      const [s, e] = zoomStart < zoomEnd ? [zoomStart, zoomEnd] : [zoomEnd, zoomStart];
      if (e - s > 1) setZoomDomain([s, e]);
    }
    setZoomStart(null);
    setZoomEnd(null);
  }, [zoomStart, zoomEnd]);

  const handleMouseMove = useCallback((e: any) => {
    if (zoomStart !== null && e?.activeLabel) {
      const idx = chartDataMemo.findIndex((d) => d.time === e.activeLabel);
      if (idx >= 0) setZoomEnd(idx);
    }
  }, [zoomStart, chartDataMemo]);

  if (error) {
    return (
      <div className="card">
        <h2 className="text-lg font-semibold mb-3 text-white">Attack Timeline</h2>
        <div className="flex items-center justify-center h-[250px] text-red-400 text-sm">Timeline unavailable</div>
      </div>
    );
  }

  if (raw.length === 0) {
    return (
      <div className="card">
        <h2 className="text-lg font-semibold mb-3 text-white">Attack Timeline</h2>
        <div className="flex flex-col items-center justify-center h-[250px] text-gray-500">
          <motion.div animate={{ y: [0, -6, 0] }} transition={{ duration: 3, repeat: Infinity }} className="text-4xl mb-3 opacity-40">📊</motion.div>
          <p className="text-sm">No timeline data yet</p>
        </div>
      </div>
    );
  }

  const totalByType = allTypesMemo
    .map((t) => ({ type: t, total: raw.filter((d) => d.attack_type === t).reduce((s, d) => s + d.count, 0) }))
    .sort((a, b) => b.total - a.total);

  const totalAttacks = raw.reduce((s, d) => s + d.count, 0);
  const meaningfulTypes = totalByType.filter((t) => t.total > 0 && t.type !== 'normal_traffic');
  const headerTypes = meaningfulTypes.length > 0 ? meaningfulTypes.slice(0, 5) : totalByType.slice(0, 5);

  const displayData = zoomDomain ? chartDataMemo.slice(zoomDomain[0], zoomDomain[1] + 1) : chartDataMemo;

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="card" ref={chartRef}>
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-semibold text-white">Attack Timeline</h2>
          <span className="text-[10px] text-gray-500 bg-white/[0.04] px-2 py-0.5 rounded-md font-mono">{totalAttacks} events · {timestampsMemo.length}h</span>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {headerTypes.map((t) => (
            <span key={t.type} className="text-[9px] text-gray-400 bg-white/[0.04] px-1.5 py-0.5 rounded-md whitespace-nowrap" style={{ borderLeft: `2px solid ${TYPE_COLORS[t.type] || '#6b7280'}` }}>
              {typeof t.type === 'string' ? t.type.replace(/_/g, ' ') : ''}: {t.total}
            </span>
          ))}
          {zoomDomain && (
            <button onClick={() => setZoomDomain(null)} className="text-[9px] text-cyan-400 bg-cyan-500/10 px-1.5 py-0.5 rounded-md border border-cyan-500/20 font-mono">
              RESET ZOOM
            </button>
          )}
        </div>
      </div>

      <div className="bg-white/[0.02] rounded-2xl p-4 border border-white/[0.04]">
        <ResponsiveContainer width="100%" height={250}>
          <BarChart data={displayData} onMouseDown={handleMouseDown} onMouseUp={handleMouseUp} onMouseMove={handleMouseMove}>
            <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.04)" />
            <XAxis dataKey="time" tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} interval="preserveStartEnd" />
            <YAxis tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} />
            <Tooltip
              contentStyle={{ background: 'rgba(15,15,25,0.95)', border: '1px solid rgba(255,255,255,0.1)', borderRadius: '12px', color: '#e5e7eb', fontSize: '12px', boxShadow: '0 8px 32px rgba(0,0,0,0.4)' }}
              formatter={(value: number, name: string) => [<span key={name} style={{ color: TYPE_COLORS[name] || '#6b7280' }}>{value}</span>, name.replace(/_/g, ' ')]}
              labelFormatter={(label: string) => `Time: ${label}`}
            />
            <Legend wrapperStyle={{ fontSize: '9px', color: '#9ca3af', paddingTop: '8px' }} iconType="circle" iconSize={6} />
            {zoomStart !== null && zoomEnd !== null && (
              <ReferenceArea
                x1={chartDataMemo[Math.min(zoomStart, zoomEnd)]?.time}
                x2={chartDataMemo[Math.max(zoomStart, zoomEnd)]?.time}
                fill="rgba(0,245,255,0.1)"
                fillOpacity={0.3}
              />
            )}
            {allTypesMemo.filter((t) => t !== 'normal_traffic').map((type) => (
              <Bar key={type} dataKey={type} stackId="a" fill={TYPE_COLORS[type] || '#4b5563'} radius={[2, 2, 0, 0]} />
            ))}
            <Bar dataKey="normal_traffic" stackId="a" fill="#6b7280" radius={[2, 2, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </motion.div>
  );
}