import React, { useState, useMemo } from 'react';
import { motion } from 'framer-motion';
import { api } from '../api/client';
import { usePolling } from '../hooks/usePolling';

interface GeoPoint {
  lat: number;
  lon: number;
  country?: string;
  city?: string;
  count: number;
  severity: string;
  honeypot: string;
}

const COUNTRY_COORDS: Record<string, { lat: number; lon: number }> = {
  US: { lat: 39.8283, lon: -98.5795 },
  CN: { lat: 35.8617, lon: 104.1954 },
  RU: { lat: 61.524, lon: 105.3188 },
  DE: { lat: 51.1657, lon: 10.4515 },
  NL: { lat: 52.1326, lon: 5.2913 },
  FR: { lat: 46.6034, lon: 1.8883 },
  GB: { lat: 55.3781, lon: -3.436 },
  BR: { lat: -14.235, lon: -51.9253 },
  IN: { lat: 20.5937, lon: 78.9629 },
  JP: { lat: 36.2048, lon: 138.2529 },
  KR: { lat: 35.9078, lon: 127.7669 },
  SG: { lat: 1.3521, lon: 103.8198 },
  HK: { lat: 22.3193, lon: 114.1694 },
  TW: { lat: 23.6978, lon: 120.9605 },
  ID: { lat: -0.7893, lon: 113.9213 },
};

const HONEYPOT_COLORS: Record<string, string> = {
  ssh: '#06b6d4', http: '#3b82f6', ftp: '#f97316',
};

function getSeverityColor(sev: string): string {
  const colors: Record<string, string> = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#3b82f6', info: '#6b7280' };
  return colors[sev] || '#6b7280';
}

export default function GeoMap() {
  const [points, setPoints] = useState<GeoPoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [hovered, setHovered] = useState<string | null>(null);

  usePolling(async () => {
    try {
      const res = await fetch('/api/geo/points');
      const geoData = await res.json();
      setPoints(Array.isArray(geoData) ? geoData : []);
    } catch { /* silent */ }
    setLoading(false);
  }, 30000);

  const countryData = useMemo(() => {
    const map = new Map<string, { count: number; severity: string; honeypots: Set<string> }>();
    for (const p of points) {
      const key = p.country || 'Unknown';
      if (!map.has(key)) map.set(key, { count: 0, severity: 'info', honeypots: new Set() });
      const entry = map.get(key)!;
      entry.count += p.count;
      entry.honeypots.add(p.honeypot);
      const sevOrder = ['info', 'low', 'medium', 'high', 'critical'];
      if (sevOrder.indexOf(p.severity) > sevOrder.indexOf(entry.severity)) entry.severity = p.severity;
    }
    return Array.from(map.entries()).sort((a, b) => b[1].count - a[1].count);
  }, [points]);

  const maxCount = Math.max(...countryData.map(([, d]) => d.count), 1);

  if (loading) {
    return (
      <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="card-neon">
        <h2 className="text-lg font-bold gradient-text-neon font-cyber tracking-wider mb-4">THREAT_GEOGRAPHY</h2>
        <div className="flex items-center justify-center h-[400px]">
          <div className="animate-spin w-8 h-8 border-2 border-cyan-400/30 border-t-cyan-400 rounded-full" />
        </div>
      </motion.div>
    );
  }

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="card-neon">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-bold gradient-text-neon font-cyber tracking-wider">THREAT_GEOGRAPHY</h2>
          <span className="text-[10px] text-cyan-400/50 bg-[rgba(0,245,255,0.05)] px-2 py-0.5 rounded-md font-mono border border-[rgba(0,245,255,0.08)]">
            {points.reduce((s, p) => s + p.count, 0)} EVENTS · {countryData.length} COUNTRIES
          </span>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2 mb-6">
        {['ssh', 'http', 'ftp'].map((h) => {
          const count = points.filter((p) => p.honeypot === h).reduce((s, p) => s + p.count, 0);
          if (count === 0) return null;
          return (
            <div key={h} className="glass rounded-lg p-2 flex items-center gap-2" style={{ borderLeft: `2px solid ${HONEYPOT_COLORS[h] || '#6b7280'}` }}>
              <span className="text-[10px] font-mono uppercase tracking-wider text-gray-400">{h}</span>
              <span className="text-xs font-mono text-gray-200 ml-auto">{count}</span>
            </div>
          );
        })}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
        {countryData.slice(0, 24).map(([country, data]) => {
          const barWidth = (data.count / maxCount) * 100;
          const coords = COUNTRY_COORDS[country];
          return (
            <motion.div
              key={country}
              initial={{ opacity: 0, scale: 0.95 }}
              animate={{ opacity: 1, scale: 1 }}
              whileHover={{ scale: 1.02, y: -2 }}
              onMouseEnter={() => setHovered(country)}
              onMouseLeave={() => setHovered(null)}
              className="glass rounded-xl p-3 cursor-pointer relative overflow-hidden"
            >
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-2">
                  <span className="text-sm">{coords ? '🌍' : '📍'}</span>
                  <span className="text-sm font-mono font-semibold text-gray-200">{country}</span>
                </div>
                <span className="text-xs font-mono text-cyan-300">{data.count.toLocaleString()}</span>
              </div>

              <div className="h-1.5 rounded-full bg-[rgba(0,245,255,0.05)] overflow-hidden">
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${barWidth}%` }}
                  transition={{ duration: 0.8, ease: 'easeOut' }}
                  className="h-full rounded-full"
                  style={{ background: `linear-gradient(90deg, ${getSeverityColor(data.severity)}, ${getSeverityColor(data.severity)}88)`, boxShadow: `0 0 6px ${getSeverityColor(data.severity)}44` }}
                />
              </div>

              <div className="flex flex-wrap gap-1 mt-2">
                {Array.from(data.honeypots).map((h) => (
                  <span key={h} className="text-[8px] px-1 py-0.5 rounded font-mono" style={{ backgroundColor: `${HONEYPOT_COLORS[h] || '#6b7280'}22`, color: HONEYPOT_COLORS[h] || '#6b7280', border: `1px solid ${HONEYPOT_COLORS[h] || '#6b7280'}44` }}>
                    {h.toUpperCase()}
                  </span>
                ))}
                <span className={`text-[8px] px-1 py-0.5 rounded font-mono ${data.severity === 'critical' || data.severity === 'high' ? 'bg-red-500/10 text-red-300 border border-red-500/20' : 'bg-gray-500/10 text-gray-400 border border-gray-500/20'}`}>
                  {data.severity.toUpperCase()}
                </span>
              </div>
            </motion.div>
          );
        })}
      </div>

      {countryData.length === 0 && (
        <div className="flex flex-col items-center justify-center py-16 text-gray-500">
          <svg className="w-10 h-10 mb-3 text-gray-700" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1} d="M3.055 11H5a2 2 0 012 2v1a2 2 0 002 2 2 2 0 012 2v2.945M8 3.935V5.5A2.5 2.5 0 0010.5 8h.5a2 2 0 012 2 2 2 0 104 0 2 2 0 012-2h1.064M15 20.488V18a2 2 0 012-2h3.064M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
          </svg>
          <p className="text-sm font-mono tracking-wider text-gray-600 mt-2">NO_GEO_DATA_AVAILABLE</p>
          <p className="text-[10px] font-mono text-gray-700">Attack events will appear here once geo-enriched</p>
        </div>
      )}
    </motion.div>
  );
}

