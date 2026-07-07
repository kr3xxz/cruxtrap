import React, { useEffect, useState, useRef } from 'react';
import { motion } from 'framer-motion';
import L from 'leaflet';
import { api } from '../api/client';
import type { HeatmapPoint, GeoDetailPoint } from '../types';

interface Props {
  fullScreen?: boolean;
}

interface ProtocolCount { protocol: string; count: number }

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#dc2626',
  high: '#ef4444',
  medium: '#f59e0b',
  low: '#3b82f6',
  info: '#6b7280',
};

const PROTOCOL_COLORS: Record<string, string> = {
  ssh: '#34d399',
  http: '#60a5fa',
  ftp: '#f59e0b',
  mysql: '#f472b6',
  redis: '#ef4444',
  telnet: '#a78bfa',
  rdp: '#22d3ee',
  smb: '#fb923c',
};

const SEVERITY_ORDER = ['all', 'critical', 'high', 'medium', 'low'] as const;
type SevFilter = (typeof SEVERITY_ORDER)[number];

const TIME_OPTIONS = [
  { label: '6h', value: 6 },
  { label: '12h', value: 12 },
  { label: '24h', value: 24 },
  { label: '7d', value: 168 },
];

const TILE_URL = 'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png';
const FALLBACK_TILE_URL = 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png';

export default function GeoMap({ fullScreen }: Props) {
  const [heatmapPoints, setHeatmapPoints] = useState<HeatmapPoint[]>([]);
  const [detailPoints, setDetailPoints] = useState<GeoDetailPoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [hours, setHours] = useState(24);
  const [sevFilter, setSevFilter] = useState<SevFilter>('all');
  const [hoveredPoint, setHoveredPoint] = useState<GeoDetailPoint | null>(null);

  const containerRef = useRef<HTMLDivElement>(null);
  const mapRef = useRef<L.Map | null>(null);
  const heatLayerRef = useRef<L.LayerGroup | null>(null);
  const markerLayerRef = useRef<L.LayerGroup | null>(null);
  const initialized = useRef(false);

  const [protocolFilter, setProtocolFilter] = useState<string | null>(null);
  const [showPaths, setShowPaths] = useState(false);
  const [protocolCounts, setProtocolCounts] = useState<ProtocolCount[]>([]);

  const minSevParam = sevFilter === 'all' ? undefined : sevFilter;

  useEffect(() => {
    setLoading(true);
    setError(null);
    Promise.all([
      api.getHeatmap(hours, minSevParam),
      api.getGeoPoints(hours, fullScreen ? 500 : 200, minSevParam),
    ]).then(([heat, pts]) => {
      setHeatmapPoints(heat);
      const filtered = protocolFilter ? pts.filter(p => p.attack_type?.toLowerCase().includes(protocolFilter.toLowerCase())) : pts;
      setDetailPoints(filtered);
      const counts: Record<string, number> = {};
      pts.forEach(p => {
        const proto = p.attack_type || 'unknown';
        counts[proto] = (counts[proto] || 0) + 1;
      });
      setProtocolCounts(Object.entries(counts).map(([protocol, count]) => ({ protocol, count })).sort((a, b) => b.count - a.count));
      setLoading(false);
    }).catch((err) => {
      setError(err instanceof Error ? err.message : 'Failed to load geo data');
      setLoading(false);
    });
  }, [hours, sevFilter, fullScreen, minSevParam, protocolFilter]);

  // Init map once
  useEffect(() => {
    if (initialized.current || !containerRef.current) return;
    initialized.current = true;

    try {
      const map = L.map(containerRef.current, {
        center: [20, 0],
        zoom: 2,
        zoomControl: false,
        attributionControl: false,
      });

      const primary = L.tileLayer(TILE_URL, { maxZoom: 18 }).addTo(map);
      primary.on('tileerror', () => {
        if (map.hasLayer(primary)) {
          map.removeLayer(primary);
          L.tileLayer(FALLBACK_TILE_URL, { maxZoom: 18 }).addTo(map);
        }
      });

      heatLayerRef.current = L.layerGroup().addTo(map);
      markerLayerRef.current = L.layerGroup().addTo(map);

      mapRef.current = map;
      setTimeout(() => map.invalidateSize(), 200);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Map init failed');
    }
  }, []);

  // Render layers when data changes
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;

    // Clear heat layer
    if (heatLayerRef.current) {
      heatLayerRef.current.clearLayers();
    }

    // Clear markers
    if (markerLayerRef.current) {
      markerLayerRef.current.clearLayers();
    }

    // Native heatmap using overlapping semi-transparent circles
    const heatPts = heatmapPoints.filter((p) => p.latitude !== 0 && p.longitude !== 0);
    if (heatPts.length > 0 && heatLayerRef.current) {
      const maxIntensity = Math.max(...heatPts.map((p) => p.intensity), 1);

      heatPts.forEach((p) => {
        const norm = Math.min(p.intensity / maxIntensity, 1);
        const radius = 8 + norm * 20;
        const alpha = 0.1 + norm * 0.3;

        L.circleMarker([p.latitude, p.longitude], {
          radius,
          color: '#3b82f6',
          fillColor: '#3b82f6',
          fillOpacity: alpha,
          weight: 0,
          opacity: 0,
        }).addTo(heatLayerRef.current!);
      });
    }

    // Detail markers (severity-colored circles)
    const details = detailPoints.filter((p) => p.latitude !== 0 && p.longitude !== 0);
    if (details.length > 0 && markerLayerRef.current) {
      details.forEach((p) => {
        const color = SEVERITY_COLORS[p.severity] || '#6b7280';
        const radius = Math.min(4 + Math.sqrt(p.count) * 1.5, 14);
        const opacity = Math.min(0.4 + p.count * 0.02, 0.9);

        const marker = L.circleMarker([p.latitude, p.longitude], {
          radius,
          color,
          fillColor: color,
          fillOpacity: opacity,
          weight: 1,
          opacity: 0.6,
        });

        marker.bindTooltip(
          `<div style="font-family:monospace;font-size:12px;line-height:1.6">
            <strong style="color:${color}">${p.count}x ${p.attack_type}</strong><br/>
            <span style="color:#9ca3af">${p.country || 'Unknown'}${p.city ? ` · ${p.city}` : ''}</span><br/>
            <span style="color:${color}">${p.severity.toUpperCase()}</span>
          </div>`,
          { direction: 'top', offset: [0, -radius - 4], className: 'geo-tooltip' }
        );

        marker.on('mouseover', () => setHoveredPoint(p));
        marker.on('mouseout', () => setHoveredPoint(null));

        markerLayerRef.current!.addLayer(marker);
      });
    }

    setTimeout(() => map.invalidateSize(), 100);
  }, [heatmapPoints, detailPoints, fullScreen]);

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className="card"
    >
      <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
        <h2 className="text-lg font-semibold text-white">
          {fullScreen ? 'Geographic Heatmap' : 'Attack Map'}
        </h2>

        <div className="flex items-center gap-3 flex-wrap">
          <div className="flex bg-gray-800 rounded-lg p-0.5 gap-0.5">
            {TIME_OPTIONS.map((opt) => (
              <button
                key={opt.value}
                onClick={() => setHours(opt.value)}
                className={`px-2.5 py-1 text-xs rounded-md transition-colors ${
                  hours === opt.value
                    ? 'bg-blue-600 text-white'
                    : 'text-gray-400 hover:text-white'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="flex bg-gray-800 rounded-lg p-0.5 gap-0.5">
            {SEVERITY_ORDER.map((sev) => (
              <button
                key={sev}
                onClick={() => setSevFilter(sev)}
                className={`px-2.5 py-1 text-xs rounded-md capitalize transition-colors ${
                  sevFilter === sev
                    ? 'bg-blue-600 text-white'
                    : 'text-gray-400 hover:text-white'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          <button
            onClick={() => setShowPaths(!showPaths)}
            className={`px-2.5 py-1 text-xs rounded-md transition-colors ${
              showPaths ? 'bg-purple-600 text-white' : 'bg-gray-800 text-gray-400 hover:text-white'
            }`}
          >
            Paths
          </button>
        </div>
      </div>

      <div
        className={`glass rounded-xl ${fullScreen ? 'h-[600px]' : 'h-[300px]'} relative overflow-hidden`}
      >
        <div ref={containerRef} className="w-full h-full" />

        {loading && (
          <div className="absolute inset-0 flex items-center justify-center z-[10000] bg-dark-900/60 backdrop-blur-sm pointer-events-none">
            <div className="flex items-center gap-2">
              <div className="w-5 h-5 border-2 border-blue-500 border-t-transparent rounded-full animate-spin" />
              <span className="text-sm text-gray-400">Loading geo data...</span>
            </div>
          </div>
        )}

        {error && !loading && (
          <div className="absolute inset-0 flex items-center justify-center z-[10000] bg-dark-900/80 pointer-events-none">
            <div className="text-center p-8">
              <div className="text-4xl mb-2">⚠️</div>
              <p className="text-red-400">{error}</p>
            </div>
          </div>
        )}

        {!loading && !error && heatmapPoints.length === 0 && detailPoints.length === 0 && (
          <div className="absolute inset-0 flex items-center justify-center z-[10000] bg-dark-900/60 pointer-events-none">
            <div className="text-center p-8">
              <motion.div
                animate={{ y: [0, -5, 0] }}
                transition={{ duration: 3, repeat: Infinity }}
                className="text-4xl mb-2"
              >
                🌍
              </motion.div>
              <p className="text-gray-400">No geo data available</p>
              <p className="text-xs mt-2 text-gray-600">
                {sevFilter !== 'all'
                  ? `No ${sevFilter} severity events with coordinates found.`
                  : 'Events with coordinates will appear here.'}
              </p>
            </div>
          </div>
        )}

        {/* Legends */}
        <div className="absolute bottom-3 right-3 z-[10000] bg-gray-900/80 backdrop-blur-sm rounded-lg px-3 py-2 text-xs space-y-1 pointer-events-none">
          <div className="text-gray-400 font-semibold mb-1">Severity</div>
          {Object.entries(SEVERITY_COLORS).map(([sev, color]) => (
            <div key={sev} className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full inline-block" style={{ backgroundColor: color }} />
              <span className="text-gray-300 capitalize">{sev}</span>
            </div>
          ))}
        </div>

        <div className="absolute bottom-3 left-3 z-[10000] bg-gray-900/80 backdrop-blur-sm rounded-lg px-3 py-2 text-xs pointer-events-none">
          <div className="text-gray-400 font-semibold mb-1">Heat Density</div>
          <div className="w-32 h-2 rounded-full" style={{
            background: 'linear-gradient(to right, rgba(59,130,246,0.1), rgba(59,130,246,0.4))',
          }} />
          <div className="flex justify-between text-gray-500 mt-0.5">
            <span>Low</span>
            <span>High</span>
          </div>
        </div>
      </div>

      {protocolCounts.length > 0 && (
        <div className="mt-3 flex items-center gap-2 flex-wrap">
          <span className="text-[9px] text-gray-600 uppercase tracking-wider">Protocols:</span>
          {protocolCounts.slice(0, 8).map(({ protocol, count }) => (
            <button
              key={protocol}
              onClick={() => setProtocolFilter(protocolFilter === protocol ? null : protocol)}
              className={`flex items-center gap-1 px-2 py-0.5 rounded text-[9px] font-mono transition-colors ${
                protocolFilter === protocol
                  ? 'bg-white/10 text-gray-200'
                  : 'text-gray-500 hover:text-gray-400'
              }`}
            >
              <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: PROTOCOL_COLORS[protocol.toLowerCase()] || '#6b7280' }} />
              {protocol}
              <span className="text-gray-600">{count}</span>
            </button>
          ))}
          {protocolFilter && (
            <button
              onClick={() => setProtocolFilter(null)}
              className="text-[9px] text-gray-600 hover:text-gray-400"
            >
              Clear
            </button>
          )}
        </div>
      )}

      {showPaths && (
        <div className="mt-3 glass-inset rounded-xl p-3">
          <h4 className="text-[10px] text-gray-500 uppercase tracking-wider mb-2">Country Attack Density</h4>
          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-1">
            {Object.entries(
              detailPoints.reduce((acc: Record<string, { count: number; sevs: string[] }>, p) => {
                const c = p.country || 'Unknown';
                if (!acc[c]) acc[c] = { count: 0, sevs: [] };
                acc[c].count += p.count;
                if (p.severity) acc[c].sevs.push(p.severity);
                return acc;
              }, {})
            )
              .sort((a, b) => b[1].count - a[1].count)
              .slice(0, 24)
              .map(([country, data]) => {
                const topSev = data.sevs.sort((a, b) => {
                  const order = ['critical', 'high', 'medium', 'low', 'info'];
                  return order.indexOf(a) - order.indexOf(b);
                })[0] || 'info';
                return (
                  <div key={country} className="glass-inset rounded-lg p-1.5 text-center">
                    <div className="text-[11px] font-bold text-white">{country}</div>
                    <div className="text-[9px] font-mono text-gray-400">{data.count}</div>
                    {topSev && (
                      <span className="text-[8px]" style={{ color: SEVERITY_COLORS[topSev] }}>
                        ●
                      </span>
                    )}
                  </div>
                );
              })}
          </div>
        </div>
      )}
    </motion.div>
  );
}
