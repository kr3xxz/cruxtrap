import React, { useEffect, useState, useRef } from 'react';
import { motion } from 'framer-motion';
import { api } from '../api/client';
import type { HeatmapPoint } from '../types';

interface Props {
  fullScreen?: boolean;
}

export default function GeoMap({ fullScreen }: Props) {
  const [heatmapPoints, setHeatmapPoints] = useState<HeatmapPoint[]>([]);
  const [mapLoaded, setMapLoaded] = useState(false);
  const mapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api.getHeatmap(24).then(setHeatmapPoints).catch(() => {});
  }, []);

  useEffect(() => {
    if (!mapRef.current || heatmapPoints.length === 0 || mapLoaded) return;
    setMapLoaded(true);

    import('leaflet').then((L) => {
      import('leaflet.heat').then(() => {
        const map = L.map(mapRef.current!, {
          center: [20, 0],
          zoom: 2,
          zoomControl: false,
          attributionControl: false,
        });

        L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
          maxZoom: 18,
        }).addTo(map);

        const points: Array<[number, number, number]> = heatmapPoints
          .filter((p) => p.latitude !== 0 && p.longitude !== 0)
          .map((p) => [p.latitude, p.longitude, Math.min(p.intensity, 1)]);

        if (points.length > 0) {
          (L as any).heatLayer(points, {
            radius: 25,
            blur: 15,
            maxZoom: 10,
            max: 1.0,
            gradient: { 0.2: '#3b82f6', 0.4: '#06b6d4', 0.6: '#f59e0b', 0.8: '#ef4444', 1.0: '#dc2626' },
          }).addTo(map);
        }

        setTimeout(() => map.invalidateSize(), 300);
      });
    });
  }, [heatmapPoints, mapLoaded]);

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className={`card ${fullScreen ? '' : ''}`}
    >
      <h2 className="text-lg font-semibold mb-4 text-white">
        {fullScreen ? 'Geographic Heatmap' : 'Attack Map'}
      </h2>
      <div
        className={`glass rounded-xl ${fullScreen ? 'h-[600px]' : 'h-[300px]'} relative overflow-hidden`}
      >
        {heatmapPoints.length > 0 ? (
          <div ref={mapRef} className="w-full h-full" />
        ) : (
          <div className="flex items-center justify-center h-full text-gray-500">
            <div className="text-center p-8">
              <motion.div
                animate={{ y: [0, -5, 0] }}
                transition={{ duration: 3, repeat: Infinity }}
                className="text-4xl mb-2"
              >
                🌍
              </motion.div>
              <p>No geo data available for heatmap</p>
              <p className="text-xs mt-2 text-gray-600">Events with coordinates will appear here.</p>
            </div>
          </div>
        )}
      </div>
    </motion.div>
  );
}
