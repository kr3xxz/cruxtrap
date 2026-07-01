import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer, CartesianGrid,
} from 'recharts';
import { api } from '../api/client';
import type { TimelinePoint } from '../types';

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
};

export default function AttackTimeline() {
  const [data, setData] = useState<TimelinePoint[]>([]);

  useEffect(() => {
    api.getTimeline(24).then(setData).catch(() => {});
  }, []);

  if (data.length === 0) {
    return (
      <div className="card">
        <h2 className="text-lg font-semibold mb-3 text-white">Attack Timeline (24h)</h2>
        <div className="flex flex-col items-center justify-center h-[250px] text-gray-500">
          <motion.div
            animate={{ y: [0, -6, 0] }}
            transition={{ duration: 3, repeat: Infinity }}
            className="text-4xl mb-3 opacity-40"
          >
            📊
          </motion.div>
          <p className="text-sm">No timeline data yet</p>
        </div>
      </div>
    );
  }

  const timestamps = [...new Set(data.map((d) => d.timestamp))].slice(-24);
  const types = [...new Set(data.map((d) => d.attack_type))];

  const chartData = timestamps.map((ts) => {
    const point: Record<string, string | number> = {
      time: new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    };
    types.forEach((type) => {
      const match = data.find((d) => d.timestamp === ts && d.attack_type === type);
      point[type] = match?.count || 0;
    });
    return point;
  });

  const totalByType = types.map((type) => ({
    type,
    total: data.filter((d) => d.attack_type === type).reduce((s, d) => s + d.count, 0),
  })).sort((a, b) => b.total - a.total);

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className="card"
    >
      <div className="flex items-center justify-between mb-4">
        <h2 className="text-lg font-semibold text-white">Attack Timeline (24h)</h2>
        <div className="flex items-center gap-2">
          {totalByType.slice(0, 3).map((t) => (
            <span key={t.type} className="text-[9px] text-gray-500 bg-white/[0.04] px-1.5 py-0.5 rounded-md">
              {t.type}: {t.total}
            </span>
          ))}
        </div>
      </div>

      <div className="bg-white/[0.02] rounded-2xl p-4 border border-white/[0.04]">
        <ResponsiveContainer width="100%" height={250}>
          <BarChart data={chartData} stackOffset="expand">
            <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.04)" />
            <XAxis
              dataKey="time"
              tick={{ fill: '#6b7280', fontSize: 10 }}
              axisLine={false}
              tickLine={false}
              interval="preserveStartEnd"
            />
            <YAxis tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} />
            <Tooltip
              contentStyle={{
                background: 'rgba(15,15,25,0.95)',
                border: '1px solid rgba(255,255,255,0.1)',
                borderRadius: '12px',
                color: '#e5e7eb',
                fontSize: '12px',
                boxShadow: '0 8px 32px rgba(0,0,0,0.4)',
              }}
              formatter={(value: number, name: string) => [
                <span key={name} style={{ color: TYPE_COLORS[name] || '#6b7280' }}>{value}</span>,
                name,
              ]}
            />
            <Legend
              wrapperStyle={{ fontSize: '9px', color: '#9ca3af', paddingTop: '8px' }}
              iconType="circle"
              iconSize={6}
            />
            {types.map((type) => (
              <Bar
                key={type}
                dataKey={type}
                stackId="a"
                fill={TYPE_COLORS[type] || '#6b7280'}
                opacity={0.85}
                radius={[2, 2, 0, 0]}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
    </motion.div>
  );
}
