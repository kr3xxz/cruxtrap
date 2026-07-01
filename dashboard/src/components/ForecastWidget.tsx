import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import {
  AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
} from 'recharts';
import { api } from '../api/client';
import type { ForecastData } from '../types';

const TREND_CONFIG: Record<string, { icon: string; color: string; label: string }> = {
  increasing: { icon: '📈', color: '#ef4444', label: 'Increasing' },
  stable: { icon: '➡️', color: '#f59e0b', label: 'Stable' },
  decreasing: { icon: '📉', color: '#10b981', label: 'Decreasing' },
};

export default function ForecastWidget() {
  const [data, setData] = useState<ForecastData | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.getForecast(12).then((d) => { setData(d); setLoading(false); }).catch(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="card">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold text-white">Attack Forecast</h2>
        </div>
        <div className="skeleton h-[220px] rounded-xl" />
      </div>
    );
  }

  if (!data || data.forecasts.length === 0) {
    return (
      <div className="card">
        <h2 className="text-lg font-semibold mb-4 text-white">Attack Forecast</h2>
        <div className="flex flex-col items-center justify-center py-12 text-gray-500">
          <motion.div
            animate={{ y: [0, -6, 0] }}
            transition={{ duration: 3, repeat: Infinity }}
            className="text-5xl mb-3 opacity-50"
          >
            🔮
          </motion.div>
          <p className="text-sm">No forecast data yet</p>
          <p className="text-[10px] text-gray-600 mt-1">Enough data will be collected after a few hours of operation.</p>
        </div>
      </div>
    );
  }

  const trendCfg = TREND_CONFIG[data.trend] || TREND_CONFIG.stable;
  const chartData = data.forecasts.map((f) => ({
    hour: new Date(f.forecast_hour).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    predicted: Math.round(f.predicted_count),
    lower: Math.max(0, Math.round(f.lower_bound)),
    upper: Math.round(f.upper_bound),
  }));

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className="card"
    >
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-semibold text-white">Attack Forecast</h2>
          <motion.div
            animate={{ scale: [1, 1.1, 1] }}
            transition={{ duration: 2, repeat: Infinity }}
            className="text-lg"
          >
            {trendCfg.icon}
          </motion.div>
        </div>
        <div className="flex items-center gap-4 text-xs">
          <div className="text-right">
            <div className="text-[9px] text-gray-600 uppercase tracking-wider">Now</div>
            <div className="text-lg font-bold font-mono text-white">{data.current_hour_count}</div>
          </div>
          <div className="w-px h-8 bg-white/[0.06]" />
          <div className="text-right">
            <div className="text-[9px] text-gray-600 uppercase tracking-wider">Trend</div>
            <div className="text-sm font-semibold" style={{ color: trendCfg.color }}>{trendCfg.label}</div>
          </div>
          <div className="w-px h-8 bg-white/[0.06]" />
          <div className="text-right">
            <div className="text-[9px] text-gray-600 uppercase tracking-wider">Peak</div>
            <div className="text-lg font-bold font-mono" style={{ color: trendCfg.color }}>
              {Math.max(...data.forecasts.map((f) => f.predicted_count))}
            </div>
          </div>
        </div>
      </div>

      <div className="bg-white/[0.02] rounded-2xl p-4 border border-white/[0.04]">
        <ResponsiveContainer width="100%" height={200}>
          <AreaChart data={chartData} margin={{ top: 5, right: 5, left: -20, bottom: 0 }}>
            <defs>
              <linearGradient id="predictedGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3} />
                <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="bandGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#1e40af" stopOpacity={0.2} />
                <stop offset="95%" stopColor="#1e40af" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.04)" />
            <XAxis
              dataKey="hour"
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
              formatter={(value: number) => [value, 'attacks']}
            />
            <Area
              type="monotone"
              dataKey="upper"
              stroke="none"
              fill="url(#bandGrad)"
              dot={false}
              activeDot={false}
            />
            <Area
              type="monotone"
              dataKey="lower"
              stroke="none"
              fill="url(#bandGrad)"
              dot={false}
              activeDot={false}
            />
            <Area
              type="monotone"
              dataKey="predicted"
              stroke="#3b82f6"
              strokeWidth={2}
              fill="url(#predictedGrad)"
              dot={{ r: 3, fill: '#3b82f6', stroke: '#1e40af', strokeWidth: 1 }}
              activeDot={{ r: 5, fill: '#60a5fa', stroke: '#2563eb', strokeWidth: 2 }}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      <div className="flex gap-4 mt-3 text-[10px] text-gray-600">
        <span className="flex items-center gap-1.5">
          <span className="w-3 h-0.5 rounded bg-blue-500" />
          Predicted
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-3 h-2 rounded-sm bg-blue-900/30" />
          80% confidence band
        </span>
        <span className="flex items-center gap-1.5 ml-auto">
          {data.forecasts.length} forecasts
        </span>
      </div>
    </motion.div>
  );
}
