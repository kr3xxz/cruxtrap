import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import type { DashboardSummary } from '../types';

interface Props {
  summary: DashboardSummary | null;
}

function AnimatedCounter({ value, suffix = '' }: { value: number; suffix?: string }) {
  const [display, setDisplay] = useState(0);
  useEffect(() => {
    if (!value) return;
    const duration = 800;
    const steps = 30;
    const increment = value / steps;
    let current = 0;
    const timer = setInterval(() => {
      current += increment;
      if (current >= value) {
        setDisplay(value);
        clearInterval(timer);
      } else {
        setDisplay(Math.floor(current));
      }
    }, duration / steps);
    return () => clearInterval(timer);
  }, [value]);
  return <>{display.toLocaleString()}{suffix}</>;
}

const cards = [
  {
    label: 'Total Attacks',
    key: 'total_attacks' as const,
    icon: '⚡',
    gradient: 'from-amber-500/20 via-orange-500/10 to-transparent',
    border: 'border-amber-500/20',
    iconBg: 'bg-amber-500/15',
    textColor: 'text-amber-400',
    accent: 'from-amber-500 to-orange-500',
  },
  {
    label: 'Unique IPs',
    key: 'unique_ips' as const,
    icon: '👤',
    gradient: 'from-blue-500/20 via-cyan-500/10 to-transparent',
    border: 'border-blue-500/20',
    iconBg: 'bg-blue-500/15',
    textColor: 'text-blue-400',
    accent: 'from-blue-500 to-cyan-500',
  },
  {
    label: 'Top Attack',
    key: 'top_attack_type' as const,
    icon: '🎯',
    gradient: 'from-purple-500/20 via-pink-500/10 to-transparent',
    border: 'border-purple-500/20',
    iconBg: 'bg-purple-500/15',
    textColor: 'text-purple-400',
    accent: 'from-purple-500 to-pink-500',
    isString: true,
  },
  {
    label: 'Active Honeypots',
    key: 'active_honeypots' as const,
    icon: '🛡️',
    gradient: 'from-green-500/20 via-emerald-500/10 to-transparent',
    border: 'border-green-500/20',
    iconBg: 'bg-green-500/15',
    textColor: 'text-green-400',
    accent: 'from-green-500 to-emerald-500',
  },
  {
    label: 'Last Hour',
    key: 'attacks_last_hour' as const,
    icon: '⏰',
    gradient: 'from-rose-500/20 via-pink-500/10 to-transparent',
    border: 'border-rose-500/20',
    iconBg: 'bg-rose-500/15',
    textColor: 'text-rose-400',
    accent: 'from-rose-500 to-pink-500',
  },
  {
    label: 'Countries',
    key: 'unique_countries' as const,
    icon: '🌍',
    gradient: 'from-cyan-500/20 via-teal-500/10 to-transparent',
    border: 'border-cyan-500/20',
    iconBg: 'bg-cyan-500/15',
    textColor: 'text-cyan-400',
    accent: 'from-cyan-500 to-teal-500',
  },
];

const severityColors = ['#ef4444', '#f59e0b', '#3b82f6', '#10b981', '#8b5cf6', '#06b6d4'];

export default function StatsCards({ summary }: Props) {
  if (!summary) return null;

  return (
    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
      {cards.map((card, i) => {
        const value = summary[card.key];
        return (
          <motion.div
            key={card.key}
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: i * 0.06, duration: 0.4, ease: 'easeOut' }}
            whileHover={{ y: -4, scale: 1.02 }}
            className={`relative glass rounded-2xl p-4 overflow-hidden group cursor-default ${card.border}`}
          >
            {/* Background gradient */}
            <div className={`absolute inset-0 bg-gradient-to-br ${card.gradient} opacity-0 group-hover:opacity-100 transition-opacity duration-500`} />

            {/* Colored top accent line */}
            <div className={`absolute top-0 left-4 right-4 h-0.5 bg-gradient-to-r ${card.accent} rounded-full opacity-60`} />

            {/* Decorative dots */}
            <div className="absolute -top-4 -right-4 w-16 h-16 opacity-[0.03]">
              <div className={`w-full h-full rounded-full bg-gradient-to-br ${card.accent}`} />
            </div>

            {/* Icon */}
            <div className={`relative w-9 h-9 rounded-xl ${card.iconBg} flex items-center justify-center mb-3 border border-white/[0.06]`}>
              <motion.span
                className="text-lg"
                animate={{ scale: [1, 1.15, 1] }}
                transition={{ duration: 3, repeat: Infinity, ease: 'easeInOut', delay: i * 0.4 }}
              >
                {card.icon}
              </motion.span>
            </div>

            {/* Value */}
            <div className={`relative text-2xl font-bold font-mono ${card.isString ? 'text-xs uppercase tracking-wider mt-1' : ''} text-white`}>
              {card.isString ? (
                <span className="text-sm uppercase tracking-wider">{String(value)}</span>
              ) : (
                <AnimatedCounter value={Number(value)} />
              )}
            </div>

            {/* Label */}
            <div className="relative text-[10px] text-gray-500 mt-1 uppercase tracking-wider font-medium">
              {card.label}
            </div>

            {/* Mini sparkline dots */}
            <div className="relative flex items-end gap-[2px] mt-3 opacity-30">
              {[...Array(12)].map((_, si) => (
                <div
                  key={si}
                  className="rounded-full"
                  style={{
                    width: 3,
                    height: `${Math.sin((si / 12) * Math.PI * 2 + i) * 6 + 10}px`,
                    background: `linear-gradient(to top, ${severityColors[i % severityColors.length]}, ${severityColors[(i + 1) % severityColors.length]})`,
                    opacity: 0.4,
                  }}
                />
              ))}
            </div>
          </motion.div>
        );
      })}
    </div>
  );
}
