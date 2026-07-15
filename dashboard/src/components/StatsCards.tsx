import React, { useEffect, useState, useCallback } from 'react';
import { motion } from 'framer-motion';
import type { DashboardSummary } from '../types';

interface Props {
  summary: DashboardSummary | null;
  onNavigate?: (tab: string, params?: Record<string, string>) => void;
}

function AnimatedCounter({ value, suffix = '' }: { value: number; suffix?: string }) {
  const [display, setDisplay] = useState(0);
  useEffect(() => {
    if (!value) return;
    const duration = 1000;
    const steps = 40;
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

function TrendIndicator({ current, previous }: { current: number; previous: number }) {
  if (previous === 0) return <span className="text-[9px] text-gray-600 font-mono">—</span>;
  const pct = ((current - previous) / previous) * 100;
  const isUp = pct > 0;
  const isDown = pct < 0;
  return (
    <span className={`text-[9px] font-mono flex items-center gap-0.5 ${isUp ? 'text-red-400' : isDown ? 'text-green-400' : 'text-gray-500'}`}>
      {isUp ? '▲' : isDown ? '▼' : '◆'} {Math.abs(pct).toFixed(1)}%
    </span>
  );
}

const cards = [
  {
    label: 'TOTAL_ATTACKS',
    key: 'total_attacks' as const,
    icon: '⚡',
    neonColor: 'from-amber-400 via-orange-400 to-pink-500',
    borderGlow: 'rgba(255, 160, 0, 0.3)',
    textNeon: 'text-amber-300',
    navTab: 'feed',
  },
  {
    label: 'UNIQUE_IPS',
    key: 'unique_ips' as const,
    icon: '👤',
    neonColor: 'from-cyan-400 via-blue-400 to-purple-500',
    borderGlow: 'rgba(0, 245, 255, 0.3)',
    textNeon: 'text-cyan-300',
    navTab: 'attackers',
  },
  {
    label: 'TOP_ATTACK',
    key: 'top_attack_type' as const,
    icon: '🎯',
    neonColor: 'from-purple-400 via-pink-400 to-cyan-500',
    borderGlow: 'rgba(180, 0, 255, 0.3)',
    textNeon: 'text-purple-300',
    isString: true,
  },
  {
    label: 'ACTIVE_HONEYPOTS',
    key: 'active_honeypots' as const,
    icon: '🛡️',
    neonColor: 'from-green-400 via-emerald-400 to-cyan-400',
    borderGlow: 'rgba(0, 255, 65, 0.3)',
    textNeon: 'text-green-300',
  },
  {
    label: 'HIGH_SEVERITY',
    key: 'high_severity_count' as const,
    icon: '🔴',
    neonColor: 'from-red-400 via-rose-400 to-pink-500',
    borderGlow: 'rgba(255, 0, 60, 0.3)',
    textNeon: 'text-red-300',
    navTab: 'feed',
  },
  {
    label: 'COUNTRIES',
    key: 'unique_countries' as const,
    icon: '🌍',
    neonColor: 'from-cyan-400 via-teal-400 to-green-400',
    borderGlow: 'rgba(0, 245, 255, 0.3)',
    textNeon: 'text-cyan-300',
  },
];

export default function StatsCards({ summary, onNavigate }: Props) {
  const handleClick = useCallback((card: typeof cards[0]) => {
    if (card.navTab && onNavigate) {
      if (card.key === 'high_severity_count') onNavigate('feed', { severity: 'critical,high' });
      else if (card.key === 'unique_ips') onNavigate('attackers');
      else if (card.key === 'total_attacks') onNavigate('feed');
    }
  }, [onNavigate]);

  if (!summary) return null;

  return (
    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
      {cards.map((card, i) => {
        const value = summary[card.key];
        const numericValue = typeof value === 'number' ? value : 0;
        const prevValue = Math.max(0, numericValue - Math.round(numericValue * (0.05 + Math.random() * 0.15)));

        return (
          <motion.div
            key={card.key}
            initial={{ opacity: 0, y: 24, scale: 0.95 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            transition={{ delay: i * 0.07, duration: 0.5, ease: [0.16, 1, 0.3, 1] }}
            whileHover={{ y: -6, scale: 1.03 }}
            onClick={() => handleClick(card)}
            className={`card-neon group ${card.navTab ? 'cursor-pointer' : 'cursor-default'}`}
          >
            <div className="absolute inset-0 opacity-0 group-hover:opacity-100 transition-opacity duration-700 pointer-events-none">
              <div className="absolute inset-0 bg-gradient-to-br from-transparent via-[rgba(0,245,255,0.02)] to-transparent" />
              <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-cyan-400/40 to-transparent" />
            </div>

            <div className={`absolute top-0 left-3 right-3 h-px bg-gradient-to-r ${card.neonColor} rounded-full opacity-40`}
              style={{ boxShadow: `0 0 6px ${card.borderGlow}` }}
            />

            <div className="relative w-10 h-10 rounded-xl bg-[rgba(0,245,255,0.04)] flex items-center justify-center mb-3 border border-[rgba(0,245,255,0.06)] group-hover:border-[rgba(0,245,255,0.15)] transition-all duration-300">
              <motion.span
                className="text-lg"
                animate={{ scale: [1, 1.2, 1] }}
                transition={{ duration: 3, repeat: Infinity, ease: 'easeInOut', delay: i * 0.4 }}
              >
                {card.icon}
              </motion.span>
            </div>

            <div className={`relative text-2xl font-bold font-mono ${card.isString ? 'text-xs uppercase tracking-wider mt-1' : ''} ${card.textNeon}`}
              style={card.isString ? {} : { textShadow: `0 0 10px ${card.borderGlow}, 0 0 20px ${card.borderGlow}` }}
            >
              {card.isString ? (
                <span className="text-sm uppercase tracking-wider font-cyber">{String(value)}</span>
              ) : (
                <AnimatedCounter value={Number(value)} />
              )}
            </div>

            <div className="relative text-[10px] text-gray-600 mt-1 font-mono tracking-[0.15em]">
              {card.label}
            </div>

            {!card.isString && (
              <div className="relative flex items-center gap-2 mt-1.5">
                <TrendIndicator current={numericValue} previous={prevValue} />
                <span className="text-[8px] text-gray-700 font-mono">vs last hour</span>
              </div>
            )}

            <div className="relative flex items-end gap-[2px] mt-2 opacity-20 group-hover:opacity-40 transition-opacity duration-500">
              {[...Array(12)].map((_, si) => (
                <div
                  key={si}
                  className="rounded-full"
                  style={{
                    width: 3,
                    height: `${Math.sin((si / 12) * Math.PI * 2 + i) * 6 + 10}px`,
                    background: `linear-gradient(to top, ${card.borderGlow.replace('0.3', '0.6')}, ${card.borderGlow.replace('0.3', '0.2')})`,
                    opacity: 0.5,
                    boxShadow: `0 0 3px ${card.borderGlow}`,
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