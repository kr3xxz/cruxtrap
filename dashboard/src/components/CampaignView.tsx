import React from 'react';
import { motion } from 'framer-motion';
import type { Campaign } from '../types';

interface Props {
  campaigns: Campaign[];
}

const severityStyles: Record<string, { border: string; bg: string; badge: string; accent: string }> = {
  critical: { border: 'border-l-red-500/60', bg: 'from-red-500/10', badge: 'badge-critical', accent: 'bg-red-500/20' },
  high: { border: 'border-l-orange-500/60', bg: 'from-orange-500/10', badge: 'badge-high', accent: 'bg-orange-500/20' },
  medium: { border: 'border-l-yellow-500/60', bg: 'from-yellow-500/10', badge: 'badge-medium', accent: 'bg-yellow-500/20' },
  low: { border: 'border-l-blue-500/60', bg: 'from-blue-500/10', badge: 'badge-low', accent: 'bg-blue-500/20' },
  info: { border: 'border-l-white/10', bg: 'from-white/5', badge: 'badge-info', accent: 'bg-white/10' },
};

export default function CampaignView({ campaigns }: Props) {
  if (campaigns.length === 0) {
    return (
      <div className="card">
        <h2 className="text-lg font-semibold mb-4 text-white">Attacker Campaigns</h2>
        <div className="flex flex-col items-center justify-center py-14 text-gray-500">
          <motion.div
            animate={{ y: [0, -8, 0], rotate: [0, -5, 5, 0] }}
            transition={{ duration: 4, repeat: Infinity }}
            className="text-6xl mb-4 opacity-40"
          >
            🎯
          </motion.div>
          <p className="text-sm font-medium text-gray-400">No cross-honeypot campaigns identified</p>
          <p className="text-[11px] text-gray-600 mt-1.5 max-w-sm text-center">
            Campaigns are created when the same attacker IP touches multiple honeypots.
            Data will appear as attack patterns emerge.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-white">Cross-Honeypot Campaigns</h2>
        <span className="text-[10px] text-gray-500 bg-white/[0.04] px-2 py-0.5 rounded-md">
          {campaigns.length} campaigns
        </span>
      </div>
      {campaigns.map((c, i) => {
        const style = severityStyles[c.severity] || severityStyles.info;
        return (
          <motion.div
            key={c.id}
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: i * 0.05 }}
            whileHover={{ scale: 1.003, x: 3 }}
            className={`glass rounded-2xl border-l-4 ${style.border} bg-gradient-to-r ${style.bg} p-5 border border-white/[0.04] border-l-0`}
            style={{ borderLeftWidth: 4 }}
          >
            <div className="flex items-start justify-between mb-3">
              <div>
                <div className="flex items-center gap-2 mb-1">
                  <span className="font-mono text-sm font-semibold text-gray-100">{c.attacker_ip}</span>
                  <span className={style.badge}>{c.severity}</span>
                  {c.is_active && (
                    <motion.span
                      animate={{ opacity: [1, 0.5, 1] }}
                      transition={{ duration: 2, repeat: Infinity }}
                      className="px-1.5 py-0.5 rounded text-[10px] bg-green-500/15 text-green-300 border border-green-500/25"
                    >
                      ACTIVE
                    </motion.span>
                  )}
                </div>
                <div className="flex items-center gap-3 text-[11px] text-gray-500">
                  <span>Score: <span className="text-gray-300 font-mono font-semibold">{c.severity_score.toFixed(1)}</span></span>
                  <span>Events: <span className="text-gray-300 font-mono font-semibold">{c.event_count}</span></span>
                </div>
              </div>
              <div className="text-right text-[10px] text-gray-600 whitespace-nowrap">
                {new Date(c.start_time).toLocaleDateString()} — {new Date(c.end_time).toLocaleDateString()}
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5 mb-3">
              {c.honeypots_touched.map((h) => (
                <span key={h} className="glass-inset px-2 py-0.5 rounded text-[10px] uppercase tracking-wider font-medium text-gray-300">
                  {h}
                </span>
              ))}
            </div>

            {c.techniques_used.length > 0 && (
              <div className="flex flex-wrap gap-1.5 mb-3">
                {c.techniques_used.map((t) => (
                  <span key={t} className="glass-inset px-1.5 py-0.5 rounded text-[10px] text-orange-200 bg-orange-500/10 border-orange-500/20">
                    {t}
                  </span>
                ))}
              </div>
            )}

            {(c.attack_types?.length ?? 0) > 0 && (
              <div className="flex flex-wrap gap-1.5 mb-2">
                <span className="text-[9px] text-gray-500 uppercase tracking-wider mr-1 self-center">Attacks:</span>
                {c.attack_types!.map((at) => (
                  <span key={at} className="glass-inset px-1.5 py-0.5 rounded text-[10px] text-red-200 bg-red-500/10 border-red-500/20">
                    {at}
                  </span>
                ))}
              </div>
            )}

            {(c.tools_detected?.length ?? 0) > 0 && (
              <div className="flex flex-wrap gap-1.5 mb-2">
                <span className="text-[9px] text-gray-500 uppercase tracking-wider mr-1 self-center">Tools:</span>
                {c.tools_detected!.map((tool) => (
                  <span key={tool} className="glass-inset px-1.5 py-0.5 rounded text-[10px] text-yellow-200 bg-yellow-500/10 border-yellow-500/20">
                    {tool}
                  </span>
                ))}
              </div>
            )}

            {c.timeline.length > 0 && (
              <div className="mt-3 border-t border-white/[0.04] pt-3">
                <div className="text-[9px] text-gray-600 uppercase tracking-wider mb-2 font-semibold">Attack Timeline</div>
                <div className="flex items-center gap-1 overflow-x-auto pb-1 custom-scrollbar">
                  {c.timeline.map((t, ti) => (
                    <React.Fragment key={ti}>
                      {ti > 0 && (
                        <motion.div
                          animate={{ x: [0, 3, 0] }}
                          transition={{ duration: 2, repeat: Infinity, delay: ti * 0.2 }}
                          className="text-gray-700 text-[9px]"
                        >
                          →
                        </motion.div>
                      )}
                      <motion.div
                        initial={{ opacity: 0, scale: 0.9 }}
                        animate={{ opacity: 1, scale: 1 }}
                        transition={{ delay: ti * 0.05 }}
                        className={`glass rounded-lg px-2.5 py-1.5 text-[10px] whitespace-nowrap border border-white/[0.06] ${t.attack_type && t.attack_type !== 'unknown' ? 'border-l-2 border-l-red-500/40' : ''}`}
                      >
                        <span className="text-gray-200 font-medium">{t.honeypot}</span>
                        <span className="text-gray-500 ml-1">({t.event_type})</span>
                        {t.attack_type && t.attack_type !== 'unknown' && (
                          <span className="text-red-300 ml-1 font-medium">[{t.attack_type}]</span>
                        )}
                      </motion.div>
                    </React.Fragment>
                  ))}
                </div>
              </div>
            )}
          </motion.div>
        );
      })}
    </div>
  );
}
