import React, { useState, useEffect, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import type { DashboardSummary } from '../types';
import { useTimeRange, TimeRangePreset } from '../context/TimeRangeContext';

interface LayoutProps {
  children: React.ReactNode;
  tabs: { id: string; label: string }[];
  activeTab: string;
  onTabChange: (tab: any) => void;
  summary: DashboardSummary | null;
}

const tabIcons: Record<string, string> = {
  overview: '📊',
  feed: '⚡',
  campaigns: '🎯',
  mitre: '🛡️',
  ml: '🧠',
  intel: '🌐',
  attackers: '👤',
  sessions: '🎬',
  dossier: '📋',
};

const tabGroups = [
  { label: 'Monitor', tabs: ['overview', 'feed'] },
  { label: 'Analysis', tabs: ['campaigns', 'mitre', 'ml', 'intel', 'attackers'] },
  { label: 'Investigation', tabs: ['sessions', 'dossier', 'replay'] },
];

const timePresets: TimeRangePreset[] = ['1h', '6h', '24h', '7d'];

function getTabLabel(tabs: { id: string; label: string }[], id: string): string {
  return tabs.find((t) => t.id === id)?.label || id;
}

export default function Layout({ children, tabs, activeTab, onTabChange, summary }: LayoutProps) {
  const { range, setPreset } = useTimeRange();
  const [collapsed, setCollapsed] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [clock, setClock] = useState(new Date());
  const [alertsOpen, setAlertsOpen] = useState(false);
  const [timeOpen, setTimeOpen] = useState(false);

  useEffect(() => {
    const timer = setInterval(() => setClock(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        setSearchOpen(true);
      }
      if (e.key === 'Escape') { setSearchOpen(false); setAlertsOpen(false); setTimeOpen(false); }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleTabClick = useCallback((tabId: string) => {
    onTabChange(tabId);
  }, [onTabChange]);

  const filteredTabs = searchQuery
    ? tabs.filter((t) => t.label.toLowerCase().includes(searchQuery.toLowerCase()))
    : [];

  const isActiveGroup = (groupTabs: string[]) => groupTabs.includes(activeTab);

  return (
    <div className="min-h-screen flex">
      {/* ── Sidebar ── */}
      <motion.aside
        animate={{ width: collapsed ? 64 : 240 }}
        className="sidebar-transition bg-[rgb(5,5,12)] border-r border-[rgba(0,245,255,0.06)] flex flex-col z-50 fixed left-0 top-0 h-screen overflow-hidden"
      >
        <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-cyan-400/50 to-transparent" />

        <div className="flex items-center gap-3 px-4 h-16 border-b border-[rgba(0,245,255,0.06)] shrink-0 relative">
          <motion.div
            animate={{ rotate: [0, -10, 10, 0], scale: [1, 1.05, 1] }}
            transition={{ duration: 3, repeat: Infinity, ease: 'easeInOut' }}
            className="text-2xl shrink-0"
            style={{ filter: 'drop-shadow(0 0 6px rgba(0,245,255,0.4))' }}
          >
            🍯
          </motion.div>
          <AnimatePresence>
            {!collapsed && (
              <motion.div
                initial={{ opacity: 0, x: -10 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: -10 }}
                className="overflow-hidden"
              >
                <div className="text-sm font-bold gradient-text-neon whitespace-nowrap font-cyber tracking-widest glitch-text" data-text="CRUXTRAP">
                  CRUXTRAP
                </div>
                <div className="text-[9px] text-gray-600 whitespace-nowrap tracking-[0.2em] uppercase font-mono">
                  SOC Terminal
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>

        <div className="px-3 py-3 shrink-0">
          <button
            onClick={() => setSearchOpen(true)}
            className="w-full flex items-center gap-2 px-3 py-2 rounded-xl bg-[rgba(0,245,255,0.03)] border border-[rgba(0,245,255,0.08)] text-gray-500 hover:text-cyan-300 hover:bg-[rgba(0,245,255,0.06)] hover:border-[rgba(0,245,255,0.15)] transition-all text-xs group"
          >
            <span className="group-hover:animate-pulse">🔍</span>
            {!collapsed && (
              <>
                <span className="flex-1 text-left font-mono text-[10px] tracking-wider">SEARCH_TABS...</span>
                <kbd className="px-1.5 py-0.5 rounded bg-[rgba(0,245,255,0.1)] text-[9px] text-cyan-400/60 font-mono border border-[rgba(0,245,255,0.1)]">⌘K</kbd>
              </>
            )}
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto custom-scrollbar px-3 pb-4">
          {tabGroups.map((group) => (
            <div key={group.label} className="mb-3">
              <AnimatePresence>
                {!collapsed && (
                  <motion.div
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: 'auto' }}
                    exit={{ opacity: 0, height: 0 }}
                    className="text-[9px] uppercase tracking-[0.25em] text-gray-600 px-3 mb-1.5 mt-2 font-semibold font-mono"
                  >
                    {group.label}
                  </motion.div>
                )}
              </AnimatePresence>
              {group.tabs.map((tabId) => {
                const tab = tabs.find((t) => t.id === tabId);
                if (!tab) return null;
                const isActive = activeTab === tabId;
                return (
                  <button
                    key={tab.id}
                    data-tab={tab.id}
                    onClick={() => handleTabClick(tab.id)}
                    className={`sidebar-item w-full mb-0.5 ${isActive ? 'active' : ''}`}
                    title={collapsed ? tab.label : undefined}
                  >
                    <span className="text-base shrink-0">{tabIcons[tab.id] || '📌'}</span>
                    <AnimatePresence>
                      {!collapsed && (
                        <motion.span
                          initial={{ opacity: 0, width: 0 }}
                          animate={{ opacity: 1, width: 'auto' }}
                          exit={{ opacity: 0, width: 0 }}
                          className="truncate"
                        >
                          {tab.label}
                        </motion.span>
                      )}
                    </AnimatePresence>
                    {isActive && (
                      <motion.div
                        layoutId="activeTabIndicator"
                        className="absolute left-0 top-1/2 -translate-y-1/2 w-1 h-6 bg-gradient-to-b from-cyan-400 to-purple-400 rounded-r-full"
                        style={{ boxShadow: '0 0 8px rgba(0,245,255,0.4), 0 0 16px rgba(0,245,255,0.2)' }}
                      />
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="border-t border-[rgba(0,245,255,0.06)] px-3 py-3 shrink-0 relative">
          <div className="absolute top-0 left-4 right-4 h-px bg-gradient-to-r from-transparent via-cyan-400/20 to-transparent" />
          <button
            onClick={() => setCollapsed(!collapsed)}
            className="sidebar-item w-full text-gray-500"
          >
            <span className="text-sm">{collapsed ? '→' : '←'}</span>
            {!collapsed && <span className="text-xs tracking-wider">COLLAPSE</span>}
          </button>
          {summary && !collapsed && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="mt-2 px-3 py-2.5 rounded-xl bg-[rgba(0,245,255,0.03)] border border-[rgba(0,245,255,0.06)]"
            >
              <div className="flex items-center justify-between text-[10px] text-gray-500 font-mono">
                <span className="tracking-wider">ATTACKS</span>
                <span className="text-cyan-300 font-semibold" style={{ textShadow: '0 0 8px rgba(0,245,255,0.3)' }}>
                  {(summary.total_attacks ?? 0).toLocaleString()}
                </span>
              </div>
              <div className="flex items-center justify-between text-[10px] text-gray-500 mt-1.5 font-mono">
                <span className="tracking-wider">IPs</span>
                <span className="text-purple-300 font-semibold">{(summary.unique_ips ?? 0).toLocaleString()}</span>
              </div>
              <div className="flex items-center justify-between text-[10px] text-gray-500 mt-1.5 font-mono">
                <span className="tracking-wider">1H VOL</span>
                <span className="text-pink-300 font-semibold">{summary.attacks_last_hour ?? 0}</span>
              </div>
            </motion.div>
          )}
        </div>
      </motion.aside>

      {/* ── Main Content ── */}
      <div className="flex-1 transition-all duration-300" style={{ marginLeft: collapsed ? 64 : 240 }}>
        <header className="bg-[rgb(5,5,12)]/80 backdrop-blur-xl border-b border-[rgba(0,245,255,0.06)] px-6 h-16 flex items-center justify-between sticky top-0 z-40">
          <div className="flex items-center gap-3">
            <h1 className="text-lg font-bold gradient-text-neon font-cyber tracking-wider">
              {getTabLabel(tabs, activeTab)}
            </h1>
            <span className="text-[10px] text-cyan-400/50 bg-[rgba(0,245,255,0.06)] px-2 py-0.5 rounded-md font-mono border border-[rgba(0,245,255,0.08)]">
              {tabIcons[activeTab] || ''} {activeTab}
            </span>
          </div>
          <div className="flex items-center gap-2">
            {/* Global Time Range Selector */}
            <div className="relative">
              <button
                onClick={() => setTimeOpen(!timeOpen)}
                className={`btn-ghost text-[10px] font-mono px-2 py-1 rounded-md border ${timeOpen ? 'border-cyan-500/30 text-cyan-300' : 'border-[rgba(0,245,255,0.08)] text-gray-500'} hover:text-cyan-300`}
              >
                ⏱ {range.label.toUpperCase()}
              </button>
              <AnimatePresence>
                {timeOpen && (
                  <motion.div
                    initial={{ opacity: 0, y: -8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -8 }}
                    className="absolute right-0 top-full mt-2 bg-[rgb(10,10,20)] border border-[rgba(0,245,255,0.1)] rounded-xl shadow-2xl shadow-cyan-500/5 p-2 z-50 min-w-[160px]"
                  >
                    {timePresets.map((p) => (
                      <button
                        key={p}
                        onClick={() => { setPreset(p); setTimeOpen(false); }}
                        className={`w-full text-left px-3 py-2 rounded-lg text-[11px] font-mono transition-all ${
                          range.preset === p
                            ? 'text-cyan-300 bg-cyan-500/10'
                            : 'text-gray-500 hover:text-gray-300 hover:bg-white/[0.03]'
                        }`}
                      >
                        {p === '1h' ? 'LAST HOUR' : p === '6h' ? 'LAST 6 HOURS' : p === '24h' ? 'LAST 24 HOURS' : 'LAST 7 DAYS'}
                      </button>
                    ))}
                  </motion.div>
                )}
              </AnimatePresence>
            </div>

            <button
              onClick={() => setSearchOpen(true)}
              className="btn-icon text-sm hover:text-cyan-300"
              title="Search (⌘K)"
            >
              🔍
            </button>

            <div className="flex items-center gap-2 pl-2 border-l border-[rgba(0,245,255,0.06)]">
              <button
                onClick={async () => {
                  if (!confirm('Clear all attack data? This cannot be undone.')) return;
                  try {
                    const res = await fetch('/api/clear-data', { method: 'POST' });
                    const data = await res.json();
                    if (data.status === 'ok') {
                      alert(`Cleared: ${data.cleared.join(', ')}`);
                      window.location.reload();
                    } else {
                      alert('Failed to clear data');
                    }
                  } catch {
                    alert('Error clearing data');
                  }
                }}
                className="text-[10px] px-2 py-1 rounded-md bg-red-500/10 border border-red-500/30 text-red-300 hover:bg-red-500/20 hover:shadow-[0_0_10px_rgba(255,0,60,0.2)] transition-all font-mono"
                title="Delete all attack events, campaigns, sessions"
              >
                ✕ CLEAR
              </button>
              <span className="flex items-center gap-1.5">
                <span className="status-dot active" />
                <span className="text-[10px] text-green-400/60 font-mono tracking-wider hidden sm:inline" style={{ textShadow: '0 0 8px rgba(0,255,65,0.3)' }}>
                  LIVE
                </span>
              </span>
            </div>
          </div>
        </header>

        <main className="p-6 max-w-7xl mx-auto relative">
          <AnimatePresence mode="wait">
            <motion.div
              key={activeTab}
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -12 }}
              transition={{ duration: 0.25, ease: 'easeOut' }}
            >
              {children}
            </motion.div>
          </AnimatePresence>
        </main>

        <footer className="border-t border-[rgba(0,245,255,0.06)] px-6 py-3 bg-[rgb(5,5,12)]/50 backdrop-blur-sm">
          <div className="max-w-7xl mx-auto flex items-center justify-between text-[10px] text-gray-600">
            <div className="flex items-center gap-2">
              <span className="font-mono tracking-wider">CRUXTRAP v1.0.0</span>
              <span className="text-[rgba(0,245,255,0.2)]">|</span>
              <span className="font-mono text-[rgba(0,245,255,0.3)]">SOC_TERMINAL</span>
            </div>
            <div className="flex items-center gap-3">
              <span className="flex items-center gap-1.5 font-mono">
                <span className="status-dot active" />
                <span className="text-green-500/40">SYSTEMS_NOMINAL</span>
              </span>
              <span className="font-mono text-cyan-400/40">{clock.toLocaleTimeString()}</span>
            </div>
          </div>
        </footer>
      </div>

      {/* ── Search/Command Palette ── */}
      <AnimatePresence>
        {searchOpen && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[100] flex items-start justify-center pt-[15vh] bg-black/70 backdrop-blur-md"
            onClick={() => setSearchOpen(false)}
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.95, y: -20 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.95, y: -20 }}
              transition={{ type: 'spring', stiffness: 400, damping: 30 }}
              className="bg-[rgb(5,5,12)]/90 backdrop-blur-2xl rounded-2xl w-full max-w-lg overflow-hidden shadow-2xl shadow-cyan-500/10 border border-[rgba(0,245,255,0.1)]"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center gap-3 px-4 py-3 border-b border-[rgba(0,245,255,0.06)]">
                <span className="text-cyan-400/60">🔍</span>
                <input
                  autoFocus
                  type="text"
                  placeholder="Search tabs..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="flex-1 bg-transparent border-none outline-none text-white text-sm font-mono placeholder-gray-600"
                />
                <kbd className="px-1.5 py-0.5 rounded bg-[rgba(0,245,255,0.1)] text-[10px] text-cyan-400/60 font-mono border border-[rgba(0,245,255,0.1)]">ESC</kbd>
              </div>
              <div className="max-h-64 overflow-y-auto custom-scrollbar p-2">
                {(searchQuery ? filteredTabs : tabs).map((tab) => (
                  <button
                    key={tab.id}
                    onClick={() => {
                      handleTabClick(tab.id);
                      setSearchOpen(false);
                      setSearchQuery('');
                    }}
                    className="flex items-center gap-3 w-full px-3 py-2.5 rounded-xl text-sm text-gray-400 hover:text-cyan-300 hover:bg-[rgba(0,245,255,0.04)] transition-all font-mono"
                  >
                    <span>{tabIcons[tab.id] || '📌'}</span>
                    <span>{tab.label}</span>
                    {activeTab === tab.id && (
                      <span className="ml-auto text-[10px] text-cyan-400 bg-cyan-500/10 px-1.5 py-0.5 rounded border border-cyan-500/20">ACTIVE</span>
                    )}
                  </button>
                ))}
                {(searchQuery ? filteredTabs : tabs).length === 0 && (
                  <div className="text-center py-8 text-gray-500 text-sm font-mono">NO_RESULTS: "{searchQuery}"</div>
                )}
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}