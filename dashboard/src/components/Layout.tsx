import React, { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import type { DashboardSummary } from '../types';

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
  map: '🌍',
  campaigns: '🎯',
  canary: '🦜',
  mitre: '🛡️',
  ml: '🧠',
  intel: '🌐',
  attackers: '👤',
  sessions: '🎬',
  dossier: '📋',
  replay: '📼',
  blocked: '🔒',
  reputation: '⭐',
  forecast: '🔮',
  federation: '🔗',
  payloads: '🔬',
  waf: '🛡️',
};

const tabGroups = [
  { label: 'Monitor', tabs: ['overview', 'feed', 'map'] },
  { label: 'Analysis', tabs: ['campaigns', 'mitre', 'ml', 'intel', 'attackers'] },
  { label: 'Recorder', tabs: ['sessions', 'dossier', 'replay'] },
  { label: 'Security', tabs: ['blocked', 'reputation', 'forecast', 'waf'] },
  { label: 'Advanced', tabs: ['canary', 'federation', 'payloads'] },
];

function getTabLabel(tabs: { id: string; label: string }[], id: string): string {
  return tabs.find((t) => t.id === id)?.label || id;
}

export default function Layout({ children, tabs, activeTab, onTabChange, summary }: LayoutProps) {
  const [collapsed, setCollapsed] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        setSearchOpen(true);
      }
      if (e.key === 'Escape') setSearchOpen(false);
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const filteredTabs = searchQuery
    ? tabs.filter((t) => t.label.toLowerCase().includes(searchQuery.toLowerCase()))
    : [];

  const isActiveGroup = (groupTabs: string[]) =>
    groupTabs.includes(activeTab);

  return (
    <div className="min-h-screen flex">
      {/* ── Sidebar ── */}
      <motion.aside
        animate={{ width: collapsed ? 64 : 240 }}
        className="sidebar-transition glass border-r border-white/[0.06] flex flex-col z-50 fixed left-0 top-0 h-screen overflow-hidden"
      >
        {/* Logo */}
        <div className="flex items-center gap-3 px-4 h-16 border-b border-white/[0.06] shrink-0">
          <motion.div
            animate={{ rotate: [0, -10, 10, 0] }}
            transition={{ duration: 3, repeat: Infinity, ease: 'easeInOut' }}
            className="text-2xl shrink-0"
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
                <div className="text-sm font-bold gradient-text whitespace-nowrap">CruXTrap</div>
                <div className="text-[9px] text-gray-600 whitespace-nowrap tracking-wider uppercase">
                  Threat Detection
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>

        {/* Search */}
        <div className="px-3 py-3 shrink-0">
          <button
            onClick={() => setSearchOpen(true)}
            className="w-full flex items-center gap-2 px-3 py-2 rounded-xl bg-white/[0.04] border border-white/[0.06] text-gray-500 hover:text-gray-300 hover:bg-white/[0.06] transition-all text-xs"
          >
            <span>🔍</span>
            {!collapsed && (
              <>
                <span className="flex-1 text-left">Search tabs...</span>
                <kbd className="px-1.5 py-0.5 rounded bg-white/10 text-[9px] text-gray-500 font-mono">⌘K</kbd>
              </>
            )}
          </button>
        </div>

        {/* Navigation */}
        <nav className="flex-1 overflow-y-auto custom-scrollbar px-3 pb-4">
          {tabGroups.map((group) => (
            <div key={group.label} className="mb-3">
              <AnimatePresence>
                {!collapsed && (
                  <motion.div
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: 'auto' }}
                    exit={{ opacity: 0, height: 0 }}
                    className="text-[9px] uppercase tracking-widest text-gray-600 px-3 mb-1.5 mt-2 font-semibold"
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
                    onClick={() => onTabChange(tab.id)}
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
                        className="absolute left-0 top-1/2 -translate-y-1/2 w-1 h-6 bg-gradient-to-b from-blue-400 to-cyan-400 rounded-r-full"
                      />
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        {/* Bottom stats */}
        <div className="border-t border-white/[0.06] px-3 py-3 shrink-0">
          <button
            onClick={() => setCollapsed(!collapsed)}
            className="sidebar-item w-full text-gray-500"
          >
            <span className="text-base">{collapsed ? '→' : '←'}</span>
            {!collapsed && <span className="text-xs">Collapse</span>}
          </button>
          {summary && !collapsed && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="mt-2 px-3 py-2 rounded-xl bg-white/[0.03] border border-white/[0.04]"
            >
              <div className="flex items-center justify-between text-[10px] text-gray-500">
                <span>Attacks</span>
                <span className="font-mono text-gray-300 font-semibold">{summary.total_attacks.toLocaleString()}</span>
              </div>
              <div className="flex items-center justify-between text-[10px] text-gray-500 mt-1">
                <span>IPs</span>
                <span className="font-mono text-gray-300 font-semibold">{summary.unique_ips.toLocaleString()}</span>
              </div>
              <div className="flex items-center justify-between text-[10px] text-gray-500 mt-1">
                <span>1h</span>
                <span className="font-mono text-gray-300 font-semibold">{summary.attacks_last_hour}</span>
              </div>
            </motion.div>
          )}
        </div>
      </motion.aside>

      {/* ── Main Content ── */}
      <div
        className="flex-1 transition-all duration-300"
        style={{ marginLeft: collapsed ? 64 : 240 }}
      >
        {/* Top bar */}
        <header className="glass border-b border-white/[0.06] px-6 h-16 flex items-center justify-between sticky top-0 z-40">
          <div className="flex items-center gap-3">
            <h1 className="text-lg font-bold text-white">
              {getTabLabel(tabs, activeTab)}
            </h1>
            <span className="text-[10px] text-gray-600 bg-white/[0.04] px-2 py-0.5 rounded-md">
              {tabIcons[activeTab] || ''} {activeTab}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setSearchOpen(true)}
              className="btn-icon text-sm"
              title="Search (⌘K)"
            >
              🔍
            </button>
            {summary && summary.canary_triggers > 0 && (
              <motion.button
                animate={{ scale: [1, 1.1, 1] }}
                transition={{ duration: 1.5, repeat: Infinity }}
                className="btn-icon relative"
                title="Canary triggered!"
              >
                🔥
                <span className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-red-500 live-pulse" />
              </motion.button>
            )}
            <div className="flex items-center gap-2 pl-2 border-l border-white/[0.06]">
              <span className="text-xs">
                <span className="status-dot active" />
              </span>
              <span className="text-[10px] text-gray-500 hidden sm:inline">Live</span>
            </div>
          </div>
        </header>

        {/* Page content */}
        <main className="p-6 max-w-7xl mx-auto">
          <AnimatePresence mode="wait">
            <motion.div
              key={activeTab}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -8 }}
              transition={{ duration: 0.2 }}
            >
              {children}
            </motion.div>
          </AnimatePresence>
        </main>

        {/* Footer */}
        <footer className="border-t border-white/[0.06] px-6 py-3">
          <div className="max-w-7xl mx-auto flex items-center justify-between text-[10px] text-gray-600">
            <span>CruXTrap v1.0.0</span>
            <div className="flex items-center gap-3">
              <span className="flex items-center gap-1">
                <span className="status-dot active" />
                Systems nominal
              </span>
              <span>{new Date().toLocaleTimeString()}</span>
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
            className="fixed inset-0 z-[100] flex items-start justify-center pt-[15vh] bg-black/60 backdrop-blur-sm"
            onClick={() => setSearchOpen(false)}
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.95, y: -20 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.95, y: -20 }}
              transition={{ type: 'spring', stiffness: 400, damping: 30 }}
              className="glass-strong rounded-2xl w-full max-w-lg overflow-hidden shadow-2xl"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center gap-3 px-4 py-3 border-b border-white/[0.06]">
                <span className="text-gray-500">🔍</span>
                <input
                  autoFocus
                  type="text"
                  placeholder="Search tabs..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="flex-1 bg-transparent border-none outline-none text-white text-sm placeholder-gray-500"
                />
                <kbd className="px-1.5 py-0.5 rounded bg-white/10 text-[10px] text-gray-500 font-mono">ESC</kbd>
              </div>
              <div className="max-h-64 overflow-y-auto custom-scrollbar p-2">
                {(searchQuery ? filteredTabs : tabs).map((tab) => (
                  <button
                    key={tab.id}
                    onClick={() => {
                      onTabChange(tab.id);
                      setSearchOpen(false);
                      setSearchQuery('');
                    }}
                    className="flex items-center gap-3 w-full px-3 py-2.5 rounded-xl text-sm text-gray-300 hover:text-white hover:bg-white/[0.06] transition-all"
                  >
                    <span>{tabIcons[tab.id] || '📌'}</span>
                    <span>{tab.label}</span>
                    {activeTab === tab.id && (
                      <span className="ml-auto text-[10px] text-blue-400 bg-blue-500/10 px-1.5 py-0.5 rounded">active</span>
                    )}
                  </button>
                ))}
                {(searchQuery ? filteredTabs : tabs).length === 0 && (
                  <div className="text-center py-8 text-gray-500 text-sm">
                    No tabs match "{searchQuery}"
                  </div>
                )}
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
