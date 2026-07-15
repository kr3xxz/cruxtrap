import React, { useState, useCallback, useEffect } from 'react';
import { motion } from 'framer-motion';
import { Routes, Route, useNavigate, useParams, useSearchParams, useLocation } from 'react-router-dom';
import { TimeRangeProvider } from './context/TimeRangeContext';
import Layout from './components/Layout';
import ErrorBoundary from './components/ErrorBoundary';
import StatsCards from './components/StatsCards';
import LiveAttackFeed from './components/LiveAttackFeed';
import HoneypotStatus from './components/HoneypotStatus';
import AttackTimeline from './components/AttackTimeline';
import MLClassificationPanel from './components/MLClassificationPanel';
import ThreatIntelFeed from './components/ThreatIntelFeed';
import MITREAttackMatrix from './components/MITREAttackMatrix';
import TopAttackers from './components/TopAttackers';
import CampaignView, { CampaignDeepLink } from './components/CampaignView';
import SessionReplayViewer from './components/SessionReplayViewer';
import AttackerProfileDossier from './components/AttackerProfileDossier';
import MLPredictionDeepLink from './components/MLPredictionDeepLink';
import { useDashboardData } from './hooks/useAttackData';
import { useWebSocket } from './hooks/useWebSocket';
import { useDeepLink } from './hooks/useDeepLink';
import type { WSMessage } from './types';

type Tab = 'overview' | 'feed' | 'campaigns' | 'mitre' | 'ml' | 'intel' | 'attackers' | 'sessions' | 'dossier';

function LoadingSkeleton() {
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {[...Array(6)].map((_, i) => (
          <div key={i} className="glass rounded-xl p-4">
            <div className="skeleton h-6 w-6 mx-auto mb-2" />
            <div className="skeleton h-7 w-16 mx-auto mb-1" />
            <div className="skeleton h-3 w-20 mx-auto" />
          </div>
        ))}
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass rounded-xl p-4"><div className="skeleton h-5 w-40 mb-4" /><div className="skeleton h-[200px] w-full" /></div>
        <div className="glass rounded-xl p-4"><div className="skeleton h-5 w-32 mb-4" /><div className="skeleton h-[200px] w-full" /></div>
      </div>
    </div>
  );
}

function AppInner() {
  const navigate = useNavigate();
  const location = useLocation();
  const [activeTab, setActiveTab] = useState<Tab>(() => {
    const hash = window.location.hash.slice(1).split('?')[0];
    return (hash as Tab) || 'overview';
  });
  const [navParams, setNavParams] = useState<Record<string, string> | undefined>(undefined);
  const data = useDashboardData(10000);

  const tabs: { id: Tab; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'feed', label: 'Live Feed' },
    { id: 'campaigns', label: 'Campaigns' },
    { id: 'mitre', label: 'MITRE' },
    { id: 'ml', label: 'ML' },
    { id: 'intel', label: 'Intel' },
    { id: 'attackers', label: 'Attackers' },
    { id: 'sessions', label: 'Sessions' },
    { id: 'dossier', label: 'Dossier' },
  ];

  const handleNavigate = useCallback((tab: string, params?: Record<string, string>) => {
    setNavParams(params);
    setActiveTab(tab as Tab);
    const qs = params ? '?' + new URLSearchParams(params).toString() : '';
    window.location.hash = `${tab}${qs}`;
    navigate('/');
  }, [navigate]);

  const setActiveTabWithHash = useCallback((tab: Tab) => {
    setActiveTab(tab);
    window.location.hash = tab;
    // Navigate to root so deep-link routes unmount (pathname stays stale from prior deep-link)
    navigate('/');
  }, [navigate]);

  useDeepLink(activeTab, (tab: string) => { const t = tab as Tab; if (tabs.find((x) => x.id === t)) setActiveTabWithHash(t); });

  const [wsEvents, setWsEvents] = useState<WSMessage[]>([]);

  useWebSocket((msg) => {
    setWsEvents((prev) => [msg, ...prev].slice(0, 100));
    if (msg.type === 'attack' || msg.type === 'campaign_update') data.refetch();
  });

  // Listen for hash changes and sync with activeTab
  useEffect(() => {
    const onHashChange = () => {
      const hash = window.location.hash.slice(1).split('?')[0];
      const tab = hash as Tab;
      if (tabs.find((x) => x.id === tab)) {
        setActiveTab(tab);
        navigate('/');
      }
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const renderContent = () => {
    if (data.loading) return <LoadingSkeleton />;

    switch (activeTab) {
      case 'overview':
        return (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-6">
            <StatsCards summary={data.summary} onNavigate={handleNavigate} />
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2">
                <AttackTimeline />
              </div>
              <div>
                <HoneypotStatus honeypots={data.honeypots} />
              </div>
            </div>
            <TopAttackers attackers={data.topAttackers} />
          </motion.div>
        );
      case 'feed': return <LiveAttackFeed events={data.recentAttacks} wsEvents={wsEvents} onNavigate={handleNavigate} honeypotOptions={data.honeypots.map(h => h.name)} />;
      case 'campaigns': return <CampaignView campaigns={data.campaigns} onNavigate={handleNavigate} />;
      case 'mitre': return <MITREAttackMatrix />;
      case 'ml': return <MLClassificationPanel />;
      case 'intel': return <ThreatIntelFeed />;
      case 'attackers': return <TopAttackers attackers={data.topAttackers} fullList />;
      case 'sessions': return <SessionReplayViewer initialIpFilter={navParams?.ip} initialSessionId={navParams?.session_id} honeypotOptions={data.honeypots.map(h => h.name)} />;
      case 'dossier': return <AttackerProfileDossier onNavigate={handleNavigate} initialIp={navParams?.ip} />;
      default: return null;
    }
  };

  // Check if on a deep-link path
  const isDeepLink = location.pathname.startsWith('/campaign/')
    || location.pathname.startsWith('/sessions/')
    || location.pathname.startsWith('/ml/');

  if (isDeepLink) {
    // Deep-link pages render with Layout wrapper
    return (
      <Layout tabs={tabs} activeTab={activeTab} onTabChange={setActiveTabWithHash} summary={data.summary}>
        <Routes>
          <Route path="/campaign/:campaignId" element={<CampaignDeepLink />} />
          <Route path="/sessions/:sessionId" element={
            <SessionReplayViewer honeypotOptions={data.honeypots.map(h => h.name)} />
          } />
          <Route path="/ml/:predictionId" element={<MLPredictionDeepLink />} />
          <Route path="/investigation/:investigationId" element={
            <AttackerProfileDossier onNavigate={handleNavigate} />
          } />
        </Routes>
      </Layout>
    );
  }

  return (
    <Layout tabs={tabs} activeTab={activeTab} onTabChange={setActiveTabWithHash} summary={data.summary}>
      {data.error && (
        <motion.div initial={{ opacity: 0, y: -10 }} animate={{ opacity: 1, y: 0 }} className="bg-red-500/10 border border-red-500/30 rounded-xl p-3 mb-4 text-red-200 text-sm backdrop-blur-sm">
          {data.error}
        </motion.div>
      )}
      <ErrorBoundary>
        {renderContent()}
      </ErrorBoundary>
    </Layout>
  );
}

export default function App() {
  return (
    <TimeRangeProvider>
      <AppInner />
    </TimeRangeProvider>
  );
}
