import React, { useState, useCallback } from 'react';
import { motion } from 'framer-motion';
import Layout from './components/Layout';
import StatsCards from './components/StatsCards';
import LiveAttackFeed from './components/LiveAttackFeed';
import GeoMap from './components/GeoMap';
import HoneypotStatus from './components/HoneypotStatus';
import AttackTimeline from './components/AttackTimeline';
import MLClassificationPanel from './components/MLClassificationPanel';
import ThreatIntelFeed from './components/ThreatIntelFeed';
import MITREAttackMatrix from './components/MITREAttackMatrix';
import TopAttackers from './components/TopAttackers';
import CampaignView from './components/CampaignView';
import CanaryAlerts from './components/CanaryAlerts';
import SessionReplayViewer from './components/SessionReplayViewer';
import AttackerProfileDossier from './components/AttackerProfileDossier';
import AttackReplay from './components/AttackReplay';
import BlockedIPs from './components/BlockedIPs';
import AttackerReputation from './components/AttackerReputation';
import ForecastWidget from './components/ForecastWidget';
import FederationView from './components/FederationView';
import PayloadView from './components/PayloadView';
import WAFView from './components/WAFView';
import { useDashboardData } from './hooks/useAttackData';
import { useWebSocket } from './hooks/useWebSocket';
import type { WSMessage } from './types';

type Tab = 'overview' | 'feed' | 'map' | 'campaigns' | 'canary' | 'mitre' | 'ml' | 'intel' | 'attackers' | 'sessions' | 'dossier' | 'replay' | 'blocked' | 'reputation' | 'forecast' | 'federation' | 'payloads' | 'waf';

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
        <div className="glass rounded-xl p-4">
          <div className="skeleton h-5 w-40 mb-4" />
          <div className="skeleton h-[200px] w-full" />
        </div>
        <div className="glass rounded-xl p-4">
          <div className="skeleton h-5 w-32 mb-4" />
          <div className="skeleton h-[200px] w-full" />
        </div>
      </div>
    </div>
  );
}

export default function App() {
  const [activeTab, setActiveTab] = useState<Tab>('overview');
  const [navParams, setNavParams] = useState<Record<string, string> | undefined>(undefined);
  const data = useDashboardData(10000);

  const handleNavigate = useCallback((tab: string, params?: Record<string, string>) => {
    setNavParams(params);
    setActiveTab(tab as Tab);
  }, []);
  const [wsEvents, setWsEvents] = useState<WSMessage[]>([]);

  useWebSocket((msg) => {
    setWsEvents((prev) => [msg, ...prev].slice(0, 100));
    if (msg.type === 'attack') data.refetch();
  });

  const tabs: { id: Tab; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'feed', label: 'Live Feed' },
    { id: 'map', label: 'Geo Map' },
    { id: 'campaigns', label: 'Campaigns' },
    { id: 'canary', label: 'Canary' },
    { id: 'mitre', label: 'MITRE' },
    { id: 'ml', label: 'ML' },
    { id: 'intel', label: 'Intel' },
    { id: 'attackers', label: 'Attackers' },
    { id: 'sessions', label: 'Sessions' },
    { id: 'dossier', label: 'Dossier' },
    { id: 'replay', label: 'Replay' },
    { id: 'blocked', label: 'Blocked' },
    { id: 'reputation', label: 'Reputation' },
    { id: 'forecast', label: 'Forecast' },
    { id: 'federation', label: 'Federation' },
    { id: 'payloads', label: 'Payloads' },
    { id: 'waf', label: 'WAF' },
  ];

  const renderContent = () => {
    if (data.loading) return <LoadingSkeleton />;

    switch (activeTab) {
      case 'overview':
        return (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-6">
            <StatsCards summary={data.summary} />
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <AttackTimeline />
              <GeoMap />
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <HoneypotStatus honeypots={data.honeypots} />
              <TopAttackers attackers={data.topAttackers} />
            </div>
            <ForecastWidget />
          </motion.div>
        );
      case 'feed': return <LiveAttackFeed events={data.recentAttacks} wsEvents={wsEvents} />;
      case 'map': return <GeoMap fullScreen />;
      case 'campaigns': return <CampaignView campaigns={data.campaigns} />;
      case 'canary': return <CanaryAlerts events={data.canaryEvents} wsEvents={wsEvents} />;
      case 'mitre': return <MITREAttackMatrix />;
      case 'ml': return <MLClassificationPanel />;
      case 'intel': return <ThreatIntelFeed />;
      case 'attackers': return <TopAttackers attackers={data.topAttackers} fullList />;
      case 'sessions': return <SessionReplayViewer initialIpFilter={navParams?.ip} />;
      case 'dossier': return <AttackerProfileDossier onNavigate={handleNavigate} />;
      case 'replay': return <AttackReplay events={data.recentAttacks} />;
      case 'blocked': return <BlockedIPs />;
      case 'reputation': return <AttackerReputation />;
      case 'forecast': return <ForecastWidget />;
      case 'federation': return <FederationView />;
      case 'payloads': return <PayloadView />;
      case 'waf': return <WAFView />;
      default: return null;
    }
  };

  return (
    <Layout tabs={tabs} activeTab={activeTab} onTabChange={setActiveTab} summary={data.summary}>
      {data.error && (
        <motion.div
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          className="bg-red-500/10 border border-red-500/30 rounded-xl p-3 mb-4 text-red-200 text-sm backdrop-blur-sm"
        >
          {data.error}
        </motion.div>
      )}
      {renderContent()}
    </Layout>
  );
}
