import React, { useState, useEffect, useRef, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { api } from '../api/client';
import { useToast } from './Toast';
import type { SessionSummary, SessionDetail, SessionAction } from '../types';

type Tab = 'sessions' | 'replay';

interface Props {
  initialIpFilter?: string;
}

export default function SessionReplayViewer({ initialIpFilter }: Props) {
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [selectedSession, setSelectedSession] = useState<SessionDetail | null>(null);
  const [replayPlaying, setReplayPlaying] = useState(false);
  const [replaySeq, setReplaySeq] = useState(0);
  const [filterSeverity, setFilterSeverity] = useState<string>('');
  const [filterHoneypot, setFilterHoneypot] = useState<string>('');
  const [searchIp, setSearchIp] = useState(initialIpFilter || '');
  const [activeTab, setActiveTab] = useState<Tab>('sessions');
  const [exporting, setExporting] = useState(false);
  const { addToast } = useToast();

  const fetchSessions = useCallback(async () => {
    setLoading(true);
    try {
      const params: Record<string, string> = { page: String(page), per_page: '20' };
      if (filterSeverity) params.severity = filterSeverity;
      if (filterHoneypot) params.honeypot = filterHoneypot;
      if (searchIp) params.ip = searchIp;
      const data = await api.getSessions(params);
      setSessions(data.sessions);
      setTotal(data.total);
    } catch (err) {
      console.error('Failed to fetch sessions:', err);
    }
    setLoading(false);
  }, [page, filterSeverity, filterHoneypot, searchIp]);

  useEffect(() => { fetchSessions(); }, [fetchSessions]);

  const selectSession = async (sid: string) => {
    try {
      setActiveTab('replay');
      setReplayPlaying(false);
      setReplaySeq(0);
      const detail = await api.getSession(sid);
      setSelectedSession(detail);
    } catch (err) {
      console.error('Failed to fetch session detail:', err);
    }
  };

  const handleExport = async (sid: string, format: 'jsonl' | 'csv') => {
    setExporting(true);
    try {
      const url = `/api/sessions/${sid}/export?format=${format}`;
      const res = await fetch(url);
      if (!res.ok) throw new Error(`Export failed: ${res.status}`);
      const blob = await res.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `session_${sid.slice(0, 12)}.${format}`;
      a.click();
      URL.revokeObjectURL(a.href);
      addToast({ type: 'success', title: 'Exported', message: `Session exported as ${format.toUpperCase()}` });
    } catch (err) {
      addToast({ type: 'error', title: 'Export Failed', message: String(err) });
    }
    setExporting(false);
  };

  const replayTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const startReplay = () => {
    if (!selectedSession) return;
    setReplayPlaying(true);
    setReplaySeq(0);
    replayTimerRef.current = setInterval(() => {
      setReplaySeq((prev) => {
        if (prev >= selectedSession.actions.length - 1) {
          if (replayTimerRef.current) clearInterval(replayTimerRef.current);
          setReplayPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, 800);
  };

  const stopReplay = () => {
    setReplayPlaying(false);
    if (replayTimerRef.current) clearInterval(replayTimerRef.current);
  };

  useEffect(() => {
    return () => { if (replayTimerRef.current) clearInterval(replayTimerRef.current); };
  }, []);

  const getSeverityColor = (s: string | undefined) => {
    switch (s) {
      case 'critical': return 'text-red-400 bg-red-500/10 border-red-500/30';
      case 'high': return 'text-orange-400 bg-orange-500/10 border-orange-500/30';
      case 'medium': return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30';
      case 'low': return 'text-blue-400 bg-blue-500/10 border-blue-500/30';
      default: return 'text-gray-400 bg-white/5 border-white/10';
    }
  };

  const getDirectionColor = (dir: string) =>
    dir === 'inbound' ? 'text-cyan-400' : 'text-yellow-400';

  const renderActions = () => {
    if (!selectedSession) return null;
    const actions = selectedSession.actions;
    const displayActions = replayPlaying ? actions.slice(0, replaySeq + 1) : actions;

    return (
      <div className="font-mono text-xs leading-relaxed">
        {displayActions.map((a, i) => (
          <motion.div
            key={i}
            initial={replayPlaying ? { opacity: 0, x: -5 } : undefined}
            animate={{ opacity: 1, x: 0 }}
            className={`flex gap-2 py-0.5 ${i === displayActions.length - 1 && replayPlaying ? 'border-l-2 border-green-400 pl-2' : 'pl-3'}`}
          >
            <span className="text-gray-600 w-6 shrink-0 text-right">[{a.seq}]</span>
            <span className={`w-16 shrink-0 ${getDirectionColor(a.direction)}`}>
              {a.direction === 'inbound' ? '←' : '→'}
            </span>
            <span className="text-gray-400 w-16 shrink-0">{a.type}</span>
            <span className="text-gray-200 flex-1 break-all">
              {a.raw || JSON.stringify(a.data).slice(0, 200)}
            </span>
          </motion.div>
        ))}
        {displayActions.length === 0 && (
          <div className="text-gray-600 text-center py-8">No actions recorded</div>
        )}
      </div>
    );
  };

  const totalPages = Math.ceil(total / 20);

  return (
    <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-4">
      {/* Tab bar */}
      <div className="flex gap-1 glass rounded-xl p-1 w-fit">
        <button
          onClick={() => setActiveTab('sessions')}
          className={`px-4 py-2 rounded-lg text-xs font-medium transition-all ${activeTab === 'sessions' ? 'bg-blue-500/20 text-blue-300' : 'text-gray-500 hover:text-gray-300'}`}
        >
          Session List
        </button>
        <button
          onClick={() => setActiveTab('replay')}
          className={`px-4 py-2 rounded-lg text-xs font-medium transition-all ${activeTab === 'replay' ? 'bg-blue-500/20 text-blue-300' : 'text-gray-500 hover:text-gray-300'}`}
          disabled={!selectedSession}
        >
          Replay Terminal
        </button>
      </div>

      {/* Session List */}
      {activeTab === 'sessions' && (
        <div className="card">
          <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
            <h2 className="text-lg font-semibold text-white">
              Session Recordings
              <span className="text-[10px] text-gray-500 ml-2 font-normal">{total} total</span>
            </h2>
            <div className="flex gap-2 flex-wrap">
              <input
                type="text"
                placeholder="Filter IP..."
                value={searchIp}
                onChange={(e) => { setSearchIp(e.target.value); setPage(1); }}
                className="input w-32 text-xs"
              />
              <select
                value={filterSeverity}
                onChange={(e) => { setFilterSeverity(e.target.value); setPage(1); }}
                className="input w-24 text-xs"
              >
                <option value="">All Severity</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <select
                value={filterHoneypot}
                onChange={(e) => { setFilterHoneypot(e.target.value); setPage(1); }}
                className="input w-24 text-xs"
              >
                <option value="">All Types</option>
                <option value="ssh">SSH</option>
                <option value="http">HTTP</option>
                <option value="ftp">FTP</option>
                <option value="mysql">MySQL</option>
                <option value="telnet">Telnet</option>
                <option value="rdp">RDP</option>
                <option value="smb">SMB</option>
                <option value="redis">Redis</option>
              </select>
            </div>
          </div>

          {loading ? (
            <div className="space-y-2">
              {[...Array(5)].map((_, i) => (
                <div key={i} className="skeleton h-16 w-full rounded-xl" />
              ))}
            </div>
          ) : sessions.length === 0 ? (
            <div className="text-center py-12 text-gray-500">
              <div className="text-4xl mb-3 opacity-50">🎬</div>
              <p className="text-sm">No session recordings yet</p>
              <p className="text-[10px] text-gray-600 mt-1">Sessions appear here as attackers interact with honeypots.</p>
            </div>
          ) : (
            <div className="space-y-2">
              {sessions.map((s, i) => (
                <motion.button
                  key={s.session_id}
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: i * 0.03 }}
                  onClick={() => selectSession(s.session_id)}
                  whileHover={{ scale: 1.005 }}
                  className="w-full glass rounded-xl p-3 text-left border border-white/5 hover:border-white/20 transition-all"
                >
                  <div className="flex items-center justify-between mb-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-gray-200">{s.src_ip}</span>
                      {s.is_tor && <span className="badge-purple text-[9px]">TOR</span>}
                      {s.is_scanner && <span className="badge-orange text-[9px]">SCAN</span>}
                      {s.is_malicious && <span className="badge-red text-[9px]">MAL</span>}
                      <span className={`px-1.5 py-0.5 rounded text-[9px] font-medium border ${getSeverityColor(s.severity)}`}>
                        {s.severity || 'unknown'}
                      </span>
                    </div>
                    <span className="text-[10px] text-gray-600">{s.honeypot}</span>
                    {s.attack_type && (
                      <span className="text-[9px] text-red-300 border border-red-500/30 px-1 py-0.5 rounded">{s.attack_type}</span>
                    )}
                  </div>
                  <div className="flex items-center gap-3 text-[10px] text-gray-500">
                    <span>{s.action_count} actions</span>
                    <span>{s.command_count} cmds</span>
                    <span>{s.credential_count} creds</span>
                    <span>{s.file_transfers} files</span>
                    {s.duration && <span>{s.duration.toFixed(1)}s</span>}
                    {s.tools_detected && s.tools_detected.length > 0 && (
                      <span className="text-cyan-400">tools: {s.tools_detected.join(', ')}</span>
                    )}
                  </div>
                  <div className="flex gap-1 mt-1.5" onClick={(e) => e.stopPropagation()}>
                    <button
                      onClick={() => handleExport(s.session_id, 'jsonl')}
                      disabled={exporting}
                      className="text-[9px] px-1.5 py-0.5 rounded border border-white/10 text-gray-400 hover:text-white hover:border-white/30 transition-all"
                      title="Export as JSONL"
                    >
                      JSONL
                    </button>
                    <button
                      onClick={() => handleExport(s.session_id, 'csv')}
                      disabled={exporting}
                      className="text-[9px] px-1.5 py-0.5 rounded border border-white/10 text-gray-400 hover:text-white hover:border-white/30 transition-all"
                      title="Export as CSV"
                    >
                      CSV
                    </button>
                  </div>
                </motion.button>
              ))}
            </div>
          )}

          {totalPages > 1 && (
            <div className="flex items-center justify-center gap-2 mt-4">
              <button
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page <= 1}
                className="btn-ghost text-xs disabled:opacity-30"
              >
                ← Prev
              </button>
              <span className="text-[10px] text-gray-500">
                Page {page} of {totalPages}
              </span>
              <button
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                disabled={page >= totalPages}
                className="btn-ghost text-xs disabled:opacity-30"
              >
                Next →
              </button>
            </div>
          )}
        </div>
      )}

      {/* Replay Terminal */}
      {activeTab === 'replay' && selectedSession && (
        <div className="card">
          <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
            <div>
              <h2 className="text-lg font-semibold text-white">
                Session: {selectedSession.src_ip}
                <span className="text-[10px] text-gray-500 ml-2 font-normal">
                  {selectedSession.session_id.slice(0, 12)}...
                </span>
              </h2>
              <div className="flex gap-2 mt-1 text-[10px] text-gray-500">
                <span>{selectedSession.honeypot}</span>
                <span>{selectedSession.action_count} actions</span>
                <span>Started: {new Date(selectedSession.start_time).toLocaleString()}</span>
                {selectedSession.duration && <span>Duration: {selectedSession.duration.toFixed(1)}s</span>}
              </div>
            </div>
            <div className="flex gap-2">
              {!replayPlaying ? (
                <button onClick={startReplay} className="btn-primary text-xs" disabled={selectedSession.actions.length === 0}>
                  ▶ Replay
                </button>
              ) : (
                <button onClick={stopReplay} className="btn-danger text-xs">
                  ■ Stop
                </button>
              )}
              <button onClick={() => setActiveTab('sessions')} className="btn-ghost text-xs">
                ← Back
              </button>
            </div>
          </div>

          {/* Session Metadata */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2 mb-3">
            {[
              { label: 'Commands', value: selectedSession.command_count },
              { label: 'Keystrokes', value: selectedSession.keystroke_count },
              { label: 'Credentials', value: selectedSession.credential_count },
              { label: 'File Transfers', value: selectedSession.file_transfers },
              { label: 'Tools Detected', value: selectedSession.tools_detected?.join(', ') || 'None' },
              { label: 'URLs', value: selectedSession.urls_accessed?.length || 0 },
              { label: 'Queries', value: selectedSession.queries_executed?.length || 0 },
              { label: 'Files Accessed', value: selectedSession.files_accessed?.length || 0 },
            ].map((stat) => (
              <div key={stat.label} className="glass rounded-lg p-2 text-center">
                <div className="text-[9px] text-gray-600 uppercase tracking-wider">{stat.label}</div>
                <div className="text-xs font-mono text-gray-200 mt-0.5">{stat.value}</div>
              </div>
            ))}
          </div>

          {/* Terminal */}
          <div className="glass rounded-xl border border-white/5 overflow-hidden">
            <div className="flex items-center gap-2 px-3 py-2 bg-black/30 border-b border-white/5">
              <div className="w-2.5 h-2.5 rounded-full bg-red-500/60" />
              <div className="w-2.5 h-2.5 rounded-full bg-yellow-500/60" />
              <div className="w-2.5 h-2.5 rounded-full bg-green-500/60" />
              <span className="text-[10px] text-gray-600 ml-2 font-mono">
                {replayPlaying ? `Replaying ${replaySeq + 1}/${selectedSession.actions.length}` : `${selectedSession.actions.length} actions`}
              </span>
              {replayPlaying && (
                <div className="ml-auto">
                  <span className="live-dot" />
                  <span className="text-[10px] text-green-400 ml-1">LIVE</span>
                </div>
              )}
            </div>
            <div className="p-3 max-h-[500px] overflow-y-auto custom-scrollbar bg-black/20">
              {renderActions()}
            </div>
          </div>

          {/* Captured Credentials */}
          {selectedSession.credentials_captured && selectedSession.credentials_captured.length > 0 && (
            <div className="mt-3 glass rounded-xl p-3 border border-white/5">
              <h3 className="text-xs font-semibold text-gray-300 mb-2">
                Captured Credentials ({selectedSession.credentials_captured.length})
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-1">
                {selectedSession.credentials_captured.map((c, i) => (
                  <div key={i} className="font-mono text-[10px] text-gray-400 bg-black/20 rounded px-2 py-1 flex gap-2">
                    <span className={c.success ? 'text-green-400' : 'text-red-400'}>
                      {c.success ? '✓' : '✗'}
                    </span>
                    <span className="text-gray-200">{c.username}</span>
                    <span>:</span>
                    <span className="text-yellow-300">{c.password}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </motion.div>
  );
}
