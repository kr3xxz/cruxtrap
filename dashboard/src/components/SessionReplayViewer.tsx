import React, { useState, useEffect, useRef, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { useParams, useSearchParams } from 'react-router-dom';
import { api } from '../api/client';
import { useToast } from './Toast';
import type { SessionSummary, SessionDetail, SessionAction } from '../types';

type Tab = 'sessions' | 'replay';

interface Props {
  initialIpFilter?: string;
  initialSessionId?: string;
  honeypotOptions?: string[];
}

const ALL_HONEYPOTS = ['ssh', 'http', 'ftp'];

export default function SessionReplayViewer({ initialIpFilter, initialSessionId, honeypotOptions }: Props) {
  const urlParams = useParams<{ sessionId?: string }>();
  const [searchParams] = useSearchParams();
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [selectedSession, setSelectedSession] = useState<SessionDetail | null>(null);
  const [replayPlaying, setReplayPlaying] = useState(false);
  const [replaySeq, setReplaySeq] = useState(0);
  const [replaySpeed, setReplaySpeed] = useState(800);
  const [filterSeverity, setFilterSeverity] = useState('');
  const [filterHoneypot, setFilterHoneypot] = useState('');
  const [searchIp, setSearchIp] = useState(initialIpFilter || '');
  const [actionSearch, setActionSearch] = useState('');
  const [activeTab, setActiveTab] = useState<Tab>('sessions');
  const [exporting, setExporting] = useState(false);
  const [availableHoneypots, setAvailableHoneypots] = useState<string[]>([]);
  const [bookmarks, setBookmarks] = useState<Set<number>>(new Set());
  const [predictionContext, setPredictionContext] = useState<{ attack_type?: string; confidence?: number }>({});
  const { addToast } = useToast();

  const honeypotsInitRef = useRef(false);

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
      if (!honeypotsInitRef.current) {
        honeypotsInitRef.current = true;
        setAvailableHoneypots(honeypotOptions && honeypotOptions.length > 0 ? [...honeypotOptions].sort() : ALL_HONEYPOTS);
      }
    } catch (err) {
      console.error('Failed to fetch sessions:', err);
    }
    setLoading(false);
  }, [page, filterSeverity, filterHoneypot, searchIp]);

  useEffect(() => {
    if (honeypotOptions && honeypotOptions.length > 0) {
      setAvailableHoneypots([...honeypotOptions].sort());
    } else {
      setAvailableHoneypots(ALL_HONEYPOTS);
    }
  }, [honeypotOptions]);

  useEffect(() => { fetchSessions(); }, [fetchSessions]);

  // ── Auto-select session from hash nav props ────────────────────────
  useEffect(() => {
    if (initialSessionId && !urlParams.sessionId) {
      selectSession(initialSessionId);
    }
  }, [initialSessionId]);

  // ── Deep-link: auto-select session from URL ──────────────────────────
  useEffect(() => {
    const sid = urlParams.sessionId;
    const eventIdx = searchParams.get('event');
    const predictionId = searchParams.get('prediction');
    const timelinePos = searchParams.get('timeline');

    if (!sid) return;

    selectSession(sid).then(() => {
      if (predictionId) {
        api.getMLPredictionDetail(predictionId).then((pred) => {
          setPredictionContext({
            attack_type: pred.attack_type,
            confidence: pred.confidence,
          });
        }).catch(() => {});
      }

      if (eventIdx) {
        const idx = parseInt(eventIdx, 10);
        if (!isNaN(idx)) {
          setReplaySeq(idx);
          // Scroll to the event after a small delay for rendering
          setTimeout(() => {
            document.getElementById(`action-${idx}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
            document.getElementById(`action-${idx}`)?.classList.add('ring-2', 'ring-cyan-400', 'bg-cyan-500/10');
            setTimeout(() => {
              document.getElementById(`action-${idx}`)?.classList.remove('ring-2', 'ring-cyan-400', 'bg-cyan-500/10');
            }, 3000);
          }, 500);
        }
      } else if (timelinePos) {
        const pos = parseInt(timelinePos, 10);
        if (!isNaN(pos)) {
          setReplaySeq(Math.max(0, pos - 1));
          setTimeout(() => {
            document.getElementById(`action-${pos - 1}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
          }, 500);
        }
      }
    });
  }, [urlParams.sessionId]); // only run when URL param changes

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
    }, replaySpeed);
  };

  const stopReplay = () => {
    setReplayPlaying(false);
    if (replayTimerRef.current) clearInterval(replayTimerRef.current);
  };

  useEffect(() => {
    if (replayPlaying && replayTimerRef.current) {
      clearInterval(replayTimerRef.current);
      replayTimerRef.current = setInterval(() => {
        setReplaySeq((prev) => {
          if (!selectedSession) return prev;
          if (prev >= selectedSession.actions.length - 1) {
            if (replayTimerRef.current) clearInterval(replayTimerRef.current);
            setReplayPlaying(false);
            return prev;
          }
          return prev + 1;
        });
      }, replaySpeed);
    }
  }, [replaySpeed, replayPlaying]);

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

  const getDirectionColor = (dir: string) => dir === 'inbound' ? 'text-cyan-400' : 'text-yellow-400';

  const toggleBookmark = (seq: number) => {
    setBookmarks((prev) => {
      const next = new Set(prev);
      if (next.has(seq)) next.delete(seq);
      else next.add(seq);
      return next;
    });
  };

  const renderActions = () => {
    if (!selectedSession) return null;
    const actions = selectedSession.actions;
    const displayActions = replayPlaying ? actions.slice(0, replaySeq + 1) : actions;
    const filtered = actionSearch
      ? displayActions.filter((a) =>
          a.raw?.toLowerCase().includes(actionSearch.toLowerCase()) ||
          a.type?.toLowerCase().includes(actionSearch.toLowerCase()) ||
          JSON.stringify(a.data).toLowerCase().includes(actionSearch.toLowerCase())
        )
      : displayActions;

    return (
      <div className="font-mono text-xs leading-relaxed">
        {filtered.map((a, i) => {
          const actualIdx = actions.indexOf(a);
          const isBookmarked = bookmarks.has(a.seq);
          return (
            <motion.div
              key={a.seq}
              id={`action-${a.seq}`}
              initial={replayPlaying ? { opacity: 0, x: -5 } : undefined}
              animate={{ opacity: 1, x: 0 }}
              className={`flex gap-2 py-0.5 group ${a.seq === displayActions[displayActions.length - 1]?.seq && replayPlaying ? 'border-l-2 border-green-400 pl-2' : 'pl-3'} ${isBookmarked ? 'bg-yellow-500/5 border-l-yellow-500/40' : ''}`}
            >
              <button onClick={() => toggleBookmark(a.seq)} className="text-[8px] text-gray-700 hover:text-yellow-400 shrink-0">
                {isBookmarked ? '★' : '☆'}
              </button>
              <span className="text-gray-600 w-6 shrink-0 text-right">[{a.seq}]</span>
              <span className={`w-16 shrink-0 ${getDirectionColor(a.direction)}`}>
                {a.direction === 'inbound' ? '←' : '→'}
              </span>
              <span className="text-gray-400 w-16 shrink-0">{a.type}</span>
              <span className={`text-gray-200 flex-1 break-all ${isBookmarked ? 'text-yellow-200' : ''}`}>
                {a.raw || JSON.stringify(JSON.parse(JSON.stringify(a.data || {}))).slice(0, 200)}
              </span>
            </motion.div>
          );
        })}
        {filtered.length === 0 && <div className="text-gray-600 text-center py-8">{actionSearch ? 'No actions match search' : 'No actions recorded'}</div>}
      </div>
    );
  };

  const totalPages = Math.ceil(total / 20);

  return (
    <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-4">
      <div className="flex gap-1 glass rounded-xl p-1 w-fit">
        <button onClick={() => setActiveTab('sessions')} className={`px-4 py-2 rounded-lg text-xs font-medium transition-all ${activeTab === 'sessions' ? 'bg-blue-500/20 text-blue-300' : 'text-gray-500 hover:text-gray-300'}`}>Session List</button>
        <button onClick={() => setActiveTab('replay')} className={`px-4 py-2 rounded-lg text-xs font-medium transition-all ${activeTab === 'replay' ? 'bg-blue-500/20 text-blue-300' : 'text-gray-500 hover:text-gray-300'}`} disabled={!selectedSession}>Replay Terminal</button>
      </div>

      {activeTab === 'sessions' && (
        <div className="card">
          <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
            <h2 className="text-lg font-semibold text-white">Session Recordings<span className="text-[10px] text-gray-500 ml-2 font-normal">{total} total</span></h2>
            <div className="flex gap-2 flex-wrap">
              <input type="text" placeholder="Filter IP..." value={searchIp} onChange={(e) => { setSearchIp(e.target.value); setPage(1); }} className="input w-32 text-xs" />
              <select value={filterSeverity} onChange={(e) => { setFilterSeverity(e.target.value); setPage(1); }} className="input w-24 text-xs">
                <option value="">All Severity</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              {availableHoneypots.length > 0 && (
                <select value={filterHoneypot} onChange={(e) => { setFilterHoneypot(e.target.value); setPage(1); }} className="input w-24 text-xs">
                  <option value="">All Types</option>
                  {availableHoneypots.map((h) => (<option key={h} value={h}>{h.charAt(0).toUpperCase() + h.slice(1)}</option>))}
                </select>
              )}
            </div>
          </div>

          {loading ? (
            <div className="space-y-2">{[...Array(5)].map((_, i) => (<div key={i} className="skeleton h-16 w-full rounded-xl" />))}</div>
          ) : sessions.length === 0 ? (
            <div className="text-center py-12 text-gray-500">
              <svg className="w-10 h-10 mx-auto mb-3 text-gray-700" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1} d="M15 10l4.553-2.276A1 1 0 0121 8.618v6.764a1 1 0 01-1.447.894L15 14M5 18h8a2 2 0 002-2V8a2 2 0 00-2-2H5a2 2 0 00-2 2v8a2 2 0 002 2z" />
              </svg>
              {filterHoneypot || filterSeverity || searchIp ? (
                <>
                  <p className="text-sm font-mono text-gray-500">No sessions match the selected filters</p>
                  <p className="text-[10px] text-gray-600 mt-1">Try a different honeypot type or clear filters</p>
                  <button onClick={() => { setFilterHoneypot(''); setFilterSeverity(''); setSearchIp(''); setPage(1); }} className="btn-ghost text-[10px] mt-3 text-cyan-400/50 hover:text-cyan-300">Clear all filters</button>
                </>
              ) : (
                <>
                  <p className="text-sm">No session recordings available</p>
                  <p className="text-[10px] text-gray-600 mt-1">Sessions appear here after attackers interact with honeypots. Available types:</p>
                  <div className="flex gap-2 justify-center mt-2">
                    {availableHoneypots.map((h) => (<button key={h} onClick={() => setFilterHoneypot(h)} className="text-[9px] px-2 py-1 rounded border border-white/10 text-gray-400 hover:text-white hover:border-white/30 transition-all font-mono">{h}</button>))}
                  </div>
                </>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              {sessions.map((s, i) => (
                <motion.button key={s.session_id} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: i * 0.03 }} onClick={() => selectSession(s.session_id)} whileHover={{ scale: 1.005 }} className="w-full glass rounded-xl p-3 text-left border border-white/5 hover:border-white/20 transition-all">
                  <div className="flex items-center justify-between mb-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-gray-200">{s.src_ip}</span>
                      {s.is_tor && <span className="badge-purple text-[9px]">TOR</span>}
                      {s.is_scanner && <span className="badge-orange text-[9px]">SCAN</span>}
                      {s.is_malicious && <span className="badge-red text-[9px]">MAL</span>}
                      <span className={`px-1.5 py-0.5 rounded text-[9px] font-medium border ${getSeverityColor(s.severity)}`}>{s.severity || 'unknown'}</span>
                    </div>
                    <span className="text-[10px] text-gray-600">{s.honeypot}</span>
                    {s.attack_type && <span className="text-[9px] text-red-300 border border-red-500/30 px-1 py-0.5 rounded">{s.attack_type}</span>}
                  </div>
                  <div className="flex items-center gap-3 text-[10px] text-gray-500">
                    <span>{s.action_count} actions</span>
                    <span>{s.command_count} cmds</span>
                    <span>{s.credential_count} creds</span>
                    <span>{s.file_transfers} files</span>
                    {s.duration && <span>{s.duration.toFixed(1)}s</span>}
                    {s.tools_detected && s.tools_detected.length > 0 && <span className="text-cyan-400">tools: {s.tools_detected.join(', ')}</span>}
                  </div>
                  <div className="flex gap-1 mt-1.5" onClick={(e) => e.stopPropagation()}>
                    <button onClick={() => handleExport(s.session_id, 'jsonl')} disabled={exporting} className="text-[9px] px-1.5 py-0.5 rounded border border-white/10 text-gray-400 hover:text-white hover:border-white/30 transition-all">JSONL</button>
                    <button onClick={() => handleExport(s.session_id, 'csv')} disabled={exporting} className="text-[9px] px-1.5 py-0.5 rounded border border-white/10 text-gray-400 hover:text-white hover:border-white/30 transition-all">CSV</button>
                  </div>
                </motion.button>
              ))}
            </div>
          )}

          {totalPages > 1 && (
            <div className="flex items-center justify-center gap-2 mt-4">
              <button onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page <= 1} className="btn-ghost text-xs disabled:opacity-30">← Prev</button>
              <span className="text-[10px] text-gray-500">Page {page} of {totalPages}</span>
              <button onClick={() => setPage((p) => Math.min(totalPages, p + 1))} disabled={page >= totalPages} className="btn-ghost text-xs disabled:opacity-30">Next →</button>
            </div>
          )}
        </div>
      )}

      {activeTab === 'replay' && selectedSession && (
        <div className="card">
          <div className="flex items-center justify-between mb-4 flex-wrap gap-2">
            <div>
              <h2 className="text-lg font-semibold text-white">
                Session: {selectedSession.src_ip}
                <span className="text-[10px] text-gray-500 ml-2 font-normal">{selectedSession.session_id.slice(0, 12)}...</span>
              </h2>
              <div className="flex gap-2 mt-1 text-[10px] text-gray-500">
                <span>{selectedSession.honeypot}</span>
                <span>{selectedSession.action_count} actions</span>
                <span>Started: {new Date(selectedSession.start_time).toLocaleString()}</span>
                {selectedSession.duration && <span>Duration: {selectedSession.duration.toFixed(1)}s</span>}
              </div>
            </div>
            <div className="flex gap-2 items-center">
              <div className="flex items-center gap-1 text-[9px] text-gray-600 font-mono">
                <span>Speed:</span>
                <select value={replaySpeed} onChange={(e) => setReplaySpeed(Number(e.target.value))} className="input text-[9px] w-16 py-0.5">
                  <option value="3200">0.25x</option>
                  <option value="1600">0.5x</option>
                  <option value="800">1x</option>
                  <option value="400">2x</option>
                  <option value="200">4x</option>
                </select>
              </div>
              {!replayPlaying ? (
                <button onClick={startReplay} className="btn-primary text-xs" disabled={selectedSession.actions.length === 0}>▶ Replay</button>
              ) : (
                <button onClick={stopReplay} className="btn-danger text-xs">■ Stop</button>
              )}
              <button onClick={() => setActiveTab('sessions')} className="btn-ghost text-xs">← Back</button>
            </div>
          </div>

          {/* Prediction context banner */}
          {predictionContext.attack_type && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              className="mb-3 bg-cyan-500/10 border border-cyan-500/30 rounded-xl p-3 text-sm"
            >
              <div className="flex items-center gap-2 text-cyan-300 font-semibold mb-1">
                <span>&#9432;</span>
                Opened from ML Prediction — {predictionContext.attack_type}
              </div>
              {predictionContext.confidence !== undefined && (
                <div className="flex gap-4 text-xs text-gray-400">
                  <span>Confidence: {(predictionContext.confidence * 100).toFixed(1)}%</span>
                </div>
              )}
            </motion.div>
          )}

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

          {selectedSession.commands_list && selectedSession.commands_list.length > 0 && (
            <div className="glass rounded-xl p-3 border border-white/5 mb-3">
              <div className="text-[10px] text-gray-600 font-mono uppercase mb-2">Commands ({selectedSession.commands_list.length})</div>
              <div className="flex flex-wrap gap-1">
                {selectedSession.commands_list.slice(0, 20).map((cmd, i) => (
                  <span key={i} className="text-[9px] font-mono text-green-300 bg-green-500/10 px-1.5 py-0.5 rounded border border-green-500/20">{cmd}</span>
                ))}
                {selectedSession.commands_list.length > 20 && <span className="text-[9px] text-gray-600">+{selectedSession.commands_list.length - 20} more</span>}
              </div>
            </div>
          )}

          <div className="glass rounded-xl border border-white/5 overflow-hidden">
            <div className="flex items-center gap-2 px-3 py-2 bg-black/30 border-b border-white/5">
              <div className="w-2.5 h-2.5 rounded-full bg-red-500/60" />
              <div className="w-2.5 h-2.5 rounded-full bg-yellow-500/60" />
              <div className="w-2.5 h-2.5 rounded-full bg-green-500/60" />
              <span className="text-[10px] text-gray-600 ml-2 font-mono">
                {replayPlaying ? `Replaying ${replaySeq + 1}/${selectedSession.actions.length}` : `${selectedSession.actions.length} actions`}
              </span>
              <div className="ml-auto flex items-center gap-2">
                <input
                  type="text"
                  placeholder="Search actions..."
                  value={actionSearch}
                  onChange={(e) => setActionSearch(e.target.value)}
                  className="input text-[9px] w-28 font-mono py-0.5"
                />
                {replayPlaying && (
                  <><span className="live-dot" /><span className="text-[10px] text-green-400 ml-1">LIVE</span></>
                )}
              </div>
            </div>
            <div className="p-3 max-h-[500px] overflow-y-auto custom-scrollbar bg-black/20">
              {renderActions()}
            </div>
          </div>

          {selectedSession.credentials_captured && selectedSession.credentials_captured.length > 0 && (
            <div className="mt-3 glass rounded-xl p-3 border border-white/5">
              <h3 className="text-xs font-semibold text-gray-300 mb-2">Captured Credentials ({selectedSession.credentials_captured.length})</h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-1">
                {selectedSession.credentials_captured.map((c, i) => (
                  <div key={i} className="font-mono text-[10px] text-gray-400 bg-black/20 rounded px-2 py-1 flex gap-2">
                    <span className={c.success ? 'text-green-400' : 'text-red-400'}>{c.success ? '✓' : '✗'}</span>
                    <span className="text-gray-200">{c.username}</span><span>:</span>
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