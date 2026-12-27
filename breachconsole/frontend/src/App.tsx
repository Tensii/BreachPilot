import React, { useState, useEffect, useMemo } from 'react';
import { Search, Database } from 'lucide-react';
import './App.css';

import Header from './components/Header';
import Sidebar from './components/Sidebar';
import StatsHero from './components/StatsHero';
import PipelineStepper from './components/PipelineStepper';
import EventCard from './components/EventCard';
import Modal from './components/Modal';

interface Event {
  event: string;
  payload?: any;
  job?: any;
  ts: string;
}

const PIPELINE_STAGES = [
  { id: 'osint', label: 'OSINT' },
  { id: 'subdomains', label: 'ENUM' },
  { id: 'dnsx', label: 'DNS' },
  { id: 'takeover', label: 'TAKEOVER' },
  { id: 'httpx', label: 'PROBE' },
  { id: 'portscan', label: 'PORTS' },
  { id: 'screenshots', label: 'SCREENSHOTS' },
  { id: 'discovery', label: 'SCAN' },
  { id: 'nuclei', label: 'EXPLOIT' },
  { id: 'completed', label: 'DONE' }
];

const App: React.FC = () => {
  const [events, setEvents] = useState<Event[]>([]);
  const [connected, setConnected] = useState(false);
  const [activeTab, setActiveTab] = useState<'recon' | 'exploits' | 'raw'>('recon');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedDetails, setSelectedDetails] = useState<{title: string, data: any} | null>(null);
  const [selectedTarget, setSelectedTarget] = useState<string>('All Targets');

  const formatTime = (ts: any) => {
    if (!ts) return 'N/A';
    try {
      const d = new Date(ts);
      return isNaN(d.getTime()) ? 'N/A' : d.toLocaleTimeString([], { hour12: false });
    } catch {
      return 'N/A';
    }
  };

  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimer: any = null;

    const connect = () => {
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${protocol}//${window.location.host}/ws/events`;
      
      console.log(`Connecting to WebSocket: ${wsUrl}`);
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        console.log('WebSocket connected');
        setConnected(true);
        // Clear events on connection because the backend will send the full history
        setEvents([]);
      };

      ws.onclose = () => {
        console.log('WebSocket disconnected, retrying in 3s...');
        setConnected(false);
        reconnectTimer = setTimeout(connect, 3000);
      };

      ws.onerror = (err) => {
        console.error('WebSocket error:', err);
        ws?.close();
      };

      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          
          // Defensive: some producers historically sent `event` as an object
          // ({type, stage, ...}) instead of a string. Coerce to a stable name
          // so filtering/labelling never shows "[object Object]".
          const coerceEventName = (ev: any): string => {
            if (ev && typeof ev === 'object') {
              return String(ev.type || ev.stage || ev.event || 'event');
            }
            return String(ev || 'unknown');
          };

          if (data.event === 'history' && data.payload?.events) {
            const historyEvents = data.payload.events.map((e: any) => ({
              event: coerceEventName(e.event ?? e.type),
              payload: e.payload || e,
              job: e.job || {},
              ts: e.ts || e.timestamp || new Date().toISOString()
            }));
            setEvents(historyEvents.reverse().slice(0, 1000));
            return;
          }

          const eventName = coerceEventName(data.event ?? data.type);
          const safeData: Event = {
            event: eventName,
            payload: data.payload || data,
            job: data.job || {},
            ts: data.ts || data.timestamp || new Date().toISOString()
          };
          setEvents((prev) => [safeData, ...prev].slice(0, 1000));
        } catch (err) {
          console.error('Error processing message:', err);
        }
      };
    };

    connect();

    return () => {
      if (ws) ws.close();
      if (reconnectTimer) clearTimeout(reconnectTimer);
    };
  }, []);

  const allTargets = useMemo(() => {
    const targets = new Set<string>();
    events.forEach(e => {
      let t = e.job?.target || e.payload?.job_target || e.payload?.event?.target || e.payload?.target;
      if (t && typeof t === 'string' && t !== 'unknown' && t.trim() !== '') {
        if (t.includes('://')) {
          try { t = new URL(t).hostname; } catch { }
        }
        targets.add(t);
      }
    });
    return ['All Targets', ...Array.from(targets).sort()];
  }, [events]);

  const activeTargets = useMemo(() => {
    const active = new Set<string>();
    const now = Date.now();
    events.slice(0, 50).forEach(e => {
      const ts = new Date(e.ts).getTime();
      let t = e.job?.target || e.payload?.job_target || e.payload?.event?.target || e.payload?.target;
      if (t && (now - ts) < 60000) {
        if (typeof t === 'string' && t.includes('://')) {
          try { t = new URL(t).hostname; } catch { }
        }
        active.add(String(t));
      }
    });
    return active;
  }, [events]);

  const targetEvents = useMemo(() => {
    if (selectedTarget === 'All Targets') return events;
    return events.filter(e => {
      const t = e.job?.target || e.payload?.job_target || e.payload?.event?.target || e.payload?.target;
      if (!t) return false;
      const sT = String(t);
      if (sT === selectedTarget) return true;
      if (sT.includes(selectedTarget)) return true;
      return false;
    });
  }, [events, selectedTarget]);

  const filteredEvents = useMemo(() => {
    const isReconTab = activeTab === 'recon';
    const isExploitTab = activeTab === 'exploits';
    
    let pool = targetEvents;
    if (isReconTab) {
      pool = targetEvents.filter(e => {
        const type = e.event.toLowerCase();
        return type.startsWith('recon.') || 
               type.includes('stage') || 
               type.includes('subdomain') || 
               type.includes('dns') ||
               type.includes('osint') ||
               type.includes('portscan') ||
               type.includes('httpx') ||
               type.includes('discovery') ||
               type.includes('tech') ||
               type.includes('screenshot') ||
               type.includes('endpoint') ||
               type.includes('url') ||
               type.includes('vhost') ||
               type.includes('github') ||
               type.includes('param') ||
               type.includes('graphql') ||
               type.includes('secrets') ||
               type.includes('bypass');
      });
    } else if (isExploitTab) {
      pool = targetEvents.filter(e => e.event.startsWith('exploit.') || e.event.startsWith('nuclei.') || e.event === 'finding.new' || e.payload?.severity);
    }

    if (!searchTerm) return pool;
    const term = searchTerm.toLowerCase();
    return pool.filter(e => 
      String(e.payload?.target || '').toLowerCase().includes(term) || 
      String(e.payload?.title || '').toLowerCase().includes(term) ||
      String(e.event).toLowerCase().includes(term)
    );
  }, [activeTab, targetEvents, searchTerm]);

  const globalStats = useMemo(() => {
    const stats = { subdomains: 0, resolved: 0, live: 0, ports: 0, critical: 0, high: 0, medium: 0, low: 0 };
    const targetMap = new Map<string, any>();
    
    events.forEach(e => {
      let t = e.job?.target || e.payload?.job_target || e.payload?.event?.target || e.payload?.target || 'unknown';
      if (String(t).includes('://')) {
        try { t = new URL(String(t)).hostname; } catch { t = String(t); }
      }
      
      if (!targetMap.has(t)) {
        targetMap.set(t, { subdomains: 0, resolved: 0, live: 0, ports: 0, critical: 0, high: 0, medium: 0, low: 0, _findings: new Set() });
      }
      const current = targetMap.get(t);
      const s = e.payload?.stats;
      if (s) {
        current.subdomains = Math.max(current.subdomains, s.subdomains || 0);
        current.resolved = Math.max(current.resolved, s.resolved || 0);
        current.live = Math.max(current.live, s.live_hosts || 0);
        current.ports = Math.max(current.ports, s.ports || 0);
      }
      
      const sev = e.payload?.severity;
      if (sev) {
        const fingerprint = `${e.event}_${e.payload?.title || ''}_${e.payload?.target || ''}`;
        if (!current._findings.has(fingerprint)) {
          current._findings.add(fingerprint);
          const sUpper = String(sev).toUpperCase();
          if (sUpper === 'CRITICAL') current.critical++;
          else if (sUpper === 'HIGH') current.high++;
          else if (sUpper === 'MEDIUM') current.medium++;
          else if (sUpper === 'LOW') current.low++;
        }
      }
    });

    if (selectedTarget === 'All Targets') {
      targetMap.forEach(ts => {
        Object.keys(stats).forEach(k => (stats as any)[k] += (ts as any)[k]);
      });
    } else {
      return targetMap.get(selectedTarget) || stats;
    }
    return stats;
  }, [events, selectedTarget]);

  const currentStageIndex = useMemo(() => {
    let maxIdx = -1;
    targetEvents.forEach(e => {
      const stage = (e.payload?.stage || e.event || '').toLowerCase();
      let idx = -1;
      if (['osint', 'recon'].includes(stage)) idx = 0;
      else if (['subdomains', 'subfinder'].includes(stage)) idx = 1;
      else if (['dnsx', 'dns'].includes(stage)) idx = 2;
      else if (stage.includes('takeover')) idx = 3;
      else if (['httpx', 'probe'].includes(stage)) idx = 4;
      else if (stage.includes('port')) idx = 5;
      else if (stage.includes('screenshot')) idx = 6;
      else if (['discovery', 'scan'].includes(stage)) idx = 7;
      else if (['nuclei', 'exploit'].includes(stage)) idx = 8;
      else if (stage.includes('done') || stage.includes('completed')) idx = 9;
      
      if (idx > maxIdx) maxIdx = idx;
    });
    return maxIdx;
  }, [targetEvents]);

  const handleClearBuffer = async () => {
    try {
      await fetch('/api/clear', { method: 'POST' });
      setEvents([]);
    } catch (err) {
      setEvents([]);
    }
  };

  return (
    <div className="dashboard">
      <Header 
        connected={connected} 
        selectedTarget={selectedTarget} 
        allTargets={allTargets} 
        onTargetChange={setSelectedTarget} 
      />

      <div className="mobile-only target-bar">
        <div className="target-chips">
          {allTargets.map(t => (
            <button 
              key={t}
              className={`target-chip ${selectedTarget === t ? 'active' : ''} ${t !== 'All Targets' && activeTargets.has(t) ? 'has-heartbeat' : ''}`}
              onClick={() => setSelectedTarget(t)}
            >
              {t !== 'All Targets' && activeTargets.has(t) && <span className="pulse-dot" />}
              {t}
            </button>
          ))}
        </div>
      </div>

      <main className="main">
        <Sidebar 
          activeTab={activeTab} 
          setActiveTab={setActiveTab} 
          eventCount={events.length} 
          criticalHighCount={globalStats.critical + globalStats.high} 
          lastHeartbeat={events.length > 0 ? formatTime(events[0].ts) : '---'}
          onClearBuffer={handleClearBuffer}
        />

        <section className="content">
          <StatsHero 
            stats={globalStats} 
            activeTab={activeTab} 
            onShowDetails={(title, data) => setSelectedDetails({title, data})}
            targetEvents={targetEvents}
          />

          {activeTab === 'recon' && selectedTarget !== 'All Targets' && (
            <PipelineStepper currentStageIndex={currentStageIndex} stages={PIPELINE_STAGES} />
          )}

          <div className="dashboard-controls">
            <div style={{ position: 'relative' }}>
              <Search size={18} style={{ position: 'absolute', left: '20px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-dim)' }} />
              <input 
                type="text" 
                placeholder={`Search ${activeTab} metadata...`} 
                className="search-input"
                style={{ paddingLeft: '54px' }}
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
            </div>
          </div>

          {filteredEvents.length === 0 ? (
            <div className="empty-state">
              <div style={{ padding: '40px', borderRadius: '50%', background: 'rgba(255,255,255,0.02)', border: '1px solid var(--border)' }}>
                <Database size={48} style={{ opacity: 0.3 }} />
              </div>
              <p style={{ fontWeight: 600, letterSpacing: '0.05em' }}>WAITING FOR TELEMETRY...</p>
            </div>
          ) : (
            <div className="event-grid">
              {filteredEvents.map((ev, i) => (
                <EventCard key={i} event={ev} formatTime={formatTime} />
              ))}
            </div>
          )}

          {selectedDetails && (
            <Modal 
              title={selectedDetails.title} 
              data={selectedDetails.data} 
              onClose={() => setSelectedDetails(null)} 
            />
          )}
        </section>
      </main>
    </div>
  );
};

export default App;
