import { useState, useEffect, useRef } from 'react';
import { 
  Shield, 
  Activity, 
  Sliders,
  Cpu,
  RefreshCw, 
  Trash2, 
  AlertTriangle
} from 'lucide-react';
import { 
  AreaChart, 
  Area, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer, 
  PieChart, 
  Pie, 
  Cell
} from 'recharts';

// Dynamic API endpoints Configuration
const getHost = () => {
  if (typeof window === 'undefined') return 'localhost:8000';
  return window.location.host;
};
const getProto = () => {
  if (typeof window === 'undefined') return 'http:';
  return window.location.protocol;
};
const getWsProto = () => {
  return getProto() === 'https:' ? 'wss:' : 'ws:';
};

const API_BASE = `${getProto()}//${getHost()}/api/v1`;
const WS_BASE = `${getWsProto()}//${getHost()}/ws/alerts`;

interface TrafficDataPoint {
  time: string;
  normal: number;
  attack: number;
  total: number;
}

interface AlertLog {
  time: string;
  ip: string;
  type: string;
  confidence: number;
  action: string;
  severity: string;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<'overview' | 'ml' | 'config'>('overview');
  const [wsStatus, setWsStatus] = useState<'CONNECTED' | 'DISCONNECTED'>('DISCONNECTED');
  
  // Real-time Metrics State
  const [stats, setStats] = useState({
    rps: 0,
    totalRequests: 0,
    attacksBlocked: 0,
    fpr: 0.0,
    modelAccuracy: 98.7,
    threatLevel: 'LOW'
  });

  const [trafficHistory, setTrafficHistory] = useState<TrafficDataPoint[]>([]);
  const [attackDistribution, setAttackDistribution] = useState<{ name: string; value: number }[]>([]);
  const [topOrigins, setTopOrigins] = useState<{ country: string; flag: string; count: number; pct: number }[]>([]);
  const [logs, setLogs] = useState<AlertLog[]>([]);
  
  // Threshold sliders
  const [thresholds, setThresholds] = useState({
    conf: 0.85,
    pps: 10000,
    syn: 3.0,
    anom: -0.15
  });

  const wsRef = useRef<WebSocket | null>(null);

  // Poll general stats
  const fetchStats = async () => {
    try {
      const res = await fetch(`${API_BASE}/stats`);
      if (res.ok) {
        const data = await res.json();
        setStats({
          rps: data.requests_per_sec,
          totalRequests: data.total_requests,
          attacksBlocked: data.attacks_blocked,
          fpr: data.false_positive_rate,
          modelAccuracy: data.model_accuracy * 100,
          threatLevel: data.threat_level
        });

        // Map attack distribution for Recharts
        const dist = Object.entries(data.attack_type_distribution).map(([key, val]) => ({
          name: key,
          value: Number(val)
        })).filter(item => item.value > 0);
        setAttackDistribution(dist);

        // Map top origins
        setTopOrigins(data.top_origins.map((o: any) => ({
          country: o.country,
          flag: o.flag,
          count: o.count,
          pct: o.pct
        })));

        // Append to traffic history chart
        setTrafficHistory(prev => {
          const nowStr = new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
          const newPoint = {
            time: nowStr,
            normal: Math.max(0, data.requests_per_sec - data.attacks_blocked_per_sec),
            attack: data.attacks_blocked_per_sec,
            total: data.requests_per_sec
          };
          const nextHist = [...prev, newPoint];
          if (nextHist.length > 15) nextHist.shift();
          return nextHist;
        });
      }
    } catch (e) {
      console.warn("Failed to poll statistics from FastAPI server.");
    }
  };

  // Connect Alerts WebSocket
  const connectWS = () => {
    if (wsRef.current) return;
    const ws = new WebSocket(WS_BASE);

    ws.onopen = () => {
      setWsStatus('CONNECTED');
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.event === 'ATTACK_DETECTED') {
          setLogs(prev => [
            {
              time: new Date().toLocaleTimeString(),
              ip: msg.source_ip,
              type: msg.attack_type,
              confidence: msg.confidence,
              action: msg.mitigation_applied ? 'BLOCKED' : 'ALLOWED',
              severity: msg.severity
            },
            ...prev
          ].slice(0, 10));
        }
      } catch (e) {}
    };

    ws.onclose = () => {
      setWsStatus('DISCONNECTED');
      wsRef.current = null;
      setTimeout(connectWS, 4000); // Reconnect loop
    };

    wsRef.current = ws;
  };

  useEffect(() => {
    fetchStats();
    connectWS();
    const interval = setInterval(fetchStats, 2000);
    return () => {
      clearInterval(interval);
      if (wsRef.current) wsRef.current.close();
    };
  }, []);

  const triggerRetrain = async () => {
    try {
      const res = await fetch(`${API_BASE}/model/retrain`, { method: 'POST' });
      if (res.ok) alert("↻ Concept Drift Engine: Retraining job triggered successfully.");
    } catch(e) { alert("Error connecting to server retraining endpoint."); }
  };

  const flushBlacklist = async () => {
    try {
      const res = await fetch(`${API_BASE}/blacklist`, { method: 'DELETE' });
      if (res.ok) alert("✕ Blacklist flushed successfully.");
    } catch(e) { alert("Error connecting to server blacklist flushing endpoint."); }
  };

  const COLORS = ['#E24B4A', '#85B7EB', '#AFA9EC', '#EF9F27', '#5DCAA5', '#F0997B'];

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>
      
      {/* HEADER */}
      <header style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        padding: '20px 32px',
        borderBottom: '1px solid rgba(255, 255, 255, 0.05)',
        background: '#090e1a'
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div style={{
            background: 'rgba(226, 75, 74, 0.15)',
            border: '1px solid rgba(226, 75, 74, 0.3)',
            borderRadius: '12px',
            padding: '10px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center'
          }}>
            <Shield size={26} color="#E24B4A" />
          </div>
          <div>
            <h1 style={{ fontSize: '20px', fontWeight: 800, letterSpacing: '-0.5px' }}>DDoS Shield AI</h1>
            <p style={{ fontSize: '12px', color: '#94a3b8', marginTop: '2px' }}>Real-Time Threat Intelligence & Autonomic Mitigation</p>
          </div>
        </div>

        {/* Live status badge */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
          <a href="/simulator" target="_blank" style={{
            color: '#85B7EB',
            fontSize: '13px',
            fontWeight: 600,
            textDecoration: 'none',
            padding: '6px 12px',
            borderRadius: '8px',
            background: 'rgba(133,183,235,0.08)',
            border: '1px solid rgba(133,183,235,0.2)'
          }}>
            ⚡ Attack Simulator ↗
          </a>
          <div style={{
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            padding: '6px 14px',
            borderRadius: '30px',
            background: wsStatus === 'CONNECTED' ? 'rgba(151,196,89,0.1)' : 'rgba(226,75,74,0.1)',
            border: `1px solid ${wsStatus === 'CONNECTED' ? 'rgba(151,196,89,0.2)' : 'rgba(226,75,74,0.2)'}`
          }}>
            <span style={{
              width: '8px',
              height: '8px',
              borderRadius: '50%',
              backgroundColor: wsStatus === 'CONNECTED' ? '#97C459' : '#E24B4A',
              display: 'inline-block'
            }} />
            <span style={{ fontSize: '11px', fontWeight: 700, letterSpacing: '0.5px', color: wsStatus === 'CONNECTED' ? '#EAF3DE' : '#FCEBEB' }}>
              {wsStatus === 'CONNECTED' ? 'LIVE MONITOR' : 'OFFLINE'}
            </span>
          </div>
        </div>
      </header>

      {/* NAVIGATION TABS */}
      <nav style={{
        display: 'flex',
        padding: '0 32px',
        background: '#090e1a',
        borderBottom: '1px solid rgba(255, 255, 255, 0.05)',
        gap: '24px'
      }}>
        {[
          { id: 'overview', label: 'Dashboard Overview', icon: Activity },
          { id: 'ml', label: 'Machine Learning Models', icon: Cpu },
          { id: 'config', label: 'Tuning & Settings', icon: Sliders },
        ].map(tab => {
          const Icon = tab.icon;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as any)}
              className={`tab-btn ${activeTab === tab.id ? 'active' : ''}`}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                padding: '16px 0',
                border: 'none',
                background: 'transparent',
                color: activeTab === tab.id ? '#f8fafc' : '#64748b',
                fontWeight: 600,
                fontSize: '14px',
                cursor: 'pointer'
              }}
            >
              <Icon size={16} />
              {tab.label}
            </button>
          );
        })}
      </nav>

      {/* MAIN CONTAINER */}
      <main style={{ flex: 1, padding: '32px' }}>
        
        {/* OVERVIEW PANEL */}
        {activeTab === 'overview' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
            
            {/* Top Stat Grid */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '16px' }}>
              <div className="glass-card glow-blue" style={{ padding: '20px' }}>
                <div style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 600 }}>Requests / Sec</div>
                <div style={{ fontSize: '28px', fontWeight: 800, marginTop: '8px', fontFamily: 'JetBrains Mono' }}>
                  {stats.rps.toLocaleString()}
                </div>
                <div style={{ fontSize: '11px', color: '#97C459', marginTop: '6px' }}>↑ Live Telemetry Ingestion</div>
              </div>
              <div className="glass-card glow-red" style={{ padding: '20px' }}>
                <div style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 600 }}>Mitigations Applied</div>
                <div style={{ fontSize: '28px', fontWeight: 800, marginTop: '8px', fontFamily: 'JetBrains Mono', color: '#E24B4A' }}>
                  {stats.attacksBlocked.toLocaleString()}
                </div>
                <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '6px' }}>IP blocks active in firewall</div>
              </div>
              <div className="glass-card glow-green" style={{ padding: '20px' }}>
                <div style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 600 }}>ML Ensemble Accuracy</div>
                <div style={{ fontSize: '28px', fontWeight: 800, marginTop: '8px', fontFamily: 'JetBrains Mono', color: '#97C459' }}>
                  {stats.modelAccuracy.toFixed(1)}%
                </div>
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '6px' }}>Average voter classification score</div>
              </div>
              <div className="glass-card" style={{ padding: '20px', borderLeft: `4px solid ${stats.threatLevel === 'HIGH' ? '#E24B4A' : '#97C459'}` }}>
                <div style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 600 }}>Threat Level</div>
                <div style={{ fontSize: '28px', fontWeight: 800, marginTop: '8px', color: stats.threatLevel === 'HIGH' ? '#E24B4A' : '#97C459' }}>
                  {stats.threatLevel}
                </div>
                <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '6px' }}>
                  {stats.threatLevel === 'HIGH' ? '⚠ Continuous attacks detected' : '✓ Normal operations'}
                </div>
              </div>
            </div>

            {/* Charts Row */}
            <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '24px' }}>
              
              {/* Traffic Chart */}
              <div className="glass-card" style={{ padding: '24px' }}>
                <h3 style={{ fontSize: '15px', fontWeight: 700, marginBottom: '20px' }}>Traffic Volume & Attack Mitigation</h3>
                <div style={{ width: '100%', height: '280px' }}>
                  {trafficHistory.length > 0 ? (
                    <ResponsiveContainer>
                      <AreaChart data={trafficHistory}>
                        <defs>
                          <linearGradient id="colorTotal" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#85B7EB" stopOpacity={0.2}/>
                            <stop offset="95%" stopColor="#85B7EB" stopOpacity={0}/>
                          </linearGradient>
                          <linearGradient id="colorAttack" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#E24B4A" stopOpacity={0.3}/>
                            <stop offset="95%" stopColor="#E24B4A" stopOpacity={0}/>
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                        <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                        <YAxis stroke="#64748b" fontSize={11} />
                        <Tooltip contentStyle={{ background: '#090e1a', borderColor: 'rgba(255,255,255,0.1)' }} />
                        <Area type="monotone" dataKey="total" stroke="#85B7EB" strokeWidth={2} fillOpacity={1} fill="url(#colorTotal)" name="Total Requests" />
                        <Area type="monotone" dataKey="attack" stroke="#E24B4A" strokeWidth={2} fillOpacity={1} fill="url(#colorAttack)" name="Attacks Blocked" />
                      </AreaChart>
                    </ResponsiveContainer>
                  ) : (
                    <div style={{ height: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#64748b' }}>
                      Awaiting live telemetry packets...
                    </div>
                  )}
                </div>
              </div>

              {/* Pie Chart */}
              <div className="glass-card" style={{ padding: '24px' }}>
                <h3 style={{ fontSize: '15px', fontWeight: 700, marginBottom: '20px' }}>Attack Vector Distribution</h3>
                <div style={{ width: '100%', height: '240px', display: 'flex', justifyContent: 'center' }}>
                  {attackDistribution.length > 0 ? (
                    <ResponsiveContainer>
                      <PieChart>
                        <Pie
                          data={attackDistribution}
                          cx="50%"
                          cy="50%"
                          innerRadius={60}
                          outerRadius={80}
                          paddingAngle={5}
                          dataKey="value"
                        >
                          {attackDistribution.map((_, index) => (
                            <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                          ))}
                        </Pie>
                        <Tooltip contentStyle={{ background: '#090e1a', borderColor: 'rgba(255,255,255,0.1)' }} />
                      </PieChart>
                    </ResponsiveContainer>
                  ) : (
                    <div style={{ height: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#64748b', fontSize: '13px' }}>
                      No active attacks analyzed.
                    </div>
                  )}
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', justifyContent: 'center', marginTop: '12px' }}>
                  {attackDistribution.map((entry, index) => (
                    <div key={entry.name} style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px' }}>
                      <span style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: COLORS[index % COLORS.length] }} />
                      <span style={{ color: '#94a3b8' }}>{entry.name} ({entry.value}%)</span>
                    </div>
                  ))}
                </div>
              </div>

            </div>

            {/* Bottom Row: Logs & Origin IPs */}
            <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '24px' }}>
              
              {/* Alert logs list */}
              <div className="glass-card" style={{ padding: '24px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
                  <h3 style={{ fontSize: '15px', fontWeight: 700 }}>Live Inbound Telemetry inspection</h3>
                  <span style={{ fontSize: '11px', color: '#64748b' }}>Showing last 10 packet states</span>
                </div>
                
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {logs.length > 0 ? (
                    logs.map((log, idx) => (
                      <div key={idx} style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        padding: '10px 14px',
                        background: 'rgba(255,255,255,0.02)',
                        border: '1px solid rgba(255,255,255,0.04)',
                        borderRadius: '8px'
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                          <span style={{
                            padding: '2px 8px',
                            borderRadius: '4px',
                            fontSize: '10px',
                            fontWeight: 700,
                            background: log.severity === 'CRITICAL' ? 'rgba(226,75,74,0.15)' : 'rgba(239,159,39,0.15)',
                            color: log.severity === 'CRITICAL' ? '#E24B4A' : '#EF9F27',
                            border: `1px solid ${log.severity === 'CRITICAL' ? 'rgba(226,75,74,0.2)' : 'rgba(239,159,39,0.2)'}`
                          }}>
                            {log.severity}
                          </span>
                          <span style={{ fontFamily: 'JetBrains Mono', fontSize: '12px', color: '#f8fafc' }}>{log.ip}</span>
                        </div>
                        <span style={{ fontSize: '12px', color: '#94a3b8' }}>{log.type}</span>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                          <span style={{ fontSize: '11px', color: '#64748b' }}>Conf: {Math.round(log.confidence * 100)}%</span>
                          <span style={{
                            fontSize: '11px',
                            fontWeight: 600,
                            color: log.action === 'BLOCKED' ? '#97C459' : '#EF9F27'
                          }}>{log.action}</span>
                        </div>
                      </div>
                    ))
                  ) : (
                    <div style={{ padding: '40px', textAlign: 'center', color: '#64748b', fontSize: '13px' }}>
                      📡 Waiting for WebSocket data... Use the simulator to fire requests.
                    </div>
                  )}
                </div>
              </div>

              {/* Geo list */}
              <div className="glass-card" style={{ padding: '24px' }}>
                <h3 style={{ fontSize: '15px', fontWeight: 700, marginBottom: '20px' }}>Attack Sources</h3>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                  {topOrigins.length > 0 ? (
                    topOrigins.map((origin) => (
                      <div key={origin.country} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <span style={{ fontSize: '18px' }}>{origin.flag}</span>
                          <span style={{ fontSize: '13px', fontWeight: 500, color: '#e2e8f0' }}>{origin.country}</span>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                          <div style={{
                            width: '80px',
                            height: '5px',
                            background: 'rgba(255,255,255,0.05)',
                            borderRadius: '3px',
                            overflow: 'hidden'
                          }}>
                            <div style={{
                              width: `${origin.pct}%`,
                              height: '100%',
                              background: 'var(--red)',
                              borderRadius: '3px'
                            }} />
                          </div>
                          <span style={{ fontFamily: 'JetBrains Mono', fontSize: '12px', color: '#94a3b8' }}>
                            {origin.count.toLocaleString()}
                          </span>
                        </div>
                      </div>
                    ))
                  ) : (
                    <div style={{ padding: '40px', textAlign: 'center', color: '#64748b', fontSize: '13px' }}>
                      No origins recorded.
                    </div>
                  )}
                </div>
              </div>

            </div>

          </div>
        )}

        {/* ML PANEL */}
        {activeTab === 'ml' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h2 style={{ fontSize: '18px', fontWeight: 800 }}>Ensemble Classifier Engine</h2>
              <button 
                onClick={triggerRetrain}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '8px 16px',
                  borderRadius: '8px',
                  border: 'none',
                  background: '#85B7EB',
                  color: '#060a13',
                  fontWeight: 600,
                  fontSize: '12px',
                  cursor: 'pointer'
                }}
              >
                <RefreshCw size={14} /> Force Model Retrain
              </button>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '20px' }}>
              {[
                { name: 'Random Forest Classifier', type: 'Supervised Ensemble', acc: 99.1, prec: 98.7, rec: 99.3, lat: 2.1, color: '#E24B4A' },
                { name: 'XGBoost Gradient Boost', type: 'Gradient Boosting', acc: 98.4, prec: 97.9, rec: 98.8, lat: 1.8, color: '#85B7EB' },
                { name: 'Isolation Forest Anomaly', type: 'Unsupervised Outlier', acc: 91.2, prec: 90.5, rec: 92.0, lat: 1.1, color: '#AFA9EC' }
              ].map(model => (
                <div key={model.name} className="glass-card" style={{ padding: '24px', borderTop: `4px solid ${model.color}` }}>
                  <span style={{ fontSize: '10px', color: '#64748b', fontWeight: 700, textTransform: 'uppercase' }}>{model.type}</span>
                  <h3 style={{ fontSize: '16px', fontWeight: 700, marginTop: '4px', marginBottom: '16px' }}>{model.name}</h3>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>
                        <span>Accuracy</span>
                        <span style={{ fontWeight: 600 }}>{model.acc}%</span>
                      </div>
                      <div style={{ width: '100%', height: '5px', background: 'rgba(255,255,255,0.05)', borderRadius: '3px', overflow: 'hidden' }}>
                        <div style={{ width: `${model.acc}%`, height: '100%', backgroundColor: model.color, borderRadius: '3px' }} />
                      </div>
                    </div>

                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>
                        <span>Precision</span>
                        <span style={{ fontWeight: 600 }}>{model.prec}%</span>
                      </div>
                      <div style={{ width: '100%', height: '5px', background: 'rgba(255,255,255,0.05)', borderRadius: '3px', overflow: 'hidden' }}>
                        <div style={{ width: `${model.prec}%`, height: '100%', backgroundColor: model.color, borderRadius: '3px' }} />
                      </div>
                    </div>

                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', color: '#94a3b8', marginBottom: '4px' }}>
                        <span>Recall</span>
                        <span style={{ fontWeight: 600 }}>{model.rec}%</span>
                      </div>
                      <div style={{ width: '100%', height: '5px', background: 'rgba(255,255,255,0.05)', borderRadius: '3px', overflow: 'hidden' }}>
                        <div style={{ width: `${model.rec}%`, height: '100%', backgroundColor: model.color, borderRadius: '3px' }} />
                      </div>
                    </div>

                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', color: '#94a3b8', marginTop: '8px', paddingTop: '8px', borderTop: '1px solid rgba(255,255,255,0.05)' }}>
                      <span>Inference Latency</span>
                      <span style={{ fontFamily: 'JetBrains Mono', color: '#f8fafc' }}>{model.lat}ms</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>

            {/* Concept Drift Alert Card */}
            <div className="glass-card" style={{ padding: '24px', display: 'flex', alignItems: 'center', gap: '16px' }}>
              <div style={{ background: 'rgba(239,159,39,0.1)', border: '1px solid rgba(239,159,39,0.2)', padding: '12px', borderRadius: '12px' }}>
                <AlertTriangle size={24} color="#EF9F27" />
              </div>
              <div style={{ flex: 1 }}>
                <h4 style={{ fontSize: '14px', fontWeight: 700, color: '#f8fafc' }}>Continuous Concept Drift Monitoring</h4>
                <p style={{ fontSize: '12px', color: '#94a3b8', marginTop: '2px' }}>
                  The drift detection engine is monitoring incoming telemetry vectors. If network volume parameters shift beyond 2.5 standard deviations from baseline means, auto-retraining is dynamically triggered.
                </p>
              </div>
            </div>
          </div>
        )}

        {/* CONFIG TUNING PANEL */}
        {activeTab === 'config' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
            <h2 style={{ fontSize: '18px', fontWeight: 800 }}>Mitigation Thresholds & Operations</h2>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '24px' }}>
              
              {/* Sliders card */}
              <div className="glass-card" style={{ padding: '24px' }}>
                <h3 style={{ fontSize: '15px', fontWeight: 700, marginBottom: '20px' }}>Threshold Settings</h3>
                
                <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                  <div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', color: '#94a3b8', marginBottom: '8px' }}>
                      <span>Ensemble Confidence Cutoff</span>
                      <span style={{ fontFamily: 'JetBrains Mono', color: '#f8fafc' }}>{thresholds.conf}</span>
                    </div>
                    <input 
                      type="range" min="50" max="99" value={thresholds.conf * 100}
                      onChange={(e) => setThresholds(prev => ({ ...prev, conf: Number(e.target.value)/100 }))}
                      style={{ width: '100%' }}
                    />
                  </div>

                  <div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', color: '#94a3b8', marginBottom: '8px' }}>
                      <span>Packets/Sec Limit</span>
                      <span style={{ fontFamily: 'JetBrains Mono', color: '#f8fafc' }}>{thresholds.pps.toLocaleString()}</span>
                    </div>
                    <input 
                      type="range" min="1000" max="50000" step="1000" value={thresholds.pps}
                      onChange={(e) => setThresholds(prev => ({ ...prev, pps: Number(e.target.value) }))}
                      style={{ width: '100%' }}
                    />
                  </div>

                  <div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', color: '#94a3b8', marginBottom: '8px' }}>
                      <span>SYN Ratio Cutoff</span>
                      <span style={{ fontFamily: 'JetBrains Mono', color: '#f8fafc' }}>{thresholds.syn}</span>
                    </div>
                    <input 
                      type="range" min="10" max="100" value={thresholds.syn * 10}
                      onChange={(e) => setThresholds(prev => ({ ...prev, syn: Number(e.target.value)/10 }))}
                      style={{ width: '100%' }}
                    />
                  </div>
                </div>
              </div>

              {/* Maintenance actions */}
              <div className="glass-card" style={{ padding: '24px' }}>
                <h3 style={{ fontSize: '15px', fontWeight: 700, marginBottom: '20px' }}>Administrative Actions</h3>
                
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  <button 
                    onClick={flushBlacklist}
                    style={{
                      width: '100%',
                      padding: '12px',
                      borderRadius: '8px',
                      border: '1px solid rgba(226,75,74,0.3)',
                      background: 'rgba(226,75,74,0.06)',
                      color: '#fca5a5',
                      fontWeight: 600,
                      cursor: 'pointer',
                      textAlign: 'left',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '8px'
                    }}
                  >
                    <Trash2 size={16} /> Flush Active IP Firewall Blacklist
                  </button>
                  <p style={{ fontSize: '11px', color: '#64748b', marginTop: '-4px', paddingLeft: '28px' }}>
                    Removes all blocked rules from Redis cache and clears dynamic iptables/pfctl tables.
                  </p>
                </div>
              </div>

            </div>
          </div>
        )}

      </main>

      {/* FOOTER */}
      <footer style={{
        padding: '16px 32px',
        borderTop: '1px solid rgba(255, 255, 255, 0.05)',
        background: '#090e1a',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        fontSize: '12px',
        color: '#64748b'
      }}>
        <span>System Status: <span style={{ color: '#97C459', fontWeight: 600 }}>Operational</span></span>
        <span>DDoS Shield AI • Final Year Project Dashboard</span>
      </footer>

    </div>
  );
}
