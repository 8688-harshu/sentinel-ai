import { useState, useEffect, useRef } from 'react'
import axios from 'axios'
import {
    ShieldAlert,
    ShieldCheck,
    Activity,
    Terminal as TerminalIcon,
    Cpu,
    Database,
    Lock,
    Server,
    Wifi,
    Clock,
    Zap,
    Globe
} from 'lucide-react'

import MultiNodeStatus from './components/MultiNodeStatus'

// Constants
const API_URL = "http://localhost:8000"
const POLL_INTERVAL = 1000

// --- COMPONENTS ---

// 1. KPI Cards (Polished)
const StatsCard = ({ title, value, icon: Icon, color }) => (
    <div className={`
        relative overflow-hidden rounded-xl border border-slate-800 p-5 
        bg-gradient-to-br from-slate-900 via-slate-900 to-slate-950
        shadow-xl transition-all duration-300 hover:shadow-${color}-500/10 hover:border-${color}-500/30 group
    `}>
        {/* Glow Effect */}
        <div className={`absolute top-0 right-0 w-24 h-24 bg-${color}-500/5 rounded-full blur-2xl -mr-10 -mt-10 transition-opacity group-hover:bg-${color}-500/10`}></div>

        <div className="flex items-center justify-between relative z-10">
            <div>
                <p className="text-slate-500 text-[10px] font-bold uppercase tracking-widest flex items-center gap-2 mb-1">
                    {title}
                    {color === 'red' && <span className="flex h-2 w-2 relative">
                        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-75"></span>
                        <span className="relative inline-flex rounded-full h-2 w-2 bg-red-500"></span>
                    </span>}
                </p>
                <p className={`text-3xl font-bold font-mono text-slate-200 group-hover:text-${color}-400 transition-colors tracking-tight`}>
                    {value}
                </p>
            </div>
            <div className={`p-3 rounded-lg bg-slate-950/50 border border-slate-800 group-hover:border-${color}-500/50 group-hover:text-${color}-400 text-slate-600 transition-all`}>
                {Icon && <Icon size={24} />}
            </div>
        </div>
    </div>
)

// 2. Threat Row (Perfect Alignment)
const ThreatRow = ({ alert }) => {
    const isCritical = alert.severity >= 7
    const isResolved = alert.status === 'RESOLVED'
    const isHoneytoken = alert.event_type && alert.event_type.includes("HONEYPOT")

    return (
        <div className={`
            grid grid-cols-12 gap-4 p-3 border-b border-slate-800/50 items-center text-sm
            transition-all duration-200 hover:bg-white/5
            ${isHoneytoken ? 'bg-purple-500/10 border-l-2 border-l-purple-500 pl-3 animate-pulse' :
                isCritical && !isResolved ? 'bg-red-500/5 border-l-2 border-l-red-500 pl-3' : 'border-l-2 border-l-transparent pl-3.5'}
            ${isResolved ? 'opacity-40 hover:opacity-100 grayscale transition-opacity' : ''}
        `}>
            {/* Timestamp: 2 Cols */}
            <div className="col-span-2 font-mono text-xs text-slate-500 flex items-center gap-2 pl-1">
                <Clock size={12} className="opacity-50" />
                {new Date(alert.timestamp).toLocaleTimeString()}
            </div>

            {/* Event: 4 Cols */}
            <div className="col-span-4 flex items-center gap-3">
                <div className={`
                    w-1.5 h-1.5 rounded-full shrink-0
                    ${isHoneytoken ? 'bg-purple-500 shadow-[0_0_10px_purple]' :
                        isResolved ? 'bg-green-500' : isCritical ? 'bg-red-500 animate-pulse shadow-[0_0_10px_red]' : 'bg-yellow-500'}
                `} />
                <span className={`font-bold tracking-tight truncate ${isHoneytoken ? 'text-purple-300' : isCritical ? 'text-red-300' : 'text-slate-300'}`}>
                    {alert.event_type}
                </span>
            </div>

            {/* Source: 3 Cols */}
            <div className="col-span-3 flex flex-col gap-1 pr-2">
                <span className="font-mono text-[10px] text-cyan-600/80 tracking-wide truncate">
                    {alert.source_ip}
                </span>
                <span className={`
                    text-[8px] font-bold px-1.5 py-0.5 rounded-full w-fit tracking-tighter uppercase
                    ${alert.system_id === 'Friend_PC' ? 'bg-blue-500/10 text-blue-400 border border-blue-500/20' : 'bg-slate-800 text-slate-400 border border-slate-700'}
                `}>
                    {alert.system_id || "My_PC"}
                </span>
            </div>

            {/* Status: 3 Cols (Right Aligned) */}
            <div className="col-span-3 text-right pr-2">
                <span className={`
                    px-2 py-0.5 rounded text-[10px] font-bold tracking-widest uppercase inline-flex items-center gap-1.5 border
                    ${isHoneytoken ? 'bg-purple-500/10 text-purple-400 border-purple-500/20' :
                        isResolved ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                            isCritical ? 'bg-red-500/10 text-red-400 border-red-500/20 animate-pulse' :
                                'bg-amber-500/10 text-amber-400 border-amber-500/20'}
                `}>
                    {isHoneytoken && <Zap size={8} />}
                    {isHoneytoken ? "NEUTRALIZED" : alert.status}
                </span>
            </div>
        </div>
    )
}

// 3. Threat Timeline Component
const ThreatTimeline = ({ alerts }) => (
    <div className="bg-slate-950 border border-slate-900 rounded-lg p-2 flex items-center gap-2 overflow-x-auto custom-scrollbar h-16 w-full mt-4 shadow-inner">
        <span className="text-[10px] font-bold text-slate-600 uppercase tracking-widest w-24 shrink-0 pl-2">Timeline (Last 20)</span>
        <div className="flex items-center gap-1 flex-1">
            {alerts.slice(0, 20).map((alert, i) => (
                <div
                    key={i}
                    className={`h-8 w-1.5 rounded-full transition-all hover:h-10 hover:w-3 cursor-help
                        ${alert.event_type && alert.event_type.includes("HONEYPOT") ? 'bg-purple-500 shadow-[0_0_8px_purple]' :
                            alert.severity >= 8 ? 'bg-red-500 shadow-[0_0_8px_#ef4444]' :
                                alert.severity >= 5 ? 'bg-yellow-500' : 'bg-slate-700'}
                    `}
                    title={`${alert.event_type} from ${alert.source_ip} (Sev: ${alert.severity})`}
                ></div>
            ))}
        </div>
    </div>
)

// 4. Deception Map Component
const DeceptionMap = () => (
    <div className="bg-slate-900/40 rounded-xl border border-slate-800 p-4 relative overflow-hidden group mb-4">
        <div className="flex justify-between items-center mb-3 relative z-10">
            <h3 className="text-xs font-bold text-slate-400 tracking-widest uppercase flex items-center gap-2">
                <Activity size={14} className="text-purple-500" />
                Deception Grid
            </h3>
            <span className="text-[9px] text-purple-400 bg-purple-500/10 border border-purple-500/20 px-1.5 py-0.5 rounded font-mono">ACTIVE</span>
        </div>

        <div className="grid grid-cols-4 gap-2 relative z-10">
            {['AWS_KEYS', 'DB_ENV', 'PDF_BAIT', 'SSH_KEY'].map((trap, i) => (
                <div key={trap} className="aspect-square bg-slate-950/60 rounded border border-slate-800/80 flex flex-col items-center justify-center gap-1 hover:border-purple-500/50 hover:bg-purple-500/10 transition-all cursor-crosshair group-trap">
                    <Lock size={12} className="text-slate-600 group-hover:text-purple-400 transition-colors" />
                    <span className="text-[7px] font-mono text-slate-500 group-hover:text-purple-300">{trap}</span>
                </div>
            ))}
            {/* Filler Nodes */}
            {Array.from({ length: 4 }).map((_, i) => (
                <div key={i} className="aspect-square bg-slate-950/30 rounded border border-slate-900/50 opacity-30"></div>
            ))}
        </div>

        <div className="mt-3 text-[9px] text-slate-600 font-mono flex justify-between">
            <span>HONEYTOKENS: 4</span>
            <span>STATUS: ARMED</span>
        </div>

        {/* Background Effect */}
        <div className="absolute inset-0 bg-gradient-to-tr from-purple-500/5 via-transparent to-transparent opacity-50 group-hover:opacity-100 transition-opacity pointer-events-none"></div>
    </div>
)

// --- MAIN DASHBOARD ---

function MissionControl() {
    const [alerts, setAlerts] = useState([])
    const [stats, setStats] = useState({ total: 0, active: 0, blocked: 0, health: '99%' })
    const [thoughts, setThoughts] = useState([])
    const [systems, setSystems] = useState([])
    const terminalRef = useRef(null)

    // Data Fetching Logic (The "Brain" Connection)
    useEffect(() => {
        const fetchData = async () => {
            try {
                const [newRes, resolvedRes] = await Promise.all([
                    axios.get(`${API_URL}/alerts?status=NEW`),
                    axios.get(`${API_URL}/alerts?status=RESOLVED`)
                ])

                const allAlerts = [...newRes.data, ...resolvedRes.data].sort((a, b) => b.id - a.id)
                setAlerts(allAlerts)

                // KPI Logic
                const activeCount = newRes.data.length
                // Assume High Sev resolved alerts = "Blocked"
                const blockedCount = resolvedRes.data.filter(a => a.severity >= 7).length

                setStats({
                    total: allAlerts.length,
                    active: activeCount,
                    blocked: blockedCount,
                    health: activeCount > 5 ? 'WARN' : 'GOOD' // Dynamic health status
                })

                // Reasoning Extraction simulating "Chain of Thought"
                const newThoughts = allAlerts
                    .filter(a => a.reasoning)
                    .map(a => ({ id: a.id, text: a.reasoning, ip: a.source_ip, time: a.timestamp }))
                    .sort((a, b) => new Date(a.time) - new Date(b.time))

                setThoughts(newThoughts)

                // Fetch Systems
                const sysRes = await axios.get(`${API_URL}/api/v1/systems`)
                setSystems(sysRes.data.systems)

            } catch (e) {
                console.error("Sync Error:", e)
            }
        }

        const interval = setInterval(fetchData, POLL_INTERVAL)
        fetchData()
        return () => clearInterval(interval)
    }, [])

    // Terminal Auto-Scroll
    useEffect(() => {
        if (terminalRef.current) {
            terminalRef.current.scrollTop = terminalRef.current.scrollHeight
        }
    }, [thoughts])

    return (
        <div className="min-h-screen bg-[#020617] text-slate-200 font-sans selection:bg-cyan-900 selection:text-cyan-100 flex overflow-hidden">

            {/* SIDEBAR */}
            <aside className="w-20 lg:w-64 bg-slate-950 border-r border-slate-900 flex flex-col transition-all duration-300 z-50 shadow-2xl">
                <div className="p-6 border-b border-slate-900 flex justify-center lg:justify-start">
                    <h1 className="text-2xl font-bold tracking-tighter text-white flex items-center gap-2">
                        <ShieldCheck className="text-cyan-400 fill-cyan-400/20 animate-pulse-slow" size={28} />
                        <span className="hidden lg:inline text-cyan-400">SENTINEL_AI</span>
                    </h1>
                </div>

                <nav className="flex-1 p-4 space-y-2 mt-4">
                    {['WAR ROOM', 'INTELLIGENCE', 'NETWORK MAP', 'AUDIT LOGS'].map((item, i) => (
                        <div key={item}
                            className={`
                                p-3 rounded-lg cursor-pointer font-bold text-xs tracking-widest flex items-center justify-center lg:justify-start gap-4 transition-all duration-200 group
                                ${i === 0 ? 'bg-cyan-950/30 text-cyan-400 border border-cyan-500/30 shadow-[0_0_15px_rgba(6,182,212,0.1)]' : 'text-slate-500 hover:text-slate-300 hover:bg-slate-900'}
                             `}>
                            {i === 0 ? <Activity size={20} className="group-hover:animate-bounce" /> : i === 1 ? <Cpu size={20} /> : i === 2 ? <Server size={20} /> : <Database size={20} />}
                            <span className="hidden lg:inline">{item}</span>
                        </div>
                    ))}
                </nav>

                <div className="p-6 border-t border-slate-900 hidden lg:block">
                    <h3 className="text-[10px] font-bold text-slate-600 mb-4 tracking-widest uppercase">/ System Vitals</h3>
                    <div className="space-y-4">
                        <div>
                            <div className="flex justify-between text-[10px] text-slate-400 mb-1 font-mono"><span>CPU_LOAD</span><span>12%</span></div>
                            <div className="h-1.5 bg-slate-900 rounded-full overflow-hidden"><div className="h-full bg-cyan-500 w-[12%] shadow-[0_0_10px_#06b6d4]"></div></div>
                        </div>
                        <div>
                            <div className="flex justify-between text-[10px] text-slate-400 mb-1 font-mono"><span>MEM_ALLOC</span><span>1.4G / 8G</span></div>
                            <div className="h-1.5 bg-slate-900 rounded-full overflow-hidden"><div className="h-full bg-purple-500 w-[18%] shadow-[0_0_10px_#a855f7]"></div></div>
                        </div>
                    </div>
                </div>
            </aside>

            {/* MAIN CONTENT AREA */}
            <main className="flex-1 flex flex-col h-screen overflow-hidden relative">

                {/* Background Grid Effects */}
                <div className="absolute inset-0 bg-[linear-gradient(to_right,#0f172a_1px,transparent_1px),linear-gradient(to_bottom,#0f172a_1px,transparent_1px)] bg-[size:3rem_3rem] opacity-20 pointer-events-none"></div>
                <div className="absolute top-0 left-0 right-0 h-32 bg-gradient-to-b from-[#020617] to-transparent pointer-events-none z-10"></div>

                {/* KPI HEADER */}
                <div className="p-6 pb-2 z-20">
                    <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
                        <StatsCard title="Total Ingested" value={stats.total} icon={Database} color="slate" />
                        <StatsCard title="Active Threats" value={stats.active} icon={ShieldAlert} color="red" />
                        <StatsCard title="Remote Node" value={systems.find(s => s.id === 'Friend_PC')?.status || 'OFFLINE'} icon={Globe} color={systems.find(s => s.id === 'Friend_PC')?.status === 'ONLINE' ? 'cyan' : 'slate'} />
                        <StatsCard title="Neutralized Blocks" value={stats.blocked} icon={Lock} color="green" />
                        <StatsCard title="AI Health Status" value={stats.health} icon={Cpu} color={stats.health === 'GOOD' ? 'cyan' : 'yellow'} />
                    </div>
                </div>

                {/* DUAL PANE LAYOUT */}
                <div className="flex-1 p-6 pt-2 grid grid-cols-1 lg:grid-cols-3 gap-6 overflow-hidden z-20">

                    {/* CENTER: THREAT FEED */}
                    <div className="lg:col-span-2 flex flex-col bg-[#0b1121]/80 border border-slate-800 rounded-xl overflow-hidden backdrop-blur-md shadow-2xl relative">
                        {/* Header */}
                        <div className="p-4 border-b border-slate-800 bg-slate-950/50 flex justify-between items-center sticky top-0 backdrop-blur z-10">
                            <h2 className="font-bold text-slate-200 flex items-center gap-3 tracking-wide text-sm">
                                <span className="w-2 h-2 bg-cyan-500 rounded-full animate-pulse shadow-[0_0_8px_#06b6d4]"></span>
                                LIVE SECURITY FEED
                            </h2>
                            <span className="text-[10px] text-slate-500 font-mono border border-slate-800 px-2 py-1 rounded bg-black/40">POLLING: {POLL_INTERVAL}ms</span>
                        </div>

                        {/* Table Header for Perfect Alignment */}
                        <div className="grid grid-cols-12 gap-4 p-3 border-b border-slate-800 bg-slate-900/80 text-[10px] font-bold text-slate-500 uppercase tracking-widest sticky top-14 z-10 backdrop-blur-md">
                            <div className="col-span-2 pl-2">Timestamp</div>
                            <div className="col-span-4">Event Detected</div>
                            <div className="col-span-3">Source Origin</div>
                            <div className="col-span-3 text-right pr-2">System Status</div>
                        </div>

                        {/* Feed Content */}
                        <div className="flex-1 overflow-y-auto custom-scrollbar p-0 bg-slate-950/30">
                            {alerts.length === 0 ? (
                                <div className="h-64 flex flex-col items-center justify-center text-slate-600 space-y-4 opacity-50">
                                    <div className="relative">
                                        <div className="absolute inset-0 bg-cyan-500 blur-xl opacity-20 animate-pulse"></div>
                                        <Wifi size={48} className="relative z-10 animate-ping" />
                                    </div>
                                    <p className="font-mono text-xs tracking-[0.3em] text-cyan-500/50">SEARCHING FOR SIGNALS...</p>
                                </div>
                            ) : (
                                alerts.map(alert => <ThreatRow key={alert.id} alert={alert} />)
                            )}
                        </div>

                        {/* Timeline Footer (New Requirement) */}
                        <div className="p-2 bg-slate-950 border-t border-slate-900">
                            <ThreatTimeline alerts={alerts} />
                        </div>
                    </div>

                    {/* RIGHT: AGENT TERMINAL */}
                    <div className="flex flex-col gap-6 h-full overflow-hidden">

                        {/* TERMINAL UI */}
                        <div className="flex-1 bg-black rounded-xl border border-slate-800 overflow-hidden flex flex-col shadow-2xl ring-1 ring-slate-800">
                            <div className="bg-[#1e1e1e] p-2 px-4 border-b border-[#333] flex items-center justify-between">
                                <div className="flex items-center gap-2">
                                    <TerminalIcon size={12} className="text-slate-400" />
                                    <span className="text-[10px] font-bold text-slate-400 font-mono">user@sentinel-ai-core:~/L2-brain</span>
                                </div>
                                <div className="flex gap-1.5">
                                    <div className="w-2 h-2 rounded-full bg-red-500/50"></div>
                                    <div className="w-2 h-2 rounded-full bg-yellow-500/50"></div>
                                    <div className="w-2 h-2 rounded-full bg-green-500/50"></div>
                                </div>
                            </div>

                            <div ref={terminalRef} className="flex-1 p-4 font-mono text-[11px] space-y-3 overflow-y-auto text-slate-300 scroll-smooth">
                                <div className="text-slate-500"># Initializing Neural Engine v2.0... OK</div>
                                <div className="text-slate-500"># Listening for high-sev triggers... OK</div>
                                {thoughts.length === 0 && <div className="animate-pulse text-slate-700">_</div>}
                                {thoughts.map((t, i) => (
                                    <div key={i} className="animate-fadeIn">
                                        <div className="text-slate-500 mb-1">[{new Date(t.time).toLocaleTimeString()}] Analysis on target <span className="text-cyan-500">{t.ip}</span>:</div>
                                        <div className={`pl-3 border-l-2 ${t.text.includes('Blocked') ? 'border-green-500 text-green-400' : 'border-purple-500 text-purple-300'}`}>
                                            <span className="opacity-70">&gt; </span>
                                            {t.text}
                                        </div>
                                    </div>
                                ))}
                            </div>
                        </div>

                        {/* MULTI-NODE STATUS PANEL */}
                        <div className="bg-slate-900/40 rounded-xl border border-slate-800 p-4 backdrop-blur-sm">
                            <MultiNodeStatus systems={systems} />
                        </div>

                        {/* DECEPTION MAP */}
                        <DeceptionMap />

                        {/* SYSTEM CONTROLS (Quick Actions) */}
                        <div className="h-auto bg-slate-900/40 rounded-xl border border-slate-800 p-5 backdrop-blur-sm">
                            <h3 className="text-xs font-bold text-slate-400 mb-4 flex items-center gap-2 tracking-wide uppercase">
                                <ShieldAlert size={14} className="text-red-500" />
                                Emergency Protocols
                            </h3>
                            <div className="grid grid-cols-2 gap-3">
                                <button className="bg-red-950/40 hover:bg-red-900/60 border border-red-900/50 text-red-300 py-3 rounded-lg text-[10px] font-bold transition-all uppercase tracking-wider flex flex-col items-center gap-1 group">
                                    <Lock size={16} className="text-red-500 group-hover:scale-110 transition-transform" />
                                    Global Lockdown
                                </button>
                                <button className="bg-slate-800/40 hover:bg-slate-700/60 border border-slate-700/50 text-slate-300 py-3 rounded-lg text-[10px] font-bold transition-all uppercase tracking-wider flex flex-col items-center gap-1 group">
                                    <Database size={16} className="text-slate-400 group-hover:scale-110 transition-transform" />
                                    Flush Cache
                                </button>
                            </div>
                        </div>

                    </div>
                </div>
            </main >
        </div >
    )
}

export default MissionControl
