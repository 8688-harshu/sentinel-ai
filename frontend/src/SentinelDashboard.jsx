import React, { useState, useEffect, useRef } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
    ShieldAlert, ShieldCheck, Activity, Terminal as TerminalIcon,
    Cpu, Database, Lock, Server, Network, Wifi, Globe, AlertTriangle
} from 'lucide-react';
import { useSentinelData } from './hooks/useSentinelData';

// --- SUB-COMPONENTS ---

const SystemPulse = ({ alerts }) => {
    // Simple representation of pulse based on alert volume
    const volume = Math.min(alerts.length, 20);
    const heights = Array.from({ length: 20 }, (_, i) => {
        if (i < volume) return Math.random() * 20 + 10;
        return 4;
    });

    return (
        <div className="flex items-end gap-[2px] h-8 overflow-hidden opacity-80">
            {heights.map((h, i) => (
                <motion.div
                    key={i}
                    animate={{ height: h, opacity: [0.5, 1, 0.5] }}
                    transition={{ repeat: Infinity, duration: 0.5 + Math.random(), ease: "easeInOut" }}
                    className={`w-1 rounded-t-sm ${h > 20 ? 'bg-emerald-400' : 'bg-cyan-500'}`}
                />
            ))}
        </div>
    );
};

const HexNodeMap = ({ systems, blockedConnection }) => {
    const masterSOC = { id: 'Master_SOC', x: 50, y: 80, label: 'MASTER SOC' };
    const nodes = [
        { id: 'My_PC', x: 20, y: 30, label: 'MY_PC', active: true },
        { id: 'Friend_PC', x: 80, y: 30, label: 'FRIEND_PC', active: systems.some(s => s.id === 'Friend_PC' && s.status === 'ONLINE') }
    ];

    return (
        <div className="relative w-full h-48 bg-[#020617]/50 rounded-xl border border-[rgba(255,255,255,0.05)] overflow-hidden flex items-center justify-center p-4">
            <svg className="absolute inset-0 w-full h-full pointer-events-none">
                {/* Connection Lines */}
                {nodes.map(node => {
                    const isBlocked = blockedConnection === node.id;
                    return (
                        <g key={`line-${node.id}`}>
                            <line
                                x1={`${masterSOC.x}%`} y1={`${masterSOC.y}%`}
                                x2={`${node.x}%`} y2={`${node.y}%`}
                                stroke={isBlocked ? '#ff1f1f' : '#06b6d4'}
                                strokeWidth={isBlocked ? 2 : 1}
                                strokeDasharray={isBlocked ? "4 4" : "0"}
                                className={isBlocked ? 'opacity-50' : 'animate-pulse opacity-30'}
                            />
                            {!isBlocked && node.active && (
                                <circle r="2" fill="#10b981">
                                    <animateMotion dur="2s" repeatCount="indefinite" path={`M ${masterSOC.x * 3} ${masterSOC.y * 1.5} L ${node.x * 3} ${node.y * 1.5}`} />
                                </circle>
                            )}
                        </g>
                    );
                })}
            </svg>

            {/* Hex Nodes */}
            {nodes.map(node => (
                <div
                    key={node.id}
                    className={`absolute flex flex-col items-center justify-center transform -translate-x-1/2 -translate-y-1/2 transition-all`}
                    style={{ left: `${node.x}%`, top: `${node.y}%` }}
                >
                    <div className="relative group">
                        <div className={`w-12 h-12 flex items-center justify-center hexagon-shape ${blockedConnection === node.id ? 'bg-red-900/40 border-red-500/50' : (node.active ? 'bg-emerald-900/40 border-emerald-500/50' : 'bg-slate-800/40 border-slate-600/50')} border backdrop-blur-md`}>
                            {blockedConnection === node.id ? <AlertTriangle size={16} className="text-red-500" /> : <Server size={16} className={node.active ? "text-emerald-400" : "text-slate-500"} />}
                        </div>
                        {blockedConnection === node.id && (
                            <motion.div initial={{ opacity: 0, scale: 0 }} animate={{ opacity: 1, scale: 1 }} className="absolute -top-4 -right-4 bg-red-500 text-white text-[8px] px-1 py-0.5 rounded font-bold">
                                SEVERED
                            </motion.div>
                        )}
                    </div>
                    <span className="text-[10px] font-mono mt-2 text-slate-400 font-bold tracking-widest">{node.label}</span>
                </div>
            ))}

            {/* Master SOC */}
            <div className="absolute flex flex-col items-center justify-center transform -translate-x-1/2 -translate-y-1/2" style={{ left: `${masterSOC.x}%`, top: `${masterSOC.y}%` }}>
                <div className="w-16 h-16 flex items-center justify-center rounded-lg bg-cyan-900/40 border border-cyan-500/50 backdrop-blur-md shadow-[0_0_20px_rgba(6,182,212,0.3)]">
                    <ShieldCheck size={24} className="text-cyan-400" />
                </div>
                <span className="text-xs font-mono mt-2 text-cyan-400 font-bold tracking-widest">{masterSOC.label}</span>
            </div>
        </div>
    );
};

const KillChainBar = ({ severity }) => {
    const stages = ['Recon', 'Delivery', 'Exploit', 'Install', 'C2', 'Actions'];
    // Map severity 1-10 to 6 stages realistically
    const currentStage = Math.max(0, Math.min(5, Math.floor((severity / 10) * 6)));

    return (
        <div className="flex items-center gap-1 w-full mt-2">
            {stages.map((stage, idx) => {
                const isActive = idx <= currentStage;
                const isCurrent = idx === currentStage;
                return (
                    <div key={stage} className="flex-1 flex flex-col items-center gap-1">
                        <div className={`h-1.5 w-full rounded-sm transition-all duration-500 ${isActive ? (isCurrent ? 'bg-red-500 animate-pulse shadow-[0_0_8px_#ef4444]' : 'bg-yellow-500') : 'bg-slate-800'}`} />
                        <span className={`text-[8px] font-mono uppercase tracking-tighter ${isActive ? 'text-slate-300' : 'text-slate-600'}`}>{stage}</span>
                    </div>
                );
            })}
        </div>
    );
};

const TypewriterLog = ({ text }) => {
    const [displayedText, setDisplayedText] = useState('');

    useEffect(() => {
        let index = 0;
        setDisplayedText('');
        const timer = setInterval(() => {
            setDisplayedText((prev) => prev + text.charAt(index));
            index++;
            if (index >= text.length) clearInterval(timer);
        }, 20); // Fast typewriter
        return () => clearInterval(timer);
    }, [text]);

    return <span>{displayedText}</span>;
};

// --- MAIN DASHBOARD ---

export default function SentinelDashboard() {
    const data = useSentinelData();
    const { alerts, stats, connected, agentLogs } = data;

    const [blockedNode, setBlockedNode] = useState(null);
    const [containmentActive, setContainmentActive] = useState(false);

    const terminalRef = useRef(null);

    useEffect(() => {
        if (terminalRef.current) {
            terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
        }
    }, [agentLogs]);

    // Simulate containment flash when a blocked event happens
    useEffect(() => {
        const freshBlocked = alerts.find(a => a.status === 'RESOLVED' && a.severity >= 7 && (Date.now() - new Date(a.timestamp).getTime() < 5000));
        if (freshBlocked) {
            setContainmentActive(true);
            setBlockedNode(freshBlocked.system_id);
            setTimeout(() => setContainmentActive(false), 2000);
            setTimeout(() => setBlockedNode(null), 10000);
        }
    }, [alerts]);

    return (
        <div className={`relative min-h-screen bg-[#020617] text-slate-200 font-sans selection:bg-cyan-900 selection:text-cyan-100 flex overflow-hidden ${containmentActive ? 'animate-red-flash' : ''}`}>

            {/* Containment Flash Overlay */}
            <AnimatePresence>
                {containmentActive && (
                    <motion.div
                        initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
                        className="absolute inset-0 border-[8px] border-red-500 pointer-events-none z-50 shadow-[inset_0_0_100px_rgba(255,0,0,0.5)]"
                    />
                )}
            </AnimatePresence>

            <div className="flex-1 flex flex-col relative z-20">

                {/* TOP BAR / HEADER */}
                <header className="px-6 py-4 border-b border-[rgba(255,255,255,0.05)] bg-[#020617]/80 backdrop-blur-xl flex justify-between items-center z-30">
                    <div className="flex items-center gap-4">
                        <ShieldCheck className="text-cyan-400" size={28} />
                        <div>
                            <h1 className="text-xl font-bold tracking-tighter text-white">SENTINEL_AI <span className="text-cyan-500 text-sm font-normal">Command Center</span></h1>
                            <div className="flex items-center gap-2 mt-0.5">
                                <span className={`w-2 h-2 rounded-full ${connected ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`} />
                                <span className="text-[10px] font-mono text-slate-400 tracking-widest">{connected ? 'DATALINK SECURE' : 'OFFLINE'}</span>
                            </div>
                        </div>
                    </div>
                    <div className="hidden lg:flex items-center gap-8">
                        <div className="flex flex-col items-end">
                            <span className="text-[10px] font-mono text-cyan-500 tracking-widest">SYSTEM PULSE</span>
                            <SystemPulse alerts={alerts} />
                        </div>
                        <div className="flex gap-6 border-l border-[rgba(255,255,255,0.05)] pl-6">
                            <div className="text-right">
                                <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">Active Nodes</p>
                                <p className="text-2xl font-mono text-emerald-400">{data.stats?.agentsActive || 1}</p>
                            </div>
                            <div className="text-right">
                                <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">Threats Blocked</p>
                                <p className="text-2xl font-mono text-emerald-400">{data.stats?.blocked || 0}</p>
                            </div>
                        </div>
                    </div>
                </header>

                {/* MAIN HUD CONTENT */}
                <main className="flex-1 grid grid-cols-1 lg:grid-cols-12 gap-6 p-6 overflow-hidden">

                    {/* LEFT COL: CENTRAL HUB & MATRIX (8 Cols) */}
                    <div className="col-span-1 lg:col-span-8 flex flex-col gap-6 overflow-hidden">

                        {/* CENTRAL HUB (Node Map & Vault) */}
                        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                            <div className="lg:col-span-2 component-card flex flex-col p-5">
                                <h2 className="text-xs font-bold text-slate-400 tracking-widest uppercase mb-4 flex items-center gap-2">
                                    <Network size={14} className="text-cyan-500" /> Tactical Node Map
                                </h2>
                                <div className="flex-1 flex items-center justify-center">
                                    <HexNodeMap systems={data.agents || []} blockedConnection={blockedNode} />
                                </div>
                            </div>

                            <div className="component-card flex flex-col p-5 group">
                                <h2 className="text-xs font-bold text-slate-400 tracking-widest uppercase mb-4 flex items-center gap-2">
                                    <Lock size={14} className="text-emerald-500" /> Secure Vault
                                </h2>
                                <div className="flex-1 flex items-center justify-center relative overflow-hidden">
                                    <div className="absolute inset-0 bg-emerald-500/5 blur-xl group-hover:bg-emerald-500/10 transition-colors pointer-events-none" />
                                    <div className="flex flex-col gap-3 w-full max-w-[150px]">
                                        {[1, 2, 3].map(i => (
                                            <div key={i} className="flex items-center justify-between p-2 bg-[#020617]/60 border border-[rgba(255,255,255,0.05)] rounded backdrop-blur-md">
                                                <Database size={12} className="text-slate-500" />
                                                <span className="text-[10px] font-mono text-slate-400">ENCRYPT_V{i}</span>
                                                <Lock size={12} className="text-emerald-500" />
                                            </div>
                                        ))}
                                    </div>
                                    <AnimatePresence>
                                        {containmentActive && (
                                            <motion.div initial={{ scale: 2, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} exit={{ opacity: 0 }} className="absolute inset-0 flex items-center justify-center bg-[#020617]/80 backdrop-blur-sm z-10">
                                                <Lock size={48} className="text-emerald-400 animate-pulse" />
                                            </motion.div>
                                        )}
                                    </AnimatePresence>
                                </div>
                            </div>
                        </div>

                        {/* SURVEILLANCE MATRIX */}
                        <div className="component-card flex-1 flex flex-col overflow-hidden relative p-0 border-[rgba(255,255,255,0.05)]">
                            {/* Radar Background */}
                            <div className="absolute top-0 right-0 w-64 h-64 opacity-10 pointer-events-none overflow-hidden">
                                <div className="absolute inset-0 rounded-full border border-cyan-500/30 -translate-y-1/2 translate-x-1/2" />
                                <div className="absolute inset-0 rounded-full border border-cyan-500/20 scale-75 -translate-y-1/2 translate-x-1/2" />
                                <div className="absolute w-[200%] h-[200%] top-[-50%] right-[-50%] bg-[conic-gradient(from_0deg,transparent_70%,rgba(6,182,212,0.4)_100%)] animate-radar-spin origin-center" />
                            </div>

                            <div className="p-4 border-b border-[rgba(255,255,255,0.05)] bg-[#020617]/90 backdrop-blur z-10 flex justify-between items-center">
                                <h2 className="text-xs font-bold text-slate-200 flex items-center gap-2 tracking-widest uppercase">
                                    <span className="w-2 h-2 bg-cyan-500 rounded-full animate-pulse shadow-[0_0_8px_#06b6d4]"></span>
                                    Surveillance Matrix
                                </h2>
                            </div>

                            <div className="flex-1 overflow-y-auto custom-scrollbar p-0 bg-transparent z-10">
                                <AnimatePresence initial={false}>
                                    {alerts.slice(0, 50).map((alert) => (
                                        <motion.div
                                            key={alert.id || Math.random()}
                                            initial={{ opacity: 0, x: 50, backgroundColor: 'rgba(255,255,255,0)' }}
                                            animate={{ opacity: 1, x: 0 }}
                                            className={`
                        p-4 border-b border-[rgba(255,255,255,0.02)]
                        ${alert.severity >= 7 ? 'hover:bg-red-500/5 hover:border-l-2 hover:border-l-red-500 origin-left border-l-2 border-l-transparent' : 'hover:bg-white/5 border-l-2 border-l-transparent'}
                        transition-all duration-300 group
                      `}
                                        >
                                            <div className="flex justify-between items-start mb-2">
                                                <div className="flex items-center gap-3">
                                                    <div className={`w-1.5 h-1.5 rounded-full ${alert.severity >= 7 ? 'bg-red-500 shadow-[0_0_10px_#ef4444] animate-pulse' : 'bg-emerald-500'}`} />
                                                    <span className={`font-bold text-sm tracking-tight ${alert.severity >= 7 ? 'text-red-400 drop-shadow-[0_0_5px_rgba(239,68,68,0.5)]' : 'text-slate-200'}`}>
                                                        {alert.event_type}
                                                    </span>
                                                </div>
                                                <span className="font-mono text-[10px] text-slate-500">{new Date(alert.timestamp).toLocaleTimeString()}</span>
                                            </div>

                                            <div className="grid grid-cols-2 gap-4 ml-4">
                                                <div className="flex flex-col gap-1">
                                                    <span className="text-[10px] text-slate-500 font-mono uppercase">Target / Source</span>
                                                    <div className="flex items-center gap-2">
                                                        <span className="bg-slate-800/50 border border-slate-700 text-slate-300 text-[10px] px-1.5 py-0.5 rounded uppercase">{alert.system_id || 'UNKNOWN'}</span>
                                                        <span className="text-cyan-400/80 font-mono text-xs">{alert.source_ip}</span>
                                                    </div>
                                                </div>
                                                {alert.severity >= 7 && (
                                                    <div className="flex items-center justify-end">
                                                        <KillChainBar severity={alert.severity} />
                                                    </div>
                                                )}
                                            </div>
                                        </motion.div>
                                    ))}
                                </AnimatePresence>
                                {alerts.length === 0 && (
                                    <div className="h-full flex items-center justify-center text-slate-600 font-mono text-xs tracking-widest">
                                        AWAITING TELEMETRY...
                                    </div>
                                )}
                            </div>
                        </div>

                    </div>

                    {/* RIGHT COL: L2 INVESTIGATOR (4 Cols) */}
                    <div className="col-span-1 lg:col-span-4 component-card flex flex-col p-0 overflow-hidden">
                        <div className="p-4 border-b border-[rgba(255,255,255,0.05)] bg-[#0c1322] flex items-center justify-between">
                            <div className="flex items-center gap-2">
                                <TerminalIcon size={14} className="text-emerald-500" />
                                <span className="text-xs font-bold text-emerald-400 tracking-widest uppercase">L2 Investigator</span>
                            </div>
                            <div className="py-0.5 px-2 bg-emerald-500/10 border border-emerald-500/20 rounded text-[9px] font-mono text-emerald-400 animate-pulse">AUTONOMOUS</div>
                        </div>

                        <div ref={terminalRef} className="flex-1 p-5 font-mono text-[11px] space-y-4 overflow-y-auto custom-scrollbar bg-[#020617]/50 text-slate-300 shadow-[inset_0_0_20px_rgba(0,0,0,0.5)]">
                            <div className="text-slate-500 pb-2 border-b border-slate-800/50">
                                Sentinel OS v3.4.0 <br />
                                Initiating Autonomous Response Engine... [OK]
                            </div>

                            {agentLogs.length === 0 && <span className="animate-pulse text-slate-600">_</span>}
                            {agentLogs.map((log, i) => {
                                const isBlocked = log.text && log.text.includes('BLOCK');
                                return (
                                    <motion.div key={i} initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="pt-1">
                                        <div className="text-slate-500 mb-1">[{new Date(log.time).toLocaleTimeString()}] <span className="text-cyan-500">{log.agent}:</span></div>
                                        <div className={`pl-3 border-l-2 ${isBlocked ? 'border-red-500 text-red-300' : 'border-emerald-500 text-emerald-300'}`}>
                                            <span className="opacity-50">&gt; </span>
                                            <TypewriterLog text={log.text} />
                                        </div>
                                    </motion.div>
                                );
                            })}
                        </div>

                        <div className="p-3 bg-black/60 border-t border-[rgba(255,255,255,0.05)]">
                            <div className="h-1.5 w-full bg-slate-900 overflow-hidden rounded">
                                <div className="h-full bg-emerald-500 w-1/3 animate-[scan_2s_ease-in-out_infinite_alternate] shadow-[0_0_10px_#10b981]" />
                            </div>
                        </div>
                    </div>

                </main>
            </div>
        </div>
    );
}
