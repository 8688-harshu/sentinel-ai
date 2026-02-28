import React, { useState, useMemo } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Shield, Target, Zap, Lock, Eye, Send, X, Terminal, ChevronRight, Activity } from 'lucide-react'

const STAGES = [
    { id: 'RECON', name: 'Reconnaissance', tech: 'TA0043', icon: <Eye size={16} />, keywords: ['recon', 'scan', 'probe', 'discovery'] },
    { id: 'RESOURCE', name: 'Resource Dev', tech: 'TA0042', icon: <Target size={16} />, keywords: ['resource', 'domain', 'server'] },
    { id: 'INITIAL', name: 'Initial Access', tech: 'TA0001', icon: <Shield size={16} />, keywords: ['access', 'phishing', 'login', 'honeytoken', 'ssh'] },
    { id: 'EXECUTION', name: 'Execution', tech: 'TA0002', icon: <Zap size={16} />, keywords: ['run', 'command', 'exec', 'bash', 'powershell', 'sigma'] },
    { id: 'PERSISTENCE', name: 'Persistence', tech: 'TA0003', icon: <Lock size={16} />, keywords: ['persist', 'cron', 'registry', 'autostart'] },
    { id: 'PRIVILEGE', name: 'Priv Escalation', tech: 'TA0004', icon: <ChevronRight size={16} />, keywords: ['privilege', 'root', 'admin', 'sudo'] },
    { id: 'EVASION', name: 'Defense Evasion', tech: 'TA0005', icon: <Eye size={16} />, keywords: ['evasion', 'obfuscation', 'clear', 'stop'] },
    { id: 'CREDENTIAL', name: 'Cred Access', tech: 'TA0006', icon: <Lock size={16} />, keywords: ['credential', 'password', 'brute', 'dump'] },
    { id: 'LATERAL', name: 'Lateral Movement', tech: 'TA0008', icon: <Send size={16} />, keywords: ['lateral', 'smb', 'rdp', 'ssh'] },
    { id: 'EXFIL', name: 'Exfiltration', tech: 'TA0010', icon: <Terminal size={16} />, keywords: ['exfil', 'upload', 'data', 'outbound'] }
]

function StageCircle({ stage, count, isSelected, onClick }) {
    const isActive = count > 0

    return (
        <div
            onClick={onClick}
            className={`flex flex-col items-center gap-2 relative z-10 w-[80px] shrink-0 cursor-pointer group transition-all ${isSelected ? 'scale-110' : ''}`}
        >
            {/* Intensity Indicator */}
            <div className="h-8 flex items-end">
                {isActive && (
                    <motion.div
                        initial={{ height: 0 }}
                        animate={{ height: `${Math.min(count * 8, 30)}px` }}
                        className="w-1 bg-red-prime rounded-t-sm shadow-[0_0_10px_var(--color-red-prime)]"
                    />
                )}
            </div>

            <div className={`
                relative w-11 h-11 rounded-full flex items-center justify-center border-2 transition-all duration-500
                ${isActive
                    ? 'bg-red-prime/10 border-red-prime shadow-[0_0_15px_rgba(255,31,31,0.2)]'
                    : 'bg-panel-bright border-border-dim'}
                ${isSelected ? 'border-cyan-prime bg-cyan-prime/10 shadow-[0_0_20px_var(--color-cyan-prime-mute)]' : ''}
                group-hover:border-white/40
            `}>
                {isActive && (
                    <motion.div
                        animate={{ scale: [1, 1.3, 1], opacity: [0.4, 0.1, 0.4] }}
                        transition={{ repeat: Infinity, duration: 2 }}
                        className="absolute inset-[-6px] border border-red-prime/30 rounded-full"
                    />
                )}
                <div className={`${isActive ? 'text-white' : 'text-text-dim opacity-40 group-hover:opacity-100 group-hover:text-white'} transition-all`}>
                    {stage.icon}
                </div>

                {isActive && (
                    <div className="absolute -top-1 -right-1 bg-red-prime text-white text-[8px] font-black w-4 h-4 rounded-full flex items-center justify-center border border-bg-deep">
                        {count}
                    </div>
                )}
            </div>

            <div className="flex flex-col items-center">
                <span className={`text-[8px] font-black uppercase tracking-widest text-center leading-tight transition-colors ${isActive ? 'text-white' : (isSelected ? 'text-cyan-prime' : 'text-[#445577] group-hover:text-white')}`}>
                    {stage.name.split(' ')[0]}
                </span>
                <span className="text-[7px] font-mono text-cyan-prime/60 font-bold tracking-tighter uppercase">{stage.tech}</span>
            </div>
        </div>
    )
}

export default function MitreKillChain({ alerts }) {
    const [selectedId, setSelectedId] = useState(null)

    const stageData = useMemo(() => {
        return STAGES.map(s => {
            const matches = alerts.filter(a =>
                s.keywords.some(k => a.event_type?.toLowerCase().includes(k)) ||
                s.keywords.some(k => a.reasoning?.toLowerCase().includes(k))
            )
            return { ...s, count: matches.length, alerts: matches }
        })
    }, [alerts])

    const selectedStage = stageData.find(s => s.id === selectedId)

    return (
        <div className="h-auto soc-panel rounded-lg flex flex-col relative group">
            {/* Header */}
            <div className="px-6 py-3 flex items-center justify-between border-b border-border-dim bg-panel/30 shrink-0">
                <div className="flex items-center gap-3">
                    <div className="w-1.5 h-1.5 rounded-full bg-red-prime animate-pulse" />
                    <h2 className="text-[11px] font-black font-display tracking-[0.2em] text-white uppercase text-gradient-cyan">Mission_Phase_Correlation</h2>
                </div>
                <div className="flex items-center gap-4">
                    <span className="text-[9px] font-mono text-cyan-prime/40 font-bold uppercase tracking-widest">MITRE_ATT&CK_V14.L</span>
                </div>
            </div>

            {/* Matrix View */}
            <div className="min-h-[120px] flex items-center justify-between px-10 relative overflow-hidden">
                <div className="absolute left-10 right-10 top-[calc(50%+2px)] h-px bg-border-dim shadow-[0_0_10px_rgba(255,255,255,0.05)]" />

                <div className="w-full flex justify-between items-center relative z-20">
                    {stageData.map((stage) => (
                        <StageCircle
                            key={stage.id}
                            stage={stage}
                            count={stage.count}
                            isSelected={selectedId === stage.id}
                            onClick={() => setSelectedId(selectedId === stage.id ? null : stage.id)}
                        />
                    ))}
                </div>
            </div>

            {/* Expansion Panel */}
            <AnimatePresence>
                {selectedId && (
                    <motion.div
                        initial={{ height: 0, opacity: 0 }}
                        animate={{ height: 'auto', opacity: 1 }}
                        exit={{ height: 0, opacity: 0 }}
                        className="border-t border-border-dim bg-black/60 backdrop-blur-md overflow-hidden"
                    >
                        <div className="p-6 flex flex-col gap-4">
                            <div className="flex justify-between items-start">
                                <div className="space-y-1">
                                    <div className="flex items-center gap-3">
                                        <div className="text-cyan-prime">{selectedStage.icon}</div>
                                        <h3 className="text-lg font-display font-black text-white uppercase tracking-wider">{selectedStage.name}</h3>
                                        <span className="text-[10px] font-mono font-black text-cyan-prime bg-cyan-prime/10 px-2 py-0.5 rounded border border-cyan-prime/20">{selectedStage.tech}</span>
                                    </div>
                                    <p className="text-[11px] text-text-dim font-medium tracking-tight uppercase">Stage Intelligence & Technique Correlation for current mission scope.</p>
                                </div>
                                <button onClick={() => setSelectedId(null)} className="p-2 hover:bg-white/5 rounded-full transition-colors text-text-dim hover:text-white">
                                    <X size={18} />
                                </button>
                            </div>

                            <div className="grid grid-cols-2 gap-4">
                                <div className="space-y-3">
                                    <div className="text-[10px] font-black text-cyan-prime/60 uppercase tracking-widest border-l-2 border-cyan-prime pl-3">Correlated_Telemetry</div>
                                    <div className="max-h-32 overflow-y-auto custom-scrollbar space-y-2 pr-2">
                                        {selectedStage.alerts.length > 0 ? selectedStage.alerts.map(a => (
                                            <div key={a.id} className="flex items-center justify-between p-2 bg-panel-bright/30 border border-border-dim rounded hover:border-cyan-prime/40 transition-all cursor-default group">
                                                <div className="flex flex-col">
                                                    <span className="text-[11px] font-display font-bold text-white uppercase">{a.event_type}</span>
                                                    <span className="text-[9px] font-mono text-cyan-prime/60 font-bold">{a.source_ip}</span>
                                                </div>
                                                <span className="text-[10px] font-mono font-black text-red-prime group-hover:block hidden">L-{a.severity}</span>
                                            </div>
                                        )) : (
                                            <div className="p-4 border border-dashed border-border-dim rounded text-center">
                                                <span className="text-[10px] font-mono font-black text-[#445577] uppercase">No_Active_Signals_In_Phase</span>
                                            </div>
                                        )}
                                    </div>
                                </div>

                                <div className="space-y-3">
                                    <div className="text-[10px] font-black text-cyan-prime/60 uppercase tracking-widest border-l-2 border-cyan-prime pl-3">Tactical_Sim_Injection</div>
                                    <div className="flex gap-2">
                                        <button
                                            onClick={async () => {
                                                const BASE = `${window.location.protocol}//${window.location.hostname}:8000`
                                                const testAlert = {
                                                    source_ip: "10.0.99." + Math.floor(Math.random() * 255),
                                                    event_type: `SIMULATED_${selectedStage.id}_ATTACK`,
                                                    severity: 9,
                                                    reasoning: `Injected test pattern for ${selectedStage.name} validation.`,
                                                    source_name: "CYBER_RANGE"
                                                }
                                                try {
                                                    await fetch(`${BASE}/api/alerts`, {
                                                        method: 'POST',
                                                        headers: { 'Content-Type': 'application/json' },
                                                        body: JSON.stringify(testAlert)
                                                    })
                                                } catch (err) { console.error(err) }
                                            }}
                                            className="flex-1 flex items-center justify-center gap-2 py-3 rounded bg-cyan-prime/5 border border-cyan-prime/30 text-cyan-prime hover:bg-cyan-prime hover:text-black transition-all group"
                                        >
                                            <Terminal size={14} />
                                            <span className="text-[10px] font-black uppercase tracking-widest">Inject_Test_Pattern</span>
                                        </button>
                                    </div>
                                    <p className="text-[9px] font-mono text-[#445577] font-bold leading-tight">Injection will trigger real-time correlation and agent analysis across the SOC matrix.</p>
                                </div>
                            </div>
                        </div>
                    </motion.div>
                )}
            </AnimatePresence>
        </div>
    )
}
