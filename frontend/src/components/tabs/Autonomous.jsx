import React from 'react'
import { motion } from 'framer-motion'
import EmptyState from '../shared/EmptyState'

const AGENT_META = [
    { id: 'TRIAGE_L1', name: 'Triage Analyst', icon: '🤖', color: '#00fff0', task: 'Event Correlation' },
    { id: 'FORENSIC_X', name: 'Forensic Capture', icon: '🔍', color: '#ff8c00', task: 'Packet Analysis' },
    { id: 'HUNTER', name: 'Threat Hunter', icon: '🎯', color: '#39ff14', task: 'Indicator Matching' },
    { id: 'DECEPTION_F', name: 'Deception Factory', icon: '🕸', color: '#ff0033', task: 'Honeytoken Deployment' },
    { id: 'REMEDIATION', name: 'Active Responder', icon: '🛡', color: '#8b5cf6', task: 'Autonomous Blocking' },
    { id: 'SESSION_GUARD', name: 'Session Guard', icon: '🔒', color: '#00ffcc', task: 'Zero-Trust Monitoring' }
]

function AgentCard({ agent, logs, stats }) {
    const agentLogs = logs.filter(l => l.agent_name?.toUpperCase().includes(agent.id.toUpperCase()))
    const lastAction = agentLogs[agentLogs.length - 1]

    return (
        <div className="bg-[#0a1220] border border-[#1c2f4a] rounded-md p-3 flex flex-col gap-3 relative group hover:border-[#2a4a7a] transition-all overflow-hidden">
            <div className="absolute right-2 top-2 w-1.5 h-1.5 rounded-full bg-[#39ff14] animate-pulse" />

            <div className="flex items-center gap-2">
                <div className="w-10 h-10 shrink-0 rounded-lg bg-black/40 border border-white/5 flex items-center justify-center text-xl" style={{ boxShadow: `0 0 15px ${agent.color}20` }}>
                    {agent.icon}
                </div>
                <div className="min-w-0">
                    <h3 className="text-[11px] font-black text-white uppercase truncate">{agent.name}</h3>
                    <p className="text-[9px] ibm-mono font-bold truncate" style={{ color: agent.color }}>{agent.task}</p>
                </div>
            </div>

            <div className="grid grid-cols-2 gap-1.5">
                <div className="bg-black/20 p-1.5 rounded">
                    <span className="block text-[7px] text-[#445577] font-black uppercase mb-1 truncate">Alerts Processed</span>
                    <span className="text-lg font-bold orbitron text-white">{stats.total || 0}</span>
                </div>
                <div className="bg-black/20 p-1.5 rounded">
                    <span className="block text-[7px] text-[#445577] font-black uppercase mb-1 truncate">Success Rate</span>
                    <span className="text-lg font-bold orbitron text-[#39ff14]">99.8%</span>
                </div>
            </div>

            <div className="mt-auto border-t border-white/5 pt-3">
                <span className="block text-[7px] text-[#445577] font-black uppercase mb-1.5">Last Operation</span>
                <p className="text-[9px] text-[#8899bb] italic line-clamp-2 min-h-[24px] leading-tight">
                    "{lastAction ? lastAction.reasoning : 'Standing by for telemetry...'}"
                </p>
            </div>
        </div>
    )
}

export default function Autonomous({ data }) {
    return (
        <div className="h-full p-6 flex flex-col gap-6 overflow-hidden">
            <div className="flex items-center justify-between shrink-0">
                <div>
                    <h1 className="text-xl font-black orbitron text-white">AUTONOMOUS AGENT ORCHESTRATION</h1>
                    <p className="text-[10px] ibm-mono text-[#8b5cf6] tracking-widest mt-1 uppercase">SentinelAI Multi-Agent Response Matrix Active</p>
                </div>
                <button
                    onClick={data.refresh}
                    className="bg-[#8b5cf6]/10 border border-[#8b5cf6]/30 text-[#8b5cf6] px-4 py-2 rounded text-[11px] font-bold uppercase transition-all hover:bg-[#8b5cf6] hover:text-white active:scale-95"
                >
                    FORCE GLOBAL SYNC
                </button>
            </div>

            {/* Agent Grid */}
            <div className="grid grid-cols-6 gap-4 h-[280px] shrink-0">
                {AGENT_META.map(a => (
                    <AgentCard key={a.id} agent={a} logs={data.agentLogs} stats={data.stats} />
                ))}
            </div>

            <div className="flex-1 flex gap-6 min-h-0">
                {/* Playbook Area */}
                <div className="flex-1 bg-[#0a1220] border border-[#1c2f4a] rounded flex flex-col overflow-hidden">
                    <div className="p-4 border-b border-white/5 flex items-center justify-between">
                        <span className="text-xs font-bold orbitron text-white">ACTIVE PLAYBOOKS</span>
                        <span className="text-[9px] font-bold ibm-mono text-[#445577]">{data.playbooks.length} RULES ARMED</span>
                    </div>
                    <div className="flex-1 overflow-y-auto custom-scrollbar p-4 space-y-3">
                        {data.playbooks.length > 0 ? data.playbooks.map(pb => (
                            <div key={pb.id} className="bg-[#0e1a2e] border border-white/5 p-3 rounded flex items-center justify-between">
                                <div className="flex items-center gap-3">
                                    <div className="w-2 h-2 rounded-full bg-[#39ff14] shadow-[0_0_5px_#39ff14]" />
                                    <div>
                                        <span className="block text-[11px] font-bold text-white uppercase">{pb.name || 'Generic Playbook'}</span>
                                        <span className="text-[9px] text-[#445577] ibm-mono">{pb.trigger || 'Severity > 8'}</span>
                                    </div>
                                </div>
                                <button
                                    onClick={() => data.executePlaybook(pb.id)}
                                    className="px-3 py-1 rounded bg-black/40 border border-white/10 text-[9px] font-black text-[#8899bb] hover:border-[#00fff0] hover:text-[#00fff0] transition-all uppercase active:scale-95"
                                >
                                    Execute
                                </button>
                            </div>
                        )) : (
                            <div className="h-full flex items-center justify-center opacity-20 text-[10px] ibm-mono">PLAYBOOK STORAGE EMPTY</div>
                        )}
                    </div>
                </div>

                {/* Decision Log View */}
                <div className="flex-[1.5] bg-[#03050a] border border-[#1c2f4a] rounded flex flex-col overflow-hidden">
                    <div className="p-4 border-b border-white/5 bg-[#0a1220]">
                        <span className="text-xs font-bold orbitron text-white italic">AGENT COLLABORATION LOG</span>
                    </div>
                    <div className="flex-1 overflow-y-auto custom-scrollbar p-4 font-mono text-[10px]">
                        {data.agentLogs.length > 0 ? data.agentLogs.map((log, i) => (
                            <div key={i} className="mb-2 border-l border-white/5 pl-3 py-1">
                                <div className="flex gap-2 items-center mb-0.5">
                                    <span className="text-[#445577] font-bold">[{new Date(log.timestamp).toLocaleTimeString([], { hour12: false })}]</span>
                                    <span className="uppercase font-black" style={{ color: AGENT_META.find(a => log.agent_name?.toUpperCase().includes(a.id.toUpperCase()))?.color || '#8899bb' }}>
                                        {log.agent_name}
                                    </span>
                                </div>
                                <p className="text-[#8899bb] italic">{log.reasoning}</p>
                            </div>
                        )) : (
                            <div className="h-full flex items-center justify-center opacity-20 tracking-widest uppercase">System Baseline Established. No Anomalies Logged.</div>
                        )}
                    </div>
                </div>
            </div>
        </div>
    )
}
