import React, { useState, useEffect, useRef } from 'react'
import { motion, AnimatePresence } from 'framer-motion'

const AGENTS = [
    { id: 'all', name: 'ALL SYSTEM', color: '#00e5ff', icon: '📡' },
    { id: 'triage', name: 'TRIAGE_L1', color: '#aa00ff', icon: '🤖' },
    { id: 'forensic', name: 'FORENSIC_X', color: '#7c3aed', icon: '🔍' },
    { id: 'deception', name: 'DECEPTION_F', color: '#ff6d00', icon: '🕷️' },
    { id: 'hunter', name: 'THREAT_HUNT', color: '#ff1744', icon: '🎯' },
    { id: 'remediation', name: 'REMEDY_SYS', color: '#00ff88', icon: '🛡️' }
]

function TerminalMessage({ msg, agent }) {
    const getTextColor = (text) => {
        if (text.includes('BLOCKED')) return 'text-[#ff1744]'
        if (text.includes('DETECTED')) return 'text-[#ff6d00]'
        if (text.includes('APPROVED')) return 'text-[#00ff88]'
        if (text.includes('ANALYZING')) return 'text-[#00e5ff]'
        return 'text-[#78909c]'
    }

    return (
        <div className="mb-4 space-y-1">
            <div className="flex items-center gap-2">
                <span className="text-[10px] text-[#37474f] jetbrains-mono">[{new Date(msg.timestamp).toLocaleTimeString([], { hour12: false })}]</span>
                <div className="flex items-center gap-1.5 px-1.5 py-0.5 rounded bg-white/[0.03] border border-white/5">
                    <span className="text-[10px]">{agent.icon}</span>
                    <span className="text-[10px] font-bold jetbrains-mono" style={{ color: agent.color }}>{agent.name}:</span>
                </div>
            </div>
            <div className="pl-6 group relative">
                <div className="absolute left-[30px] top-0 bottom-0 w-[1px] bg-white/5" />
                <p className={`text-[12px] leading-relaxed jetbrains-mono typing-text ${getTextColor(msg.text)}`}>
                    <span className="text-white/20 mr-2">»</span>
                    {msg.text}
                </p>
            </div>
        </div>
    )
}

export default function AgentTerminal({ alerts, connected }) {
    const [activeTab, setActiveTab] = useState('all')
    const scrollRef = useRef(null)

    useEffect(() => {
        if (scrollRef.current) {
            scrollRef.current.scrollTop = scrollRef.current.scrollHeight
        }
    }, [alerts])

    const messages = alerts.flatMap(a => {
        if (!a.reasoning) return []
        return [{
            id: `${a.id}-reason`,
            agent: a.source_name || 'TRIAGE_L1',
            text: a.reasoning,
            timestamp: a.timestamp
        }]
    }).sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp))

    const filteredMessages = activeTab === 'all'
        ? messages
        : messages.filter(m => m.agent.toLowerCase().includes(activeTab))

    return (
        <div className="flex flex-col h-full bg-[#060912] border-l border-[#1a2744]">
            {/* Tabs */}
            <div className="flex flex-wrap border-b border-[#1a2744]">
                {AGENTS.map(a => (
                    <button
                        key={a.id}
                        onClick={() => setActiveTab(a.id)}
                        className={`flex-1 min-w-[33%] px-2 py-3 text-[9px] font-bold uppercase tracking-widest transition-all relative ${activeTab === a.id ? 'text-white' : 'text-[#37474f] hover:text-[#78909c]'}`}
                    >
                        {a.name.split('_')[0]}
                        {activeTab === a.id && (
                            <div className="absolute bottom-0 left-0 right-0 h-[2px]" style={{ backgroundColor: a.color }} />
                        )}
                    </button>
                ))}
            </div>

            {/* Content */}
            <div
                ref={scrollRef}
                className="flex-1 p-6 overflow-y-auto custom-scrollbar bg-[radial-gradient(circle_at_top_right,rgba(124,58,237,0.03),transparent)]"
            >
                <AnimatePresence>
                    {filteredMessages.length > 0 ? filteredMessages.map((m, i) => {
                        const agent = AGENTS.find(a => m.agent.toLowerCase().includes(a.id)) || AGENTS[1]
                        return <TerminalMessage key={m.id} msg={m} agent={agent} />
                    }) : (
                        <div className="h-full flex flex-col items-center justify-center opacity-10 text-center select-none">
                            <span className="text-4xl mb-4">🤖</span>
                            <p className="text-[10px] font-bold uppercase tracking-[0.5em]">Agent Protocol Idle</p>
                            <p className="text-[8px] mt-2">Awaiting telemetry from Kernel Watcher...</p>
                        </div>
                    )}
                </AnimatePresence>
            </div>

            {/* Decision Queue */}
            <div className="p-6 border-t border-[#1a2744] bg-[#0b1021]/50">
                <div className="flex items-center justify-between mb-4">
                    <span className="text-[9px] font-bold text-[#37474f] uppercase tracking-widest">Decision Queue</span>
                    <span className="px-2 py-0.5 rounded bg-[#ff6d0020] text-[#ff6d00] text-[8px] font-bold jetbrains-mono">0 PENDING</span>
                </div>
                <div className="flex flex-col gap-2">
                    <div className="p-3 bg-black/40 border border-dashed border-[#1a2744] rounded text-center">
                        <p className="text-[10px] text-[#37474f] font-bold uppercase italic">Queue empty — all systems nominal</p>
                    </div>
                    <div className="flex gap-2 opacity-20 pointer-events-none mt-2">
                        <button className="flex-1 py-1.5 rounded border border-white/10 text-[9px] font-bold uppercase">Approve</button>
                        <button className="flex-1 py-1.5 rounded border border-white/10 text-[9px] font-bold uppercase">Reject</button>
                    </div>
                </div>

                {/* Status Bottom */}
                <div className="mt-6 pt-4 border-t border-[#1a2744] flex items-center justify-center">
                    <div className="flex items-center gap-2">
                        <div className={`w-1.5 h-1.5 rounded-full ${connected ? 'bg-[#00ff88] animate-pulse' : 'bg-[#ff1744] animate-pulse'} `} />
                        <span className="text-[9px] font-bold jetbrains-mono text-[#78909c]">
                            {connected ? '● CONNECTED TO BACKEND' : '▲ CONNECTION LOST — RECONNECTING...'}
                        </span>
                    </div>
                </div>
            </div>
        </div>
    )
}
