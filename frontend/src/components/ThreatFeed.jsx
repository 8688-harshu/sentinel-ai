import React, { useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'

function SeverityBadge({ level }) {
    const getStyle = () => {
        if (level === 10) return { bg: 'bg-[#ff1744]', text: 'text-white', animate: 'animate-pulse' }
        if (level >= 8) return { bg: 'bg-[#ff6d00]', text: 'text-white', animate: '' }
        if (level >= 5) return { bg: 'bg-[#ffd600]', text: 'text-black', animate: '' }
        return { bg: 'bg-[#00ff88]', text: 'text-black', animate: '' }
    }

    const s = getStyle()
    return (
        <div className={`w-[52px] h-[24px] flex items-center justify-center font-bold jetbrains-mono text-[10px] rounded-sm ${s.bg} ${s.text} ${s.animate}`}>
            LVL {level}
        </div>
    )
}

function SyntaxHighlight({ json }) {
    const format = (key, val) => {
        if (typeof val === 'string') return <span className="text-[#00ff88]">"{val}"</span>
        if (typeof val === 'number') return <span className="text-[#ff6d00]">{val}</span>
        if (typeof val === 'boolean') return <span className="text-[#aa00ff]">{String(val)}</span>
        return JSON.stringify(val)
    }

    return (
        <div className="bg-[#060912] border border-[#1a2744] p-4 rounded text-[10px] jetbrains-mono whitespace-pre-wrap max-h-48 overflow-y-auto">
            {Object.entries(json).map(([k, v]) => (
                <div key={k} className="mb-0.5">
                    <span className="text-[#00e5ff]">"{k}"</span>: {format(k, v)},
                </div>
            ))}
        </div>
    )
}

function AlertRow({ alert, isNew }) {
    const [expanded, setExpanded] = useState(false)
    const [copied, setCopied] = useState(false)

    const handleCopy = (e) => {
        e.stopPropagation()
        navigator.clipboard.writeText(JSON.stringify(alert, null, 2))
        setCopied(true)
        setTimeout(() => setCopied(false), 2000)
    }

    return (
        <div
            className={`border-b border-[#1a2744] transition-all hover:bg-white/[0.02] ${expanded ? 'bg-white/[0.03]' : ''}`}
        >
            <div
                className="h-[56px] flex items-center gap-4 px-4 cursor-pointer"
                onClick={() => setExpanded(!expanded)}
            >
                <SeverityBadge level={alert.severity} />

                <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-0.5">
                        <h4 className="text-[11px] font-bold text-white uppercase tracking-tight truncate">
                            {alert.event_type.replace(/_/g, ' ')}
                        </h4>
                        <span className={`px-1.5 py-0.5 rounded-[2px] text-[8px] font-black uppercase ${alert.is_real ? 'bg-[#00ff88] text-black' : 'bg-[#ffd600] text-black'}`}>
                            {alert.is_real ? 'REAL' : 'DEMO'}
                        </span>
                    </div>
                    <p className="text-[10px] jetbrains-mono text-[#78909c] truncate">
                        <span className="text-[#00e5ff]">{alert.source_ip}</span>
                        <span className="mx-2 opacity-20">|</span>
                        <span className="opacity-60">{alert.source_name || "KERNEL_STACK"}</span>
                        <span className="mx-2 opacity-20">|</span>
                        <span className="opacity-40 italic">2 mins ago</span>
                    </p>
                </div>

                <div className={`text-[#37474f] transition-transform duration-300 ${expanded ? 'rotate-180 text-white' : ''}`}>
                    ▼
                </div>
            </div>

            <AnimatePresence>
                {expanded && (
                    <motion.div
                        initial={{ height: 0, opacity: 0 }}
                        animate={{ height: 'auto', opacity: 1 }}
                        exit={{ height: 0, opacity: 0 }}
                        className="overflow-hidden"
                    >
                        <div className="grid grid-cols-2 gap-4 px-4 pb-4 pt-2">
                            <div className="space-y-2">
                                <div className="flex items-center justify-between">
                                    <span className="text-[9px] font-bold text-[#37474f] uppercase tracking-widest">Raw_Payload</span>
                                    <button onClick={handleCopy} className="text-[8px] font-bold text-[#00e5ff] uppercase hover:underline">
                                        {copied ? 'Copied!' : 'Copy JSON'}
                                    </button>
                                </div>
                                <SyntaxHighlight json={alert} />
                            </div>

                            <div className="space-y-2">
                                <span className="text-[9px] font-bold text-[#37474f] uppercase tracking-widest">AI_Reasoning</span>
                                <div className="bg-[#0b1021] border border-[#1a2744] p-4 rounded min-h-[120px] flex flex-col justify-between">
                                    <div>
                                        <span className="text-[#aa00ff] font-bold text-[10px] jetbrains-mono mb-2 block">[TRIAGE_L1]</span>
                                        <p className="text-[11px] text-[#e8eaf6] leading-relaxed italic">
                                            "{alert.reasoning || `Detected suspicious ${alert.event_type} activity originating from ${alert.source_ip}. Pattern matches known exploitation technique T1190. Automatic containment recommended.`}"
                                        </p>
                                    </div>
                                </div>
                            </div>
                        </div>

                        <div className="px-4 pb-4 flex gap-2">
                            <button className="px-4 py-2 rounded border border-[#00ff88] text-[#00ff88] text-[9px] font-bold uppercase hover:bg-[#00ff8810] transition-all">✓ Approve Action</button>
                            <button className="px-4 py-2 rounded border border-[#ff1744] text-[#ff1744] text-[9px] font-bold uppercase hover:bg-[#ff174410] transition-all">✕ Reject</button>
                            <button className="px-4 py-2 rounded border border-[#00e5ff] text-[#00e5ff] text-[9px] font-bold uppercase hover:bg-[#00e5ff10] transition-all ml-auto">🔍 Investigate</button>
                            <button className="px-4 py-2 rounded bg-[#ff6d00] text-black text-[9px] font-bold uppercase hover:scale-105 transition-transform">🚫 Block IP</button>
                        </div>
                    </motion.div>
                )}
            </AnimatePresence>
        </div>
    )
}

export default function ThreatFeed({ alerts }) {
    const [filter, setFilter] = useState('ALL')

    const filteredAlerts = alerts.filter(a => {
        if (filter === 'ALL') return true
        if (filter === 'CRITICAL') return a.severity >= 8
        if (filter === 'REAL') return a.is_real
        return true
    })

    return (
        <div className="flex flex-col h-full bg-[#0d1628] rounded-lg border border-[#1a2744] overflow-hidden">
            {/* Header */}
            <div className="px-6 py-4 border-b border-[#1a2744] flex items-center justify-between">
                <div className="flex items-center gap-3">
                    <div className="w-1.5 h-1.5 rounded-full bg-[#00ff88] animate-pulse" />
                    <h2 className="text-[11px] font-bold text-white uppercase tracking-[0.2em]">Live Threat Feed</h2>
                </div>

                <div className="flex gap-4 items-center">
                    <button
                        onClick={() => {
                            if (window.confirm("Purge all alert history?")) {
                                fetch('http://localhost:8000/api/alerts', { method: 'DELETE' }).then(() => window.location.reload())
                            }
                        }}
                        className="text-[9px] font-bold text-[#ff1744] uppercase tracking-widest hover:opacity-70 transition-all border border-[#ff174430] px-2 py-1 rounded"
                    >
                        Purge
                    </button>
                    {['ALL', 'CRITICAL', 'REAL'].map(f => (
                        <button
                            key={f}
                            onClick={() => setFilter(f)}
                            className={`text-[10px] font-bold uppercase tracking-widest transition-all relative py-1 ${filter === f ? 'text-white' : 'text-[#37474f] hover:text-[#78909c]'}`}
                        >
                            {f}
                            {filter === f && <div className="absolute bottom-0 left-0 right-0 h-[2px] bg-[#00e5ff]" />}
                        </button>
                    ))}
                </div>
            </div>

            {/* Feed List */}
            <div className="flex-1 overflow-y-auto custom-scrollbar">
                {filteredAlerts.length > 0 ? (
                    filteredAlerts.map((alert, i) => (
                        <AlertRow key={alert.id || i} alert={alert} isNew={i === 0} />
                    ))
                ) : (
                    <div className="h-full flex flex-col items-center justify-center text-center p-10">
                        <div className="text-4xl mb-4 opacity-10">🛡️</div>
                        <p className="text-[10px] font-bold text-[#37474f] uppercase tracking-[0.3em]">Sentinel Active — Awaiting Threats</p>
                        <p className="text-[9px] text-[#37474f] mt-2">All systems nominal. No activity detected on network layer.</p>
                    </div>
                )}
            </div>
        </div>
    )
}
