import React, { useState, useEffect, useRef } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import {
    Brain,
    Eye, Search, Shield, FileSearch, Cpu, Network, Lock, Info
} from 'lucide-react'

// ─── Helpers ─────────────────────────────────────────────────────────────────
const sevColor = (sev) => {
    if (sev >= 9) return { text: 'text-red-400', bg: 'bg-red-500/15', border: 'border-red-500/40', glow: '#ef4444' }
    if (sev >= 7) return { text: 'text-orange-400', bg: 'bg-orange-500/15', border: 'border-orange-500/30', glow: '#f97316' }
    if (sev >= 5) return { text: 'text-yellow-400', bg: 'bg-yellow-500/12', border: 'border-yellow-500/30', glow: '#eab308' }
    return { text: 'text-cyan-400', bg: 'bg-cyan-500/10', border: 'border-cyan-500/25', glow: '#00faff' }
}

const actionIcon = (action = '') => {
    const a = action.toUpperCase()
    if (a.includes('BLOCK') || a.includes('ISOLATE')) return { Icon: Shield, color: '#ef4444' }
    if (a.includes('FORENS') || a.includes('IMAGE')) return { Icon: FileSearch, color: '#f97316' }
    if (a.includes('SANDBOX') || a.includes('DETONAT')) return { Icon: Cpu, color: '#a855f7' }
    if (a.includes('TRAFFIC') || a.includes('NETWORK')) return { Icon: Network, color: '#3b82f6' }
    if (a.includes('LOCK') || a.includes('MFA')) return { Icon: Lock, color: '#eab308' }
    if (a.includes('MONITOR') || a.includes('WATCH')) return { Icon: Eye, color: '#00faff' }
    if (a.includes('ANALYS') || a.includes('SCAN')) return { Icon: Search, color: '#94a3b8' }
    return { Icon: Info, color: '#64748b' }
}

// ─── L2 Investigation Card ───────────────────────────────────────────────────
function L2Card({ log, idx }) {
    const sev = log.severity || 0
    const sc = sevColor(sev)
    const time = log.timestamp
        ? new Date(log.timestamp).toLocaleTimeString([], { hour12: false })
        : '--:--:--'
    const { Icon: ActionIcon, color: iconColor } = actionIcon(log.action || log.reasoning)
    const isBlock = (log.action || '').toUpperCase().match(/BLOCK|ISOLAT|EVICT/)

    // L2 pipeline steps derived from reasoning text
    const steps = []
    const r = (log.reasoning || '').toLowerCase()
    if (r.includes('iam') || r.includes('identity')) steps.push({ label: 'Identity Correlation', done: true })
    if (r.includes('vuln') || r.includes('cve')) steps.push({ label: 'Vuln Scan', done: true })
    if (r.includes('sandbox') || r.includes('detonat')) steps.push({ label: 'Sandbox Analysis', done: true })
    if (r.includes('traffic') || r.includes('tshark')) steps.push({ label: 'Traffic Capture', done: true })
    if (r.includes('block') || r.includes('contain')) steps.push({ label: 'Remediation', done: true })

    return (
        <motion.div
            initial={{ opacity: 0, x: 16 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ duration: 0.3, delay: Math.min(idx * 0.03, 0.3) }}
            className={`relative rounded-lg border ${sc.border} ${sc.bg} p-3 mb-2 overflow-hidden group`}
            style={{ boxShadow: `0 0 10px ${sc.glow}14` }}
        >
            {/* Accent bar */}
            <div className="absolute left-0 top-0 bottom-0 w-[3px] rounded-l-lg"
                style={{ backgroundColor: sc.glow }} />

            {/* Header */}
            <div className="flex items-center justify-between mb-2 pl-2">
                <div className="flex items-center gap-1.5">
                    <ActionIcon size={11} style={{ color: iconColor }} />
                    <span className="text-[9px] font-black font-mono uppercase tracking-wider text-white/70">
                        {log.agent_name || 'L2_INVESTIGATOR'}
                    </span>
                    {isBlock && (
                        <span className="flex items-center gap-0.5 px-1.5 py-0.5 rounded-full bg-red-500/20 border border-red-500/30 text-[7px] font-black text-red-400 uppercase">
                            <Zap size={7} /> BLOCKED
                        </span>
                    )}
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                    {sev > 0 && (
                        <span className={`text-[8px] font-black font-mono px-1.5 py-0.5 rounded ${sc.bg} border ${sc.border} ${sc.text}`}>
                            SEV·{sev}
                        </span>
                    )}
                    <span className="text-[8px] font-mono text-slate-600">{time}</span>
                </div>
            </div>

            {/* Reasoning */}
            <p className="text-[10px] leading-relaxed text-slate-300 pl-2 font-mono mb-2 line-clamp-3">
                {log.reasoning || 'Processing event stream...'}
            </p>

            {/* Source IP */}
            {log.source_ip && (
                <div className="pl-2 flex items-center gap-1.5 mb-2">
                    <Eye size={9} className="text-slate-500" />
                    <span className="text-[9px] font-mono text-cyan-500/70">{log.source_ip}</span>
                </div>
            )}

            {/* L2 Pipeline Steps (if any derived) */}
            {steps.length > 0 && (
                <div className="pl-2 flex flex-wrap gap-1 mt-1">
                    {steps.map((s, i) => (
                        <span key={i} className="flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-white/[0.04] border border-white/[0.08] text-[7px] font-bold text-green-400 uppercase">
                            <CheckCircle size={7} />
                            {s.label}
                        </span>
                    ))}
                </div>
            )}
        </motion.div>
    )
}

// ─── Agent Status Bar ────────────────────────────────────────────────────────
function AgentStatusBar({ agentLogs }) {
    const total = agentLogs.length
    const blocked = agentLogs.filter(l => (l.action || '').toUpperCase().includes('BLOCK')).length
    const high = agentLogs.filter(l => (l.severity || 0) >= 7).length

    return (
        <div className="grid grid-cols-3 gap-1.5 px-3 py-2 border-b border-white/[0.05]">
            {[
                { label: 'Cases', value: total, color: 'text-slate-400' },
                { label: 'Blocked', value: blocked, color: 'text-red-400' },
                { label: 'High', value: high, color: 'text-orange-400' },
            ].map(s => (
                <div key={s.label} className="flex flex-col items-center py-1 rounded-lg bg-white/[0.02] border border-white/[0.05]">
                    <span className={`text-[13px] font-black font-mono ${s.color}`}>{s.value}</span>
                    <span className="text-[7px] font-bold text-slate-600 uppercase tracking-wider">{s.label}</span>
                </div>
            ))}
        </div>
    )
}


// ─── FILTERS ─────────────────────────────────────────────────────────────────
const FILTERS = [
    { id: 'all', label: 'ALL' },
    { id: 'block', label: '🚫 BLOCKS' },
    { id: 'high', label: '🔴 HIGH' },
    { id: 'monitor', label: '👁 WATCH' },
]

// ─── Main Export ──────────────────────────────────────────────────────────────
export default function RightPanel({ agentLogs = [], alerts = [], refresh, connected }) {
    const [filter, setFilter] = useState('all')
    const scrollRef = useRef(null)

    useEffect(() => {
        if (scrollRef.current) {
            scrollRef.current.scrollTop = scrollRef.current.scrollHeight
        }
    }, [agentLogs])

    const filtered = (() => {
        const all = [...agentLogs].reverse().slice(0, 60)
        switch (filter) {
            case 'block': return all.filter(l => (l.action || l.reasoning || '').toUpperCase().match(/BLOCK|ISOLAT/))
            case 'high': return all.filter(l => (l.severity || 0) >= 7)
            case 'monitor': return all.filter(l => (l.action || l.reasoning || '').toUpperCase().match(/MONITOR|WATCH|ANALYS/))
            default: return all
        }
    })()

    return (
        <aside className="w-[360px] bg-[#020408] border-l border-white/[0.05] flex flex-col shrink-0 relative z-20">

            {/* ── Header ── */}
            <div className="px-4 py-2.5 border-b border-white/[0.05] flex items-center justify-between bg-black/30">
                <div className="flex items-center gap-2">
                    <motion.div animate={{ scale: [1, 1.2, 1] }} transition={{ repeat: Infinity, duration: 2 }}>
                        <Brain size={13} className="text-orange-400" />
                    </motion.div>
                    <div>
                        <div className="text-[11px] font-black font-mono text-white uppercase tracking-wider">L2 Investigator</div>
                        <div className="text-[7px] font-mono text-slate-600 uppercase tracking-widest">Forensic Hunter · Active</div>
                    </div>
                </div>
                <div className="flex items-center gap-1">
                    <motion.div
                        animate={{ opacity: [1, 0.2, 1] }}
                        transition={{ repeat: Infinity, duration: 1.5 }}
                        className="w-1.5 h-1.5 rounded-full bg-orange-400"
                        style={{ boxShadow: '0 0 5px #fb923c' }}
                    />
                    <span className="text-[8px] font-mono text-orange-400">LIVE</span>
                </div>
            </div>

            {/* ── Stats bar ── */}
            <AgentStatusBar agentLogs={agentLogs} />

            {/* ── Filter chips ── */}
            <div className="flex gap-1 px-2 py-1.5 border-b border-white/[0.05] overflow-x-auto no-scrollbar">
                {FILTERS.map(f => (
                    <button key={f.id} onClick={() => setFilter(f.id)}
                        className={`shrink-0 px-2 py-0.5 rounded-full text-[7px] font-black uppercase font-mono tracking-wider transition-all
                            ${filter === f.id
                                ? 'bg-orange-500/25 border border-orange-500/40 text-orange-300'
                                : 'border border-white/[0.08] text-slate-600 hover:text-slate-400'}`}>
                        {f.label}
                    </button>
                ))}
            </div>

            {/* ── L2 Event Stream ── */}
            <div className="flex-1 p-2 overflow-y-auto custom-scrollbar" ref={scrollRef}>
                <AnimatePresence>
                    {filtered.length > 0
                        ? filtered.map((log, i) => <L2Card key={log.id || i} log={log} idx={i} />)
                        : (
                            <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }}
                                className="flex flex-col items-center justify-center gap-3 mt-16 opacity-15">
                                <Brain size={28} className="text-orange-400 animate-pulse" />
                                <p className="text-[8px] font-black font-mono uppercase tracking-[0.3em] text-slate-500">
                                    Awaiting Escalations...
                                </p>
                            </motion.div>
                        )
                    }
                </AnimatePresence>
            </div>

            {/* ── Footer — connection status only ── */}
            <div className="px-3 py-2 border-t border-white/[0.05] bg-black/30 flex items-center gap-2 shrink-0">
                <div className={`w-1.5 h-1.5 rounded-full ${connected ? 'bg-green-400 shadow-[0_0_5px_#4ade80]' : 'bg-red-500 animate-pulse'}`} />
                <span className="text-[8px] font-mono text-slate-600">
                    {connected ? 'SYNC · SECURE' : 'SYNC · OFFLINE'}
                </span>
            </div>
        </aside>
    )
}
