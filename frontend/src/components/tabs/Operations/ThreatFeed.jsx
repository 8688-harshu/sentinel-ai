import React, { useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { AlertCircle, ChevronDown, Cpu, Globe, Database, Shield, Zap, Trash2, Search, Target, Terminal } from 'lucide-react'
import SeverityBadge from '../../shared/SeverityBadge'
import EmptyState from '../../shared/EmptyState'

function AlertRow({ alert, updateAlert }) {
    const [expanded, setExpanded] = useState(false)
    const [processing, setProcessing] = useState(false)
    const isCritical = alert.severity >= 8

    const handleAction = async (newStatus, reasoning) => {
        if (!updateAlert) return
        setProcessing(true)
        await updateAlert(alert.id, { status: newStatus, reasoning })
        setProcessing(false)
    }

    return (
        <div className={`border-b border-border-dim transition-all duration-500 ${expanded ? 'bg-panel-bright/30' : 'hover:bg-white/[0.02]'}`}>
            <div
                onClick={() => setExpanded(!expanded)}
                className="h-16 flex items-center px-6 cursor-pointer gap-6 group relative"
            >
                {expanded && <div className="absolute left-0 top-2 bottom-2 w-1 bg-cyan-prime shadow-[0_0_15px_var(--color-cyan-prime)]" />}

                <div className="w-10 shrink-0 flex justify-center scale-90">
                    <SeverityBadge level={alert.severity} />
                </div>

                <div className="flex-1 flex flex-col justify-center overflow-hidden">
                    <div className="flex items-center gap-4">
                        <h4 className={`text-[13px] font-display font-black tracking-widest uppercase line-clamp-2 leading-tight ${isCritical ? 'text-red-prime glow-red' : 'text-white'}`}>
                            {alert.event_type?.replace(/_/g, ' ')}
                        </h4>
                        <div className="h-px flex-1 bg-border-dim opacity-50" />
                        {alert.is_real === 1 ? (
                            <div className="flex items-center gap-1.5 px-2 py-0.5 rounded border border-green-prime/40 bg-green-prime/5">
                                <span className="text-[8px] font-mono font-black text-green-prime tracking-tighter">LIVE_INTEL</span>
                            </div>
                        ) : (
                            <div className="flex items-center gap-1.5 px-2 py-0.5 rounded border border-gold-prime/40 bg-gold-prime/5">
                                <span className="text-[8px] font-mono font-black text-gold-prime tracking-tighter">SIM_NODE</span>
                            </div>
                        )}
                    </div>
                    <div className="flex items-center gap-4 mt-1.5">
                        <div className="flex items-center gap-1.5 text-[11px] font-mono font-bold text-cyan-prime/80 italic">
                            <Terminal size={10} />
                            <span>{alert.source_ip}</span>
                        </div>
                        <div className="flex items-center gap-2">
                            <div className="flex items-center gap-1 text-[10px] font-bold text-[#445577] uppercase tracking-tighter">
                                <Target size={10} />
                                <span>{alert.source_name || 'UNKNOWN_ENDPOINT'}</span>
                            </div>
                            <span className={`text-[8px] font-mono font-black px-1.5 py-0.5 rounded border ${alert.system_id === 'Friend_PC' ? 'bg-blue-500/10 text-blue-400 border-blue-500/30' : 'bg-slate-800/50 text-slate-500 border-slate-700/50'}`}>
                                {alert.system_id || 'My_PC'}
                            </span>
                        </div>
                    </div>
                </div>

                <div className="hidden xl:flex flex-col items-end gap-1 px-6 border-r border-border-dim">
                    <span className="text-[9px] font-mono font-bold text-[#445577] uppercase">Tactical_Res</span>
                    <div className="flex items-center gap-1.5">
                        <div className={`w-1.5 h-1.5 rounded-full ${alert.status === 'RESOLVED' ? 'bg-green-prime' :
                            alert.status === 'AWAITING_APPROVAL' ? 'bg-yellow-400 animate-pulse' :
                                'bg-gold-prime animate-flicker'
                            }`} />
                        <span className={`text-[10px] font-display font-black ${alert.status === 'AWAITING_APPROVAL' ? 'text-yellow-400 glow-yellow' : 'text-white'
                            }`}>
                            {alert.status || 'INGESTING'}
                        </span>
                    </div>
                </div>

                <div className="flex flex-col items-end gap-0.5 shrink-0 w-28">
                    <span className="text-[11px] font-mono font-bold text-cyan-prime/60">
                        {new Date(alert.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })}
                    </span>
                    <div className="flex items-center gap-1">
                        <span className="text-[8px] font-mono font-bold text-[#445577]">SEQ_ID: {alert.id || 'N/A'}</span>
                        <ChevronDown size={12} className={`text-[#445577] group-hover:text-white transition-transform duration-300 ${expanded ? 'rotate-180' : ''}`} />
                    </div>
                </div>
            </div>

            <AnimatePresence>
                {expanded && (
                    <motion.div
                        initial={{ height: 0, opacity: 0 }}
                        animate={{ height: 'auto', opacity: 1 }}
                        exit={{ height: 0, opacity: 0 }}
                        transition={{ duration: 0.4, ease: 'easeOut' }}
                        className="overflow-hidden bg-[#020308]/60 border-t border-border-dim"
                    >
                        <div className="p-6 grid grid-cols-1 lg:grid-cols-2 gap-8">
                            {/* Deep Forensics View */}
                            <div className="space-y-4 flex flex-col h-[300px]">
                                <div className="flex items-center justify-between border-b border-border-dim pb-2">
                                    <div className="flex items-center gap-2 text-[10px] font-mono font-black text-[#64748b] uppercase tracking-tactical">
                                        <Database size={12} className="text-cyan-prime" />
                                        <span>Raw_Telemetry_Stream</span>
                                    </div>
                                    <span className="text-[9px] font-mono text-cyan-prime/50">ENCODING: UTF-8</span>
                                </div>
                                <div className="flex-1 bg-black/40 rounded border border-border-dim p-4 font-mono text-[11px] overflow-y-auto custom-scrollbar">
                                    <code className="text-cyan-prime/70 leading-relaxed whitespace-pre block">
                                        {JSON.stringify(alert, null, 2)}
                                    </code>
                                </div>
                            </div>

                            {/* Tactical Command & Strategy */}
                            <div className="flex flex-col h-[300px] border-l-2 border-cyan-prime p-6 bg-panel/40 relative group/tactical overflow-hidden">
                                <div className="absolute top-0 right-0 p-2 opacity-5">
                                    <Shield size={120} />
                                </div>

                                <div className="flex items-center justify-between mb-6 relative z-10">
                                    <div className="flex items-center gap-3">
                                        <div className="p-1.5 rounded bg-cyan-prime/10">
                                            <Cpu size={16} className="text-cyan-prime" />
                                        </div>
                                        <div className="flex flex-col">
                                            <span className="text-[12px] font-display font-black text-white uppercase tracking-widest">Autonomous Verdict</span>
                                            <span className="text-[9px] font-mono text-cyan-prime font-bold tracking-tighter">AI_UNIT_SENTINEL_L3</span>
                                        </div>
                                    </div>
                                    <div className={`px-3 py-1 rounded border ${alert.status === 'AWAITING_APPROVAL' ? 'bg-yellow-400/10 border-yellow-400/50' : 'bg-red-prime/10 border-red-prime/30'}`}>
                                        <span className={`text-[9px] font-display font-black uppercase ${alert.status === 'AWAITING_APPROVAL' ? 'text-yellow-400' : 'text-red-prime'}`}>
                                            {alert.status === 'AWAITING_APPROVAL' ? 'GOVERNANCE_PENDING' : 'Threat_Confirmed'}
                                        </span>
                                    </div>
                                    {alert.status === 'AWAITING_APPROVAL' && (
                                        <div className="mb-4 bg-yellow-400/5 border-l-2 border-yellow-400 p-3">
                                            <p className="text-[10px] font-mono text-yellow-400 font-bold uppercase tracking-widest mb-1">⚠️ COMPLIANCE_CHECK_FAILED</p>
                                            <p className="text-[11px] text-white/70 italic leading-tight">
                                                AI Confidence &lt; 85%. Human verification required before destructive action can be authorized.
                                            </p>
                                        </div>
                                    )}
                                </div>

                                <div className="flex-1 overflow-y-auto mb-8 relative z-10">
                                    <div className="p-4 rounded bg-white/[0.02] border border-white/5 italic">
                                        <p className="font-sans text-[13px] text-white/80 leading-relaxed">
                                            <span className="text-cyan-prime font-mono mr-2">&gt;</span>
                                            {alert.reasoning || "Heuristic pattern mismatch detected in packet header distribution. High probability of scripted interrogation. Autonomous escalation to block recommended host-side."}
                                        </p>
                                    </div>

                                    <div className="mt-4 flex flex-col gap-2">
                                        <span className="text-[9px] font-black text-[#445577] uppercase tracking-widest">Calculated_Response:</span>
                                        <div className="text-[12px] font-display font-black text-white/90 px-4 py-2 border-l-2 border-red-prime bg-red-prime/5">
                                            TERMINATE_TCP_SESSION + NULL_ROUTE_IP
                                        </div>
                                    </div>
                                </div>

                                <div className="grid grid-cols-2 gap-3 shrink-0 relative z-10">
                                    <button
                                        disabled={processing || alert.status === 'RESOLVED'}
                                        onClick={() => handleAction('RESOLVED', "Analyst authorized tactical defense. IP Null-routed.")}
                                        className={`tactical-btn border-green-prime text-green-prime hover:bg-green-prime/10 ${alert.status === 'AWAITING_APPROVAL' ? 'animate-pulse bg-green-500/5' : ''} ${processing ? 'opacity-50 cursor-not-allowed' : ''}`}
                                    >
                                        {alert.status === 'RESOLVED' ? 'ACTIONED' : alert.status === 'AWAITING_APPROVAL' ? 'GRANT_GOVERNANCE_BYPASS' : 'Authorize_Defense'}
                                    </button>
                                    <button
                                        disabled={processing || alert.status === 'RESOLVED'}
                                        onClick={() => handleAction('RESOLVED', "Alert dismissed as false positive by analyst.")}
                                        className={`tactical-btn border-red-prime text-red-prime hover:bg-red-prime/10 ${processing ? 'opacity-50 cursor-not-allowed' : ''}`}
                                    >
                                        {alert.status === 'RESOLVED' ? 'DISMISSED' : alert.status === 'AWAITING_APPROVAL' ? 'REJECT_ACTION' : 'False_Positive'}
                                    </button>
                                    <button
                                        onClick={async () => {
                                            const BASE = `${window.location.protocol}//${window.location.hostname}:8000`
                                            await fetch(`${BASE}/api/system/scan`, { method: 'POST' })
                                            window.alert("SENTINEL_SCAN: Buffer analysis engine recalibrated.")
                                        }}
                                        className="tactical-btn col-span-2 border-cyan-prime text-cyan-prime hover:bg-cyan-prime/10 flex items-center justify-center gap-2 active:scale-95"
                                    >
                                        <Zap size={14} fill="currentColor" />
                                        <span>Deep_Scan_Buffer</span>
                                    </button>
                                </div>
                            </div>
                        </div>
                    </motion.div>
                )}
            </AnimatePresence>
        </div>
    )
}

export default function ThreatFeed({ alerts, updateAlert }) {
    const [systemFilter, setSystemFilter] = useState('ALL')
    const [filter, setFilter] = useState('ALL')
    const [search, setSearch] = useState('')

    const filtered = (alerts || []).filter(a => {
        const matchesType = filter === 'CRITICAL' ? a.severity >= 8 : filter === 'REAL' ? a.is_real === 1 : true
        const matchesSystem = systemFilter === 'ALL' ? true : a.system_id === systemFilter
        const matchesSearch = search === '' ||
            a.event_type?.toLowerCase().includes(search.toLowerCase()) ||
            a.source_ip?.includes(search)
        return matchesType && matchesSearch && matchesSystem
    })

    return (
        <div className="h-full soc-panel rounded-lg flex flex-col overflow-hidden">
            <div className="px-6 py-5 flex flex-col gap-4 border-b border-border-dim bg-panel/30">
                {/* Row 1: Title & Actions */}
                <div className="flex items-center justify-between">
                    <div className="flex items-center gap-3">
                        <div className="w-3 h-3 rounded-full bg-cyan-prime animate-pulse shadow-[0_0_10px_var(--color-cyan-prime)]" />
                        <div className="flex flex-col">
                            <h2 className="font-display text-[15px] font-black text-white tracking-[0.2em] uppercase">Surveillance_Matrix</h2>
                            <span className="text-[9px] font-mono text-cyan-prime font-bold tracking-widest uppercase opacity-70">Node_ID: XM-99 // Status: Monitoring</span>
                        </div>
                    </div>
                    <button
                        onClick={() => {
                            if (window.confirm("CONFIRM_TOTAL_PURGE_OF_SECURITY_BUFFER?")) {
                                const BASE = `${window.location.protocol}//${window.location.hostname}:8000`
                                fetch(`${BASE}/api/alerts`, { method: 'DELETE' }).then(() => window.location.reload())
                            }
                        }}
                        className="p-2 rounded border border-red-prime/20 text-red-prime hover:bg-red-prime hover:text-white transition-all group shrink-0"
                        title="Purge Intelligence Buffer"
                    >
                        <Trash2 size={16} className="group-hover:scale-110 transition-transform" />
                    </button>
                </div>

                {/* Row 2: Filters & Search */}
                <div className="flex flex-wrap items-stretch justify-between gap-3">
                    {/* Filters Group */}
                    <div className="flex flex-wrap items-center gap-2">
                        <div className="flex items-center p-1 bg-black/40 rounded border border-white/5 h-full">
                            {['ALL', 'Friend_PC', 'My_PC'].map(s => (
                                <button
                                    key={s}
                                    onClick={() => setSystemFilter(s)}
                                    className={`
                                        px-3 py-1.5 rounded font-display text-[9px] font-black uppercase tracking-tighter transition-all h-full flex items-center
                                        ${systemFilter === s ? 'bg-cyan-prime/20 border border-cyan-prime/50 text-cyan-400' : 'text-[#445577] border border-transparent hover:text-white'}
                                    `}
                                >
                                    {s === 'ALL' ? 'GLOBAL' : s === 'Friend_PC' ? 'FRIEND_PC' : s}
                                </button>
                            ))}
                        </div>
                        <div className="flex items-center p-1 bg-black/40 rounded border border-white/5 h-full">
                            {['ALL', 'CRITICAL', 'REAL'].map(f => (
                                <button
                                    key={f}
                                    onClick={() => setFilter(f)}
                                    className={`
                                        px-3 py-1.5 rounded font-display text-[9px] font-black uppercase tracking-widest transition-all duration-500 h-full flex items-center
                                        ${filter === f ? 'bg-cyan-prime text-black' : 'text-[#445577] hover:bg-white/5 hover:text-white'}
                                    `}
                                >
                                    {f}
                                </button>
                            ))}
                        </div>
                    </div>

                    {/* Search Bar */}
                    <div className="flex-1 min-w-[200px] relative">
                        <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#445577]" />
                        <input
                            type="text"
                            placeholder="Search IP or threat signature..."
                            value={search}
                            onChange={(e) => setSearch(e.target.value)}
                            className="w-full h-full bg-black/40 border border-border-dim rounded-sm pl-9 pr-3 py-2 text-[11px] font-mono font-bold text-white placeholder:text-[#445577] focus:outline-none focus:border-cyan-prime/50 transition-all"
                        />
                    </div>
                </div>
            </div>

            {/* Matrix Feed Body */}
            <div className="flex-1 overflow-y-auto custom-scrollbar bg-black/5 relative min-h-0">
                {filtered.length > 0 ? (
                    filtered.map(a => <AlertRow key={a.id} alert={a} updateAlert={updateAlert} />)
                ) : (
                    <div className="h-full flex flex-col items-center justify-center gap-6 p-12 text-center">
                        <EmptyState />
                        <div className="space-y-1">
                            <p className="text-[11px] font-mono text-cyan-prime font-bold animate-pulse">SYSTEM_QUIET</p>
                            <p className="text-[9px] font-display text-[#445577] font-bold uppercase tracking-widest">No active threats detected in current buffer</p>
                        </div>
                    </div>
                )}
            </div>

            {/* Tactical Footer Overlay */}
            <div className="px-6 py-2.5 bg-panel border-t border-border-dim flex justify-between items-center shrink-0">
                <div className="flex items-center gap-4">
                    <span className="text-[9px] font-mono font-bold text-[#445577] uppercase tracking-tighter">Events: {filtered.length}</span>
                    <div className="w-1 h-1 rounded-full bg-[#445577]" />
                    <span className="text-[9px] font-mono font-bold text-[#445577] uppercase tracking-tighter">Encryption: AES_256</span>
                </div>
                <div className="flex items-center gap-2">
                    <div className="w-1.5 h-1.5 rounded-full bg-green-prime" />
                    <span className="text-[9px] font-mono font-bold text-green-prime/70 uppercase">Sync_Secure</span>
                </div>
            </div>
        </div>
    )
}
