import React, { useState, useEffect, useMemo } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import {
    ShieldCheck,
    Bell,
    Menu,
    Zap,
    Globe,
    Cpu,
    Activity,
    Clock,
    Check,
    X,
    ShieldAlert,
    Terminal,
    Database
} from 'lucide-react'

export default function TopHeader({
    connected,
    cloudSyncStatus,
    alerts = [],
    playbookApprovals = [],
    updateAlert,
    approveExecution,
    refresh
}) {
    const [time, setTime] = useState(new Date().toLocaleTimeString())
    const [showNotifications, setShowNotifications] = useState(false)
    const [processingId, setProcessingId] = useState(null)

    const latestAlert = alerts[0]

    const pendingAlerts = useMemo(() =>
        alerts.filter(a => a.status === 'AWAITING_APPROVAL'),
        [alerts])

    const totalNotifications = pendingAlerts.length + playbookApprovals.length

    useEffect(() => {
        const timer = setInterval(() => setTime(new Date().toLocaleTimeString()), 1000)
        return () => clearInterval(timer)
    }, [])

    const handleClearBuffer = async () => {
        if (!window.confirm("CONFIRM_TOTAL_PURGE_OF_SECURITY_BUFFER?")) return
        const BASE = `${window.location.protocol}//${window.location.hostname}:8000`
        try {
            await fetch(`${BASE}/api/alerts`, { method: 'DELETE' })
            if (refresh) await refresh()
        } catch (err) {
            console.error("Purge failed:", err)
        }
    }

    const onApproveAlert = async (id) => {
        setProcessingId(id)
        await updateAlert(id, { status: 'RESOLVED', reasoning: 'Analyst approved via Notification Center.' })
        setProcessingId(null)
    }

    const onRejectAlert = async (id) => {
        setProcessingId(id)
        await updateAlert(id, { status: 'RESOLVED', reasoning: 'Analyst dismissed via Notification Center.' })
        setProcessingId(null)
    }

    const onApprovePlaybook = async (id) => {
        setProcessingId(id)
        await approveExecution(id, true)
        setProcessingId(null)
    }

    const onRejectPlaybook = async (id) => {
        setProcessingId(id)
        await approveExecution(id, false)
        setProcessingId(null)
    }

    return (
        <header className="h-16 flex items-center justify-between px-8 bg-panel/80 border-b border-border-base relative z-[1000] backdrop-blur-xl shrink-0">
            {/* Left: Mission Branding */}
            <div className="flex items-center gap-10">
                <div className="flex items-center gap-4 group cursor-pointer relative">
                    <div className="relative">
                        <div className="absolute inset-0 bg-cyan-prime/20 blur-xl rounded-full scale-150 animate-pulse" />
                        <ShieldCheck className="text-cyan-prime relative z-10 group-hover:rotate-[360deg] transition-all duration-700" size={28} />
                    </div>
                    <div className="flex flex-col relative z-10">
                        <h1 className="font-display text-xl font-black tracking-[0.2em] text-white leading-none uppercase text-gradient-cyan">
                            SENTINEL<span className="text-cyan-prime">.AI</span>
                        </h1>
                        <div className="flex items-center gap-2 mt-1">
                            <span className="text-[9px] font-mono font-black text-cyan-prime/60 tracking-widest uppercase bg-cyan-prime/5 px-1.5 py-0.5 rounded">
                                NODE_V:3.4.0L
                            </span>
                            <div className="w-1 h-1 rounded-full bg-cyan-prime/30" />
                            <span className="text-[9px] font-mono font-bold text-text-dim uppercase tracking-tighter">SURVEILLANCE_HUB</span>
                        </div>
                    </div>
                </div>

                <div className="h-10 w-px bg-border-dim hidden lg:block" />

                <div className="hidden lg:flex items-center gap-6">
                    <div className="flex flex-col gap-0.5">
                        <span className="text-[8px] font-mono font-black text-text-dim uppercase tracking-widest">Global_Sync</span>
                        <div className={`flex items-center gap-2 px-3 py-1 rounded bg-panel-bright border ${cloudSyncStatus === 'buffering' ? 'border-orange-500/50' : 'border-border-base'}`}>
                            {cloudSyncStatus === 'buffering' ? (
                                <>
                                    <Database size={12} className="text-orange-500 animate-pulse" />
                                    <span className="text-[10px] font-display font-black text-orange-400 tracking-widest animate-pulse">SYNC_PENDING</span>
                                </>
                            ) : (
                                <>
                                    <Globe size={12} className="text-blue-prime animate-flicker" />
                                    <span className="text-[10px] font-display font-black text-white tracking-widest">SECURE_TUNNEL</span>
                                </>
                            )}
                        </div>
                    </div>
                </div>
            </div>

            {/* Center: Mission Critical Ticker */}
            <div className="hidden xl:flex flex-1 items-center justify-center px-12">
                <div className="w-full max-w-3xl h-10 px-6 rounded-sm bg-black/40 border-x border-border-base flex items-center gap-6 overflow-hidden relative group/ticker">
                    <div className="absolute inset-0 bg-gradient-to-r from-transparent via-cyan-prime/5 to-transparent -translate-x-full group-hover/ticker:translate-x-full transition-transform duration-1000" />

                    <div className="flex items-center gap-3 shrink-0 border-r border-border-dim pr-6">
                        <div className={`w-1.5 h-1.5 rounded-full ${connected ? 'bg-green-prime shadow-[0_0_10px_var(--color-green-prime)]' : 'bg-red-prime animate-ping'}`} />
                        <span className="text-[10px] font-mono font-black text-white uppercase tracking-widest">LIVE_SURVEILLANCE:</span>
                    </div>

                    <div className="flex-1 overflow-hidden relative h-full flex items-center">
                        <div className="font-mono text-[11px] font-bold tracking-tight w-full">
                            {latestAlert && latestAlert.severity >= 8 ? (
                                <span className="text-red-prime animate-pulse flex items-center gap-3">
                                    <Zap size={12} /> CRITICAL_BREACH_DETECTED // SIG: {latestAlert.event_type.toUpperCase()} // SRC: {latestAlert.source_ip}
                                </span>
                            ) : (
                                <span className="text-green-prime/80 flex items-center gap-3 uppercase">
                                    <Activity size={12} className="text-green-prime animate-pulse" /> Node_Nominal // Enforcing_Security_Policy // No_Violations_Detected
                                </span>
                            )}
                        </div>
                    </div>
                </div>
            </div>

            {/* Right: Telemetry & Tactical Actions */}
            <div className="flex items-center gap-8">
                <div className="flex items-center gap-4 text-right">
                    <div className="flex flex-col justify-center gap-0.5">
                        <span className="text-[9px] font-mono font-black text-text-dim uppercase tracking-widest">Mission_Time</span>
                        <span className="font-display text-lg font-black text-white leading-none tracking-tight text-gradient-cyan">
                            {time}
                        </span>
                    </div>
                    <Clock size={20} className="text-cyan-prime/40" />
                </div>

                <div className="h-10 w-px bg-border-dim hidden md:block" />

                <div className="flex items-center gap-4">
                    <button
                        onClick={() => setShowNotifications(!showNotifications)}
                        className={`p-2.5 rounded bg-panel-bright border transition-all relative group ${showNotifications ? 'border-cyan-prime text-white' : 'border-border-base text-text-dim hover:text-white hover:border-cyan-prime'}`}
                    >
                        <Bell size={20} />
                        {totalNotifications > 0 && (
                            <div className="absolute -top-1 -right-1 min-w-[18px] h-[18px] px-1 bg-red-prime rounded-full flex items-center justify-center shadow-[0_0_10px_rgba(255,0,51,0.5)] border border-white/20 scale-90">
                                <span className="text-[10px] font-black text-white">{totalNotifications}</span>
                            </div>
                        )}
                        {alerts.length > 0 && totalNotifications === 0 && (
                            <div className="absolute top-2 right-2 w-2 h-2 bg-cyan-prime rounded-full shadow-[0_0_8px_var(--color-cyan-prime)]" />
                        )}
                    </button>

                    {/* Notification Dropdown */}
                    <AnimatePresence>
                        {showNotifications && (
                            <motion.div
                                initial={{ opacity: 0, y: 10, scale: 0.95 }}
                                animate={{ opacity: 1, y: 0, scale: 1 }}
                                exit={{ opacity: 0, scale: 0.95 }}
                                className="absolute right-0 top-14 w-80 bg-bg-deep border border-border-base shadow-2xl rounded-sm overflow-hidden z-[10001] backdrop-blur-xl"
                            >
                                <div className="p-3 border-b border-border-dim bg-panel-bright flex justify-between items-center">
                                    <span className="text-[10px] font-display font-black text-white uppercase tracking-widest">Action_Required</span>
                                    <span className="text-[9px] font-mono text-cyan-prime font-bold">{totalNotifications} PENDING</span>
                                </div>
                                <div className="max-h-96 overflow-y-auto custom-scrollbar">
                                    {/* Playbook Approvals */}
                                    {playbookApprovals.map(pb => (
                                        <div key={pb.execution_id} className="p-4 border-b border-white/5 bg-cyan-prime/5 hover:bg-cyan-prime/10 transition-colors">
                                            <div className="flex items-center justify-between mb-2">
                                                <span className="text-cyan-prime font-mono text-[9px] font-black tracking-tighter uppercase flex items-center gap-1">
                                                    <Cpu size={10} /> Playbook_Governance
                                                </span>
                                                <span className="text-[8px] text-[#445577] font-mono">ID: {pb.execution_id.slice(0, 8)}</span>
                                            </div>
                                            <p className="text-[11px] text-white font-bold leading-tight uppercase tracking-tight mb-1">{pb.playbook}</p>
                                            <p className="text-[10px] text-text-dim italic mb-3">Step: {pb.step}</p>

                                            <div className="grid grid-cols-2 gap-2">
                                                <button
                                                    disabled={processingId === pb.execution_id}
                                                    onClick={() => onApprovePlaybook(pb.execution_id)}
                                                    className="py-1.5 rounded bg-green-prime/10 border border-green-prime/30 text-green-prime text-[9px] font-black uppercase hover:bg-green-prime/20 transition-all flex items-center justify-center gap-1"
                                                >
                                                    <Check size={10} /> Approve
                                                </button>
                                                <button
                                                    disabled={processingId === pb.execution_id}
                                                    onClick={() => onRejectPlaybook(pb.execution_id)}
                                                    className="py-1.5 rounded bg-red-prime/10 border border-red-prime/30 text-red-prime text-[9px] font-black uppercase hover:bg-red-prime/20 transition-all flex items-center justify-center gap-1"
                                                >
                                                    <X size={10} /> Terminate
                                                </button>
                                            </div>
                                        </div>
                                    ))}

                                    {/* Alert Approvals */}
                                    {pendingAlerts.map(alert => (
                                        <div key={alert.id} className="p-4 border-b border-white/5 bg-yellow-400/5 hover:bg-yellow-400/10 transition-colors">
                                            <div className="flex items-center justify-between mb-2">
                                                <span className="text-yellow-400 font-mono text-[9px] font-black tracking-tighter uppercase flex items-center gap-1">
                                                    <ShieldAlert size={10} /> Alert_Authorization
                                                </span>
                                                <span className="text-[8px] text-[#445577] font-mono">{new Date(alert.timestamp).toLocaleTimeString()}</span>
                                            </div>
                                            <p className="text-[11px] text-white font-bold leading-tight uppercase tracking-tight mb-1">{alert.event_type.replace(/_/g, ' ')}</p>
                                            <p className="text-[10px] text-text-dim italic mb-3 flex items-center gap-1">
                                                <Terminal size={10} /> {alert.source_ip}
                                            </p>

                                            <div className="grid grid-cols-2 gap-2">
                                                <button
                                                    disabled={processingId === alert.id}
                                                    onClick={() => onApproveAlert(alert.id)}
                                                    className="py-1.5 rounded bg-green-prime/10 border border-green-prime/30 text-green-prime text-[9px] font-black uppercase hover:bg-green-prime/20 transition-all flex items-center justify-center gap-1"
                                                >
                                                    <Check size={10} /> Authorize
                                                </button>
                                                <button
                                                    disabled={processingId === alert.id}
                                                    onClick={() => onRejectAlert(alert.id)}
                                                    className="py-1.5 rounded bg-red-prime/10 border border-red-prime/30 text-red-prime text-[9px] font-black uppercase hover:bg-red-prime/20 transition-all flex items-center justify-center gap-1"
                                                >
                                                    <X size={10} /> Dismiss
                                                </button>
                                            </div>
                                        </div>
                                    ))}

                                    {totalNotifications === 0 && (
                                        <div className="p-12 flex flex-col items-center justify-center opacity-30 gap-3">
                                            <ShieldCheck size={32} className="text-cyan-prime" />
                                            <span className="text-[10px] font-display font-black uppercase tracking-[0.2em]">No_Pending_Actions</span>
                                        </div>
                                    )}
                                </div>
                                <div className="p-2 bg-black/40 text-center">
                                    <button
                                        onClick={handleClearBuffer}
                                        className="text-[9px] font-mono text-cyan-prime font-black uppercase tracking-widest hover:text-white transition-colors"
                                    >
                                        Clear_Internal_Buffer
                                    </button>
                                </div>
                            </motion.div>
                        )}
                    </AnimatePresence>

                    <button
                        onClick={async () => {
                            const BASE = `${window.location.protocol}//${window.location.hostname}:8000`
                            try {
                                await fetch(`${BASE}/api/system/scan`, { method: 'POST' })
                                alert("Autonom_AI: System Scan Initiated across all nodes.")
                            } catch (err) {
                                console.error("Scan trigger failed:", err)
                            }
                        }}
                        className="tactical-btn border-cyan-prime/40 hover:border-cyan-prime flex items-center gap-3 py-2.5 px-6"
                    >
                        <Cpu size={16} fill="currentColor" />
                        <span>Autonom_AI</span>
                    </button>

                    <div className="bg-cyan-prime/10 border border-cyan-prime/20 rounded-sm px-4 h-10 flex items-center gap-3">
                        <div className="w-6 h-6 rounded-full border border-cyan-prime/40 flex items-center justify-center text-[10px] font-black text-cyan-prime">
                            Σ
                        </div>
                        <div className="flex flex-col">
                            <span className="text-[9px] font-black text-white leading-none">ANALYST_SIGMA</span>
                            <span className="text-[7px] font-bold text-cyan-prime/60 tracking-widest">SEC_L5</span>
                        </div>
                    </div>

                    <button className="lg:hidden p-2 text-white">
                        <Menu size={28} />
                    </button>
                </div>
            </div>
        </header>
    )
}
