import React, { useMemo } from 'react'
import { motion } from 'framer-motion'
import { Server, Shield, AlertTriangle, Clock, Wifi, WifiOff, Activity } from 'lucide-react'

// ─── Helpers ────────────────────────────────────────────────────────────────
const riskColor = (score) => {
    if (score >= 8) return { text: 'text-red-400', bg: 'bg-red-500/10', border: 'border-red-500/40', bar: '#ef4444', label: 'CRITICAL' }
    if (score >= 6) return { text: 'text-orange-400', bg: 'bg-orange-500/10', border: 'border-orange-500/30', bar: '#f97316', label: 'HIGH' }
    if (score >= 4) return { text: 'text-yellow-400', bg: 'bg-yellow-500/10', border: 'border-yellow-500/30', bar: '#eab308', label: 'MEDIUM' }
    return { text: 'text-green-400', bg: 'bg-green-500/10', border: 'border-green-500/30', bar: '#4ade80', label: 'LOW' }
}

// ─── Derive asset list from live alerts ──────────────────────────────────────
function deriveAssets(allAlerts, sessionAlerts = []) {
    const map = {}

    // Count alerts strictly occurring in the current UI session
    const sessionCounts = {}
    for (const a of sessionAlerts) {
        const node = a.system_id || 'Unknown'
        sessionCounts[node] = (sessionCounts[node] || 0) + 1
    }

    for (const a of allAlerts) {
        const node = a.system_id || 'Unknown'
        if (!map[node]) {
            map[node] = {
                name: node,
                ips: new Set(),
                maxSeverity: 0,
                alertCount: sessionCounts[node] || 0,
                lastSeen: null,
                eventTypes: new Set(),
                status: 'ONLINE',
            }
        }
        const asset = map[node]
        if (a.source_ip && !['127.0.0.1', '0.0.0.0', 'unknown', 'Friend_Email'].includes(a.source_ip)) {
            // Ensure we don't accidentally treat email addresses or sentences as IPs
            if (!a.source_ip.includes('@') && !a.source_ip.includes(' ') && !a.source_ip.includes('<')) {
                asset.ips.add(a.source_ip)
            }
        }
        if (a.severity > asset.maxSeverity) asset.maxSeverity = a.severity

        let t = a.timestamp;
        if (t && !t.endsWith('Z') && !t.includes('+')) t += 'Z';
        const ts = new Date(t).getTime();

        if (!asset.lastSeen || ts > asset.lastSeen) asset.lastSeen = ts
        if (a.event_type) asset.eventTypes.add(a.event_type)
    }

    return Object.values(map).map(a => ({
        ...a,
        ips: [...a.ips].slice(0, 3),   // top 3 IPs
        eventTypes: [...a.eventTypes].slice(0, 2),
        riskScore: a.maxSeverity,
    })).sort((a, b) => b.riskScore - a.riskScore)
}

// ─── Stat Card ───────────────────────────────────────────────────────────────
function StatCard({ icon: Icon, label, value, color = 'text-cyan-400', glow }) {
    return (
        <div className={`flex items-center gap-3 px-4 py-3 rounded-xl border border-white/[0.07] bg-white/[0.02] backdrop-blur`}
            style={{ boxShadow: glow ? `0 0 20px ${glow}18` : undefined }}>
            <div className={`p-2 rounded-lg bg-white/[0.04] border border-white/[0.06]`}>
                <Icon size={14} className={color} />
            </div>
            <div>
                <div className={`text-lg font-black font-mono ${color}`}>{value}</div>
                <div className="text-[9px] font-bold text-slate-500 uppercase tracking-widest">{label}</div>
            </div>
        </div>
    )
}

// ─── Risk Bar ─────────────────────────────────────────────────────────────────
function RiskBar({ score }) {
    const c = riskColor(score)
    return (
        <div className="flex items-center gap-2">
            <div className="flex-1 h-1.5 bg-white/[0.06] rounded-full overflow-hidden">
                <motion.div
                    initial={{ width: 0 }}
                    animate={{ width: `${(score / 10) * 100}%` }}
                    transition={{ duration: 0.8, ease: 'easeOut' }}
                    className="h-full rounded-full"
                    style={{ backgroundColor: c.bar, boxShadow: `0 0 6px ${c.bar}80` }}
                />
            </div>
            <span className={`text-[10px] font-black font-mono w-6 ${c.text}`}>{score}</span>
        </div>
    )
}

// ─── Main Component ───────────────────────────────────────────────────────────
export default function AssetInventory({ allAlerts = [], sessionAlerts = [] }) {
    const assets = useMemo(() => deriveAssets(allAlerts, sessionAlerts), [allAlerts, sessionAlerts])

    const totalAssets = assets.length
    const highRisk = assets.filter(a => a.riskScore >= 7).length
    const lastScan = allAlerts.length > 0
        ? new Date(Math.max(...allAlerts.map(a => {
            let t = a.timestamp;
            if (t && !t.endsWith('Z') && !t.includes('+')) t += 'Z';
            return new Date(t).getTime();
        }))).toLocaleTimeString([], { hour12: false })
        : '--:--:--'

    return (
        <div className="flex flex-col gap-3 h-full">
            {/* ── Stats Header ── */}
            <div className="grid grid-cols-3 gap-3 shrink-0">
                <StatCard icon={Server} label="Total Assets" value={totalAssets} color="text-cyan-400" glow="#00faff" />
                <StatCard icon={AlertTriangle} label="High Risk" value={highRisk} color="text-red-400" glow="#ef4444" />
                <StatCard icon={Clock} label="Last Scan" value={lastScan} color="text-slate-400" />
            </div>

            {/* ── Table ── */}
            <div className="flex-1 min-h-0 rounded-xl border border-white/[0.07] bg-black/20 overflow-hidden flex flex-col">
                {/* Table Header */}
                <div className="grid grid-cols-[2fr_2.5fr_1.2fr_2fr_1.5fr] gap-2 px-4 py-2.5 border-b border-white/[0.06] bg-white/[0.02]">
                    {['Asset / Node', 'IP Address(es)', 'Status', 'Risk Score', 'Alerts'].map(h => (
                        <span key={h} className="text-[9px] font-black uppercase tracking-widest text-slate-500">{h}</span>
                    ))}
                </div>

                {/* Table Body */}
                <div className="flex-1 overflow-y-auto custom-scrollbar">
                    {assets.length === 0 ? (
                        <div className="flex flex-col items-center justify-center h-full gap-3 opacity-20">
                            <Server size={28} className="text-slate-500" />
                            <span className="text-[10px] font-mono uppercase tracking-widest text-slate-500">No assets detected yet</span>
                        </div>
                    ) : assets.map((asset, i) => {
                        const c = riskColor(asset.riskScore)
                        const isOnline = asset.lastSeen && (Date.now() - asset.lastSeen) < 24 * 60 * 60 * 1000

                        return (
                            <motion.div
                                key={asset.name}
                                initial={{ opacity: 0, y: 4 }}
                                animate={{ opacity: 1, y: 0 }}
                                transition={{ delay: i * 0.05 }}
                                className={`grid grid-cols-[2fr_2.5fr_1.2fr_2fr_1.5fr] gap-2 px-4 py-3 border-b border-white/[0.04]
                                    hover:bg-white/[0.03] transition-colors relative group`}
                            >
                                {/* Left accent on hover */}
                                <div className={`absolute left-0 top-2 bottom-2 w-[2px] rounded-r opacity-0 group-hover:opacity-100 transition-opacity`}
                                    style={{ backgroundColor: c.bar }} />

                                {/* Asset Name */}
                                <div className="flex items-center gap-2">
                                    <div className={`p-1.5 rounded-lg ${c.bg} border ${c.border}`}>
                                        <Server size={11} className={c.text} />
                                    </div>
                                    <div>
                                        <div className="text-[11px] font-black text-white">{asset.name}</div>
                                        {asset.eventTypes[0] && (
                                            <div className="text-[8px] text-slate-600 truncate max-w-[90px]">{asset.eventTypes[0]}</div>
                                        )}
                                    </div>
                                </div>

                                {/* IP Addresses */}
                                <div className="flex flex-col justify-center gap-0.5">
                                    {asset.ips.length > 0 ? asset.ips.map(ip => (
                                        <span key={ip} className="text-[10px] font-mono text-cyan-500/80">{ip}</span>
                                    )) : (
                                        <span className="text-[10px] font-mono text-slate-600">—</span>
                                    )}
                                </div>

                                {/* Status */}
                                <div className="flex items-center gap-1.5">
                                    <div className={`w-1.5 h-1.5 rounded-full ${isOnline ? 'bg-green-400' : 'bg-slate-600'}`}
                                        style={isOnline ? { boxShadow: '0 0 6px #4ade80' } : {}} />
                                    <span className={`text-[9px] font-bold uppercase ${isOnline ? 'text-green-400' : 'text-slate-600'}`}>
                                        {isOnline ? 'ONLINE' : 'IDLE'}
                                    </span>
                                </div>

                                {/* Risk Score */}
                                <div className="flex items-center pr-2">
                                    <div className="w-full">
                                        <div className={`text-[8px] font-black mb-1 ${c.text}`}>{c.label}</div>
                                        <RiskBar score={asset.riskScore} />
                                    </div>
                                </div>

                                {/* Alert Count */}
                                <div className="flex items-center gap-2">
                                    <div className={`px-2 py-1 rounded-lg ${c.bg} border ${c.border}`}>
                                        <span className={`text-[11px] font-black font-mono ${c.text}`}>{asset.alertCount}</span>
                                    </div>
                                    <Activity size={10} className="text-slate-600" />
                                </div>
                            </motion.div>
                        )
                    })}
                </div>
            </div>
        </div>
    )
}
