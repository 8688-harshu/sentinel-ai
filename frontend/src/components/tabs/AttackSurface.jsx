import React, { useMemo } from 'react'
import { motion } from 'framer-motion'
import EmptyState from '../shared/EmptyState'

export default function AttackSurface({ data }) {
    const assets = useMemo(() => {
        const uniqueIps = Array.from(new Set(data.alerts.map(a => a.source_ip))).filter(Boolean)
        return uniqueIps.map(ip => {
            const alert = data.alerts.find(a => a.source_ip === ip)
            return {
                ip,
                name: alert.source_name || 'Generic Asset',
                system_id: alert.system_id || 'My_PC',
                status: alert.severity > 7 ? 'COMPROMISED' : 'MONITORED',
                risk: alert.severity * 10,
                lastSeen: new Date(alert.timestamp).toLocaleTimeString()
            }
        })
    }, [data.alerts])

    return (
        <div className="h-full p-6 flex flex-col gap-6 overflow-hidden">
            {/* Summary Header */}
            <div className="grid grid-cols-4 gap-4">
                {[
                    { label: 'Total Assets', value: assets.length, color: '#00fff0' },
                    { label: 'High Risk', value: assets.filter(a => a.risk > 70).length, color: '#ff0033' },
                    { label: 'Monitored Ports', value: 124, color: '#39ff14' },
                    { label: 'Last Scan', value: '11m ago', color: '#8b5cf6' }
                ].map(s => (
                    <div key={s.label} className="bg-[#0a1220] border border-[#1c2f4a] p-4 rounded flex flex-col gap-1">
                        <span className="text-[10px] uppercase font-bold text-[#445577] ibm-mono">{s.label}</span>
                        <span className="text-2xl font-bold orbitron" style={{ color: s.color }}>{s.value}</span>
                    </div>
                ))}
            </div>

            <div className="flex-1 flex gap-6 min-h-0">
                {/* Table Area */}
                <div className="flex-[3] bg-[#0a1220] border border-[#1c2f4a] rounded-md flex flex-col overflow-hidden">
                    <div className="p-4 border-b border-white/5 flex items-center justify-between">
                        <h2 className="text-sm font-bold orbitron text-white">ASSET INVENTORY</h2>
                        <div className="flex items-center gap-2">
                            <input type="text" placeholder="Filter assets..." className="bg-black/40 border border-[#1c2f4a] rounded px-3 py-1 text-[11px] ibm-mono text-white outline-none w-48" />
                            <button
                                onClick={() => data.refresh()}
                                className="bg-[#00fff0]/10 border border-[#00fff0]/30 text-[#00fff0] px-3 py-1 rounded text-[10px] font-bold uppercase transition-all hover:bg-[#00fff0] hover:text-black active:scale-95"
                            >
                                RESYNC
                            </button>
                        </div>
                    </div>

                    <div className="flex-1 overflow-y-auto custom-scrollbar">
                        {assets.length > 0 ? (
                            <table className="w-full text-left border-collapse">
                                <thead className="sticky top-0 bg-[#0a1220] z-10">
                                    <tr className="border-b border-white/5">
                                        <th className="p-4 text-[10px] font-bold text-[#445577] uppercase ibm-mono">Asset Node</th>
                                        <th className="p-4 text-[10px] font-bold text-[#445577] uppercase ibm-mono">IP Address</th>
                                        <th className="p-4 text-[10px] font-bold text-[#445577] uppercase ibm-mono">Status</th>
                                        <th className="p-4 text-[10px] font-bold text-[#445577] uppercase ibm-mono">Risk Score</th>
                                        <th className="p-4 text-[10px] font-bold text-[#445577] uppercase ibm-mono">Sync Delta</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {assets.map((asset, i) => (
                                        <motion.tr
                                            key={asset.ip}
                                            initial={{ opacity: 0, x: -10 }}
                                            animate={{ opacity: 1, x: 0 }}
                                            transition={{ delay: i * 0.05 }}
                                            className="border-b border-white/5 hover:bg-white/[0.02] transition-colors"
                                        >
                                            <td className="p-4 flex items-center gap-3">
                                                <div className="w-6 h-6 rounded bg-[#0e1a2e] border border-white/5 flex items-center justify-center text-[10px]">🖥️</div>
                                                <div className="flex flex-col">
                                                    <span className="text-[12px] font-bold text-white uppercase">{asset.name}</span>
                                                    <span className={`text-[8px] font-mono font-bold px-1 rounded w-fit ${asset.system_id === 'Friend_PC' ? 'bg-blue-500/20 text-blue-400 border border-blue-500/30' : 'bg-slate-800 text-slate-500'}`}>
                                                        {asset.system_id}
                                                    </span>
                                                </div>
                                            </td>
                                            <td className="p-4 font-bold ibm-mono text-[#00fff0] text-[12px]">{asset.ip}</td>
                                            <td className="p-4">
                                                <span className={`px-2 py-0.5 rounded-sm text-[9px] font-bold ibm-mono border ${asset.status === 'COMPROMISED' ? 'bg-[#ff0033]/10 border-[#ff0033] text-[#ff0033]' : 'bg-[#39ff14]/10 border-[#39ff14] text-[#39ff14]'}`}>
                                                    {asset.status}
                                                </span>
                                            </td>
                                            <td className="p-4">
                                                <div className="w-24 h-1.5 bg-black/40 rounded-full overflow-hidden border border-white/5">
                                                    <div className="h-full rounded-full" style={{ width: `${asset.risk}%`, backgroundColor: asset.risk > 70 ? '#ff0033' : '#ffb300' }} />
                                                </div>
                                            </td>
                                            <td className="p-4 text-[11px] text-[#445577] ibm-mono">{asset.lastSeen}</td>
                                        </motion.tr>
                                    ))}
                                </tbody>
                            </table>
                        ) : (
                            <EmptyState message="Asset Discovery in Progress" subtext="Scanning network ranges 192.168.1.0/24..." />
                        )}
                    </div>
                </div>

                {/* Analytics Area */}
                <div className="flex-[2] flex flex-col gap-6">
                    <div className="flex-1 bg-[#0a1220] border border-[#1c2f4a] rounded-md p-6 flex flex-col items-center">
                        <h2 className="text-[11px] font-black orbitron text-white self-start mb-8 tracking-widest">RISK DISTRIBUTION</h2>
                        <div className="relative w-48 h-48 border-[12px] border-[#0e1a2e] rounded-full flex flex-col items-center justify-center">
                            <div className="absolute inset-[-12px] border-[12px] border-t-[#ff0033] border-r-[#ff4500] border-b-[#ffb300] border-l-[#39ff14] rounded-full opacity-40 rotate-[45deg]" />
                            <span className="text-3xl font-black orbitron text-white">44.8</span>
                            <span className="text-[9px] font-bold text-[#445577] ibm-mono">AGGREGATE SCORE</span>
                        </div>
                        <div className="w-full mt-12 grid grid-cols-2 gap-4">
                            <div className="flex items-center gap-2">
                                <div className="w-2 h-2 rounded-full bg-[#ff0033]" />
                                <span className="text-[10px] text-[#8899bb] font-bold ibm-sans uppercase">Critical Nodes (2%)</span>
                            </div>
                            <div className="flex items-center gap-2">
                                <div className="w-2 h-2 rounded-full bg-[#ff4500]" />
                                <span className="text-[10px] text-[#8899bb] font-bold ibm-sans uppercase">High Warning (15%)</span>
                            </div>
                        </div>
                    </div>

                    <div className="h-[40%] bg-[#0a1220] border border-[#1c2f4a] rounded-md p-4">
                        <h2 className="text-[11px] font-black orbitron text-white mb-4 tracking-widest">OPEN VULNERABILITY VECTORS</h2>
                        <div className="space-y-3">
                            {[
                                { label: 'Unpatched CVE-2024-X', count: 4, color: '#ff0033' },
                                { label: 'Expiring SSL Certs', count: 2, color: '#ffb300' },
                                { label: 'Weak SSH Configs', count: 8, color: '#ff4500' }
                            ].map(v => (
                                <div key={v.label} className="bg-black/20 p-2 border border-white/5 rounded flex items-center justify-between">
                                    <span className="text-[10px] font-bold text-white tracking-tighter uppercase">{v.label}</span>
                                    <span className="text-[10px] ibm-mono font-black" style={{ color: v.color }}>{v.count} NODES</span>
                                </div>
                            ))}
                        </div>
                    </div>
                </div>
            </div>
        </div>
    )
}
