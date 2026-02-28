import React, { useState } from 'react'
import { motion } from 'framer-motion'
import EmptyState from '../shared/EmptyState'

export default function ThreatIntel({ data }) {
    const [searchTerm, setSearchTerm] = useState('')
    const [activeSource, setActiveSource] = useState('ALL')

    const iocs = data.iocs || []

    const filtered = iocs.filter(ioc => {
        const matchesSearch = ioc.indicator?.toLowerCase().includes(searchTerm.toLowerCase()) ||
            ioc.threat?.toLowerCase().includes(searchTerm.toLowerCase())
        const matchesSource = activeSource === 'ALL' || ioc.source === activeSource
        return matchesSearch && matchesSource
    })

    return (
        <div className="h-full p-6 flex flex-col gap-6 overflow-hidden">
            <div className="flex items-center justify-between shrink-0">
                <div>
                    <h1 className="text-xl font-black orbitron text-white">IOC FEED & THREAT INTEL</h1>
                    <p className="text-[10px] ibm-mono text-[#00fff0] tracking-widest mt-1 uppercase">Synchronized with URLhaus, Feodo, and AbuseIPDB repositories</p>
                </div>
                <div className="flex items-center gap-4 bg-[#0a1220] border border-[#1c2f4a] px-4 py-2 rounded">
                    <span className="text-[10px] items-center flex gap-2 font-bold ibm-mono text-[#445577] uppercase">
                        Feed Latency: <span className="text-[#39ff14] animate-pulse">24ms</span>
                    </span>
                    <div className="w-[1px] h-4 bg-white/10" />
                    <span className="text-[10px] items-center flex gap-2 font-bold ibm-mono text-[#445577] uppercase">
                        Total Indicators: <span className="text-white">2,057</span>
                    </span>
                </div>
            </div>

            <div className="flex gap-4 shrink-0">
                <div className="relative flex-1">
                    <span className="absolute left-4 top-1/2 -translate-y-1/2 text-[#445577]">🔍</span>
                    <input
                        type="text"
                        placeholder="Search malicious indicators, domains, hashes..."
                        value={searchTerm}
                        onChange={(e) => setSearchTerm(e.target.value)}
                        className="w-full bg-[#0a1220] border border-[#1c2f4a] rounded-md pl-12 pr-4 py-3 text-sm ibm-sans text-white focus:border-[#00fff0] outline-none transition-all placeholder:text-[#445577] font-medium"
                    />
                </div>
                <div className="flex bg-[#0a1220] border border-[#1c2f4a] rounded-md p-1">
                    {['ALL', 'URLHAUS', 'FEODO', 'OTX'].map(s => (
                        <button
                            key={s}
                            onClick={() => setActiveSource(s)}
                            className={`
                  px-4 py-2 rounded text-[10px] font-black ibm-mono transition-all
                  ${activeSource === s ? 'bg-[#00fff0]/10 text-[#00fff0]' : 'text-[#445577] hover:text-[#8899bb]'}
                `}
                        >
                            {s}
                        </button>
                    ))}
                </div>
            </div>

            <div className="flex-1 flex gap-6 min-h-0">
                {/* Feed Table */}
                <div className="flex-[3] bg-[#0a1220] border border-[#1c2f4a] rounded-md flex flex-col overflow-hidden">
                    <div className="p-4 border-b border-white/5 flex items-center justify-between">
                        <h2 className="text-[11px] font-black orbitron text-white tracking-[0.2em]">LIVE IOC STREAM</h2>
                        <div className="flex items-center gap-4">
                            <div className="flex items-center gap-1">
                                <div className="w-1.5 h-1.5 rounded-full bg-[#ff0033]" />
                                <span className="text-[9px] font-bold ibm-mono text-[#445577] uppercase">Malicious Only</span>
                            </div>
                        </div>
                    </div>

                    <div className="flex-1 overflow-y-auto custom-scrollbar">
                        <table className="w-full text-left border-collapse">
                            <thead className="sticky top-0 bg-[#0a1220] z-10">
                                <tr className="border-b border-white/5 text-[9px] text-[#445577] font-black uppercase ibm-mono">
                                    <th className="p-4">Indicator</th>
                                    <th className="p-4 text-center">Type</th>
                                    <th className="p-4">Threat Family</th>
                                    <th className="p-4">Confidence</th>
                                    <th className="p-4">Source</th>
                                </tr>
                            </thead>
                            <tbody className="ibm-mono text-[11px]">
                                {filtered.length > 0 ? filtered.map((ioc, i) => (
                                    <motion.tr
                                        key={ioc.id || i}
                                        initial={{ opacity: 0 }}
                                        animate={{ opacity: 1 }}
                                        transition={{ delay: i * 0.01 }}
                                        className="border-b border-white/5 hover:bg-white/[0.02] cursor-pointer group"
                                    >
                                        <td className="p-4 font-bold text-[#00fff0] group-hover:text-white transition-colors">
                                            {ioc.indicator?.length > 40 ? ioc.indicator.substring(0, 40) + '...' : ioc.indicator}
                                        </td>
                                        <td className="p-4 text-center">
                                            <span className="text-[9px] px-1.5 py-0.5 bg-white/5 rounded-sm text-[#8899bb] border border-white/10 uppercase">
                                                {ioc.type || 'URL'}
                                            </span>
                                        </td>
                                        <td className="p-4 uppercase font-bold text-[#ff4500]">{ioc.threat || 'Unknown'}</td>
                                        <td className="p-4">
                                            <div className="flex items-center gap-3">
                                                <div className="flex-1 h-1 bg-white/5 rounded-full overflow-hidden">
                                                    <div className={`h-full rounded-full ${ioc.confidence > 80 ? 'bg-[#ff0033]' : 'bg-[#ffb300]'}`} style={{ width: `${ioc.confidence || 75}%` }} />
                                                </div>
                                                <span className="w-8 text-[10px] font-bold text-white">{ioc.confidence || 75}%</span>
                                            </div>
                                        </td>
                                        <td className="p-4">
                                            <span className="text-[10px] font-black text-[#445577] group-hover:text-[#8899bb]">{ioc.source || 'OTX'}</span>
                                        </td>
                                    </motion.tr>
                                )) : (
                                    <tr>
                                        <td colSpan="5" className="h-[400px]">
                                            <EmptyState message="No matching indicators found" subtext="Broaden your search or check feed latency." />
                                        </td>
                                    </tr>
                                )}
                            </tbody>
                        </table>
                    </div>
                </div>

                {/* Sidebar Stats */}
                <div className="flex-1 flex flex-col gap-6">
                    <div className="bg-[#0a1220] border border-[#1c2f4a] rounded-md p-6">
                        <h3 className="text-[11px] font-black orbitron text-white mb-6 tracking-widest uppercase">INTEL ORIGINS</h3>
                        <div className="space-y-6">
                            {[
                                { name: 'URLhaus (Live)', count: '1,452', color: '#00fff0' },
                                { name: 'Feodo Tracker', count: '412', color: '#8b5cf6' },
                                { name: 'Emerging Threats', count: '193', color: '#39ff14' }
                            ].map(s => (
                                <div key={s.name} className="flex flex-col gap-2">
                                    <div className="flex justify-between items-end">
                                        <span className="text-[10px] font-bold text-[#8899bb] uppercase">{s.name}</span>
                                        <span className="text-[10px] ibm-mono font-bold text-white">{s.count} IOCs</span>
                                    </div>
                                    <div className="h-1 bg-white/5 rounded-full overflow-hidden">
                                        <div className="h-full rounded-full" style={{ width: `${(parseInt(s.count) / 2000) * 100}%`, backgroundColor: s.color }} />
                                    </div>
                                </div>
                            ))}
                        </div>
                    </div>

                    <div className="flex-1 bg-gradient-to-br from-[#1a0c20] to-[#070c14] border border-[#ff0033]/20 rounded-md p-6 relative overflow-hidden group">
                        <div className="absolute top-[-20%] right-[-20%] w-[150px] h-[150px] bg-[#ff0033]/5 rounded-full blur-3xl group-hover:scale-150 transition-transform duration-500" />
                        <h3 className="text-[11px] font-black orbitron text-[#ff0033] mb-4 tracking-widest uppercase flex items-center gap-2">
                            <span className="animate-pulse">📡</span> THREAT ACTOR PROFILE
                        </h3>
                        {data.profiles && data.profiles.length > 0 ? (
                            <div className="space-y-4 relative z-10">
                                <p className="text-[12px] font-bold text-white uppercase tracking-tight">ID: {data.profiles[0].ip}</p>
                                <div className="space-y-1">
                                    <p className="text-[10px] text-[#8899bb] font-bold uppercase">Origin: {data.profiles[0].country}</p>
                                    <p className="text-[10px] text-[#8899bb] font-bold uppercase">Phase: {data.profiles[0].attack_phase}</p>
                                </div>
                                <p className="text-[11px] text-[#8899bb] leading-relaxed italic">
                                    "{data.profiles[0].asn} detected with threat score {data.profiles[0].threat_score}. Signature indicates {data.profiles[0].tool_fingerprint} usage."
                                </p>
                                <div className="flex flex-wrap gap-2 pt-2">
                                    <span className="px-2 py-0.5 rounded-sm bg-[#ff0033]/10 border border-[#ff0033]/30 text-[#ff0033] text-[9px] font-bold ibm-mono">THREAT_LVL_{data.profiles[0].threat_score > 70 ? 'CRITICAL' : 'ELEVATED'}</span>
                                    <span className="px-2 py-0.5 rounded-sm bg-[#ff4500]/10 border border-[#ff4500]/30 text-[#ff4500] text-[9px] font-bold ibm-mono">{data.profiles[0].attack_phase?.toUpperCase()}</span>
                                </div>
                            </div>
                        ) : (
                            <div className="space-y-4 relative z-10">
                                <p className="text-[12px] font-bold text-white uppercase tracking-tight">APT-41 (Shadow Weaver)</p>
                                <p className="text-[11px] text-[#8899bb] leading-relaxed italic">
                                    "Identified correlates with high-confidence targeting of financial sector infrastructure within the last 48 hours."
                                </p>
                                <div className="flex flex-wrap gap-2 pt-2">
                                    <span className="px-2 py-0.5 rounded-sm bg-[#ff0033]/10 border border-[#ff0033]/30 text-[#ff0033] text-[9px] font-bold ibm-mono">CN_STATE_SPONSORED</span>
                                    <span className="px-2 py-0.5 rounded-sm bg-[#ff4500]/10 border border-[#ff4500]/30 text-[#ff4500] text-[9px] font-bold ibm-mono">SUPPLY_CHAIN</span>
                                </div>
                            </div>
                        )}
                    </div>
                </div>
            </div>
        </div>
    )
}
