import React from 'react'
import { motion } from 'framer-motion'
import EmptyState from '../shared/EmptyState'

const TACTICS = [
    'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence',
    'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery',
    'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'
]

export default function KillChain({ data }) {
    const getIntensity = (tactic, i) => {
        // Simulated heat map based on actual alerts
        if (tactic === 'Initial Access' && data.alerts.length > 5) return 'bg-[#ff0033]/60'
        if (tactic === 'Execution' && data.alerts.length > 10) return 'bg-[#ff4500]/40'
        if (tactic === 'Credential Access' && data.alerts.length > 3) return 'bg-[#ffb300]/30'
        return 'bg-white/[0.02]'
    }

    return (
        <div className="h-full p-6 flex flex-col gap-6 overflow-hidden">
            <div className="flex items-center justify-between shrink-0">
                <div>
                    <h1 className="text-xl font-black orbitron text-white">TECHNIQUE CORRELATION MATRIX</h1>
                    <p className="text-[10px] ibm-mono text-[#00fff0] tracking-widest mt-1 uppercase">Attributing detected activities to MITRE ATT&CK tactics</p>
                </div>

                <div className="flex gap-4">
                    <div className="bg-[#0e1a2e] border border-[#1c2f4a] px-4 py-2 rounded flex flex-col items-center">
                        <span className="text-[9px] font-black text-[#445577] ibm-mono uppercase">Techniques Hit</span>
                        <span className="text-xl font-bold orbitron text-white">12</span>
                    </div>
                    <div className="bg-[#0e1a2e] border border-[#1c2f4a] px-4 py-2 rounded flex flex-col items-center">
                        <span className="text-[9px] font-black text-[#445577] ibm-mono uppercase">Campaign Confidence</span>
                        <span className="text-xl font-bold orbitron text-[#39ff14]">94%</span>
                    </div>
                </div>
            </div>

            {/* Campaign Highlights */}
            <div className="flex gap-4 h-32 shrink-0">
                {Array.from(new Set(data.alerts.slice(0, 3).map(a => a.source_ip))).map(ip => {
                    const alert = data.alerts.find(a => a.source_ip === ip)
                    return (
                        <div key={ip} className="flex-1 bg-[#0a1220] border-l-4 border-l-[#ff0033] border border-[#1c2f4a] p-3 rounded flex flex-col justify-between">
                            <div className="flex justify-between items-start">
                                <span className="text-[10px] font-black text-[#ff0033] ibm-mono uppercase">Active Campaign</span>
                                <span className="text-[9px] text-[#445577] ibm-mono">{ip}</span>
                            </div>
                            <h4 className="text-[11px] font-bold text-white uppercase mt-1 truncate">{alert.event_type} Progression</h4>
                            <div className="flex gap-1 mt-2">
                                {[1, 1, 1, 1, 0, 0, 0, 0, 0, 0].map((v, i) => (
                                    <div key={i} className={`h-1 flex-1 rounded-full ${v === 1 ? 'bg-[#ff0033]' : 'bg-white/5'}`} />
                                ))}
                            </div>
                        </div>
                    )
                })}
            </div>

            {/* Main Matrix Area */}
            <div className="flex-1 bg-[#0a1220] border border-[#1c2f4a] rounded overflow-hidden flex flex-col">
                <div className="flex overflow-x-auto no-scrollbar h-full">
                    {TACTICS.map((tactic, i) => (
                        <div key={tactic} className="w-[180px] shrink-0 border-r border-white/5 flex flex-col">
                            <div className="p-3 bg-[#03050a] border-b border-white/5 h-16 flex items-center">
                                <span className="text-[9px] font-black text-[#8899bb] ibm-mono uppercase leading-tight">{tactic}</span>
                            </div>

                            <div className="flex-1 p-2 flex flex-col gap-2 overflow-y-auto custom-scrollbar">
                                {[1, 2, 3, 4, 5].map(cell => (
                                    <motion.div
                                        key={cell}
                                        initial={{ opacity: 0 }}
                                        animate={{ opacity: 1 }}
                                        transition={{ delay: i * 0.02 + cell * 0.05 }}
                                        className={`h-12 w-full rounded-sm border border-white/5 flex flex-col justify-center px-3 gap-0.5 cursor-pointer hover:border-[#00fff0]/40 transition-all ${getIntensity(tactic, cell)}`}
                                    >
                                        <span className="text-[8px] ibm-mono text-white/40 block">T10{10 + cell + (i * 2)}</span>
                                        <span className="text-[9px] font-bold text-white uppercase truncate">Technique {cell}</span>
                                    </motion.div>
                                ))}
                            </div>
                        </div>
                    ))}
                </div>
            </div>

            {/* Matrix Legend */}
            <div className="px-4 py-2 bg-[#03050a] border border-[#1c2f4a] rounded flex items-center justify-between">
                <div className="flex gap-4 items-center">
                    <span className="text-[9px] font-bold text-[#445577] uppercase ibm-mono">Intensity Matrix:</span>
                    <div className="flex gap-1">
                        <div className="w-3 h-3 bg-[#ff0033]/60 rounded-sm" />
                        <div className="w-3 h-3 bg-[#ff4500]/40 rounded-sm" />
                        <div className="w-3 h-3 bg-[#ffb300]/30 rounded-sm" />
                        <div className="w-3 h-3 bg-white/[0.02] rounded-sm" />
                    </div>
                    <span className="text-[8px] text-[#445577] italic ml-2">Higher alpha indicates greater event volume within technique group</span>
                </div>
                <button className="text-[10px] font-black text-[#00fff0] hover:underline uppercase tracking-tighter">Download Full MITRE Mapping (PDF)</button>
            </div>
        </div>
    )
}
