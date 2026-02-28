import React from 'react'
import { motion } from 'framer-motion'

function StatCard({ label, value, sub, color }) {
    return (
        <div className="flex-1 bg-[#0a1220] border border-[#1c2f4a] p-6 rounded-md flex flex-col items-center text-center group hover:border-[#2a4a7a] transition-all">
            <span className="text-[10px] font-black text-[#445577] uppercase tracking-[0.3em] mb-4 ibm-mono">{label}</span>
            <span className="text-4xl font-bold orbitron mb-2 tracking-tighter" style={{ color }}>{value}</span>
            <span className="text-[11px] font-medium text-[#8899bb] ibm-sans uppercase">{sub}</span>
        </div>
    )
}

export default function Executive({ data }) {
    const riskScore = 32.4 // Simulated organization risk

    return (
        <div className="h-full p-8 flex flex-col gap-8 overflow-hidden bg-[#03050a]/40 bg-[url('https://www.transparenttextures.com/patterns/carbon-fibre.png')]">
            <div className="flex items-center justify-between shrink-0">
                <div>
                    <h1 className="text-2xl font-black orbitron text-white tracking-[0.1em]">EXECUTIVE RISK ADVISORY</h1>
                    <p className="text-[11px] ibm-sans text-[#445577] font-bold tracking-[0.3em] mt-1 uppercase">Strategic Security Posture Overview</p>
                </div>
                <div className="flex bg-[#0a1220] border border-[#1c2f4a] p-1 rounded-md">
                    <button className="px-4 py-2 rounded bg-[#00fff0]/10 text-[#00fff0] text-[10px] font-black ibm-mono uppercase">Month-to-Date</button>
                    <button className="px-4 py-2 rounded text-[#445577] text-[10px] font-black ibm-mono uppercase">Quarterly</button>
                </div>
            </div>

            <div className="flex gap-8 shrink-0">
                {/* Main Risk Gauge */}
                <div className="flex-[1.2] bg-[#0a1220] border border-[#1c2f4a] rounded-lg p-8 flex flex-col items-center relative overflow-hidden">
                    <div className="absolute top-0 right-0 p-4">
                        <span className="text-[10px] items-center flex gap-2 font-bold ibm-mono text-[#39ff14]">
                            ● SECURED
                        </span>
                    </div>

                    <h3 className="text-[11px] font-black orbitron text-white mb-12 tracking-widest uppercase self-start">ORGANIZATIONAL RISK QUANTUM</h3>

                    <div className="relative w-64 h-64 flex flex-col items-center justify-center">
                        <svg className="absolute inset-0 w-full h-full -rotate-90">
                            <circle cx="50%" cy="50%" r="45%" fill="none" stroke="rgba(255,255,255,0.03)" strokeWidth="16" />
                            <motion.circle
                                cx="50%" cy="50%" r="45%" fill="none"
                                stroke={riskScore > 60 ? '#ff0033' : riskScore > 30 ? '#ffb300' : '#39ff14'}
                                strokeWidth="16" strokeDasharray="283"
                                initial={{ strokeDashoffset: 283 }}
                                animate={{ strokeDashoffset: 283 - (283 * riskScore) / 100 }}
                                transition={{ duration: 1.5, ease: "easeOut" }}
                            />
                        </svg>
                        <span className="text-5xl font-black orbitron text-white mb-2">{riskScore}<span className="text-lg opacity-40">%</span></span>
                        <span className="text-[11px] font-black text-[#445577] ibm-mono uppercase tracking-widest">Low Impact Probability</span>
                    </div>

                    <div className="w-full mt-12 pt-8 border-t border-white/5 flex justify-between px-4">
                        <div className="text-center">
                            <span className="block text-[10px] text-[#445577] font-black uppercase mb-1">Last 30 Days</span>
                            <span className="text-md font-bold text-[#39ff14]">▼ 12.4% IMPROVEMENT</span>
                        </div>
                        <div className="text-center border-l border-white/5 pl-8">
                            <span className="block text-[10px] text-[#445577] font-black uppercase mb-1">Predicted Drift</span>
                            <span className="text-md font-bold text-white">± 1.2% STABLE</span>
                        </div>
                    </div>
                </div>

                {/* Summary Cards */}
                <div className="flex-[2] flex flex-col gap-4">
                    <div className="flex gap-4 flex-1">
                        <StatCard
                            label="Incidents Mitigated"
                            value={data.stats.total}
                            sub="Total lifecycle manageable events"
                            color="#00fff0"
                        />
                        <StatCard
                            label="Autonomous Response"
                            value="84.2%"
                            sub="Bypassed manual approval phase"
                            color="#8b5cf6"
                        />
                    </div>
                    <div className="flex gap-4 flex-1">
                        <StatCard
                            label="Damage Prevented"
                            value={`$${(data.stats.total * 1.2).toFixed(1)}K`}
                            sub="Estimated liability avoidance"
                            color="#39ff14"
                        />
                        <StatCard
                            label="Compliance Score"
                            value="98/100"
                            sub="Aligned with NIST 800-53 R5"
                            color="#ffb300"
                        />
                    </div>
                </div>
            </div>

            <div className="flex-1 flex gap-8 min-h-0">
                {/* Summary AI Column */}
                <div className="flex-1 bg-[#1a0c20]/30 border border-[#8b5cf6]/20 rounded-md p-8 flex flex-col gap-6">
                    <div className="flex items-center gap-3">
                        <span className="text-2xl">✨</span>
                        <h3 className="text-sm font-black orbitron text-white tracking-widest uppercase">Executive AI Summary</h3>
                    </div>
                    <p className="text-[13px] leading-relaxed text-[#8899bb] font-medium ibm-sans">
                        "This month, SentinelAI has demonstrated exceptional performance by automatically mitigating <span className="text-[#00fff0] font-bold">{data.stats.total} potential threats</span>. The integration of the Tier 2/3 Responder agent (Responder_IX) has reduced manual SOC response time by <span className="text-[#39ff14] font-bold">88%</span>. Current organizational risk is stabilizing following the deployment of de-escalation playbooks. No critical data breaches were identified in the internal exfiltration buffer."
                    </p>
                    <div className="mt-auto space-y-2">
                        <div className="flex justify-between items-center text-[10px] font-bold ibm-mono">
                            <span className="text-[#445577] uppercase">GDPR PROTECTED</span>
                            <span className="text-[#39ff14]">✓ COMPLIANT</span>
                        </div>
                        <div className="flex justify-between items-center text-[10px] font-bold ibm-mono">
                            <span className="text-[#445577] uppercase">SOC2 DATA INTEGRITY</span>
                            <span className="text-[#39ff14]">✓ SECURED</span>
                        </div>
                    </div>
                </div>

                {/* Compliance Grid */}
                <div className="flex-1 flex flex-col gap-4">
                    <h4 className="text-[11px] font-black orbitron text-white tracking-widest uppercase">Active Control Status</h4>
                    <div className="grid grid-cols-2 gap-4 flex-1 overflow-y-auto no-scrollbar">
                        {[
                            { node: 'AUTH_GATEWAY', status: 'Optimal', load: '12%' },
                            { node: 'ENDPOINT_EDR', status: 'Optimal', load: '44%' },
                            { node: 'TRAFFIC_HUB', status: 'Scanning', load: '68%' },
                            { node: 'DECEPTION_GRID', status: 'Armed', load: '01%' }
                        ].map(n => (
                            <div key={n.node} className="bg-[#0a1220] border border-[#1c2f4a] p-4 rounded flex flex-col justify-between">
                                <span className="text-[10px] font-black text-white ibm-mono truncate">{n.node}</span>
                                <div className="flex justify-between items-end mt-4">
                                    <span className="text-[9px] font-bold text-[#39ff14] ibm-mono uppercase">{n.status}</span>
                                    <span className="text-[11px] font-black text-[#445577] ibm-mono">{n.load}</span>
                                </div>
                            </div>
                        ))}
                    </div>
                </div>
            </div>
        </div>
    )
}
