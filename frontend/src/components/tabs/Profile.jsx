import React from 'react'
import { motion } from 'framer-motion'
import { ShieldCheck, Lock, Terminal, User, Globe, Award } from 'lucide-react'

export default function UserProfile() {
    return (
        <div className="h-full p-8 flex flex-col gap-8 overflow-y-auto custom-scrollbar">
            <div className="flex items-center gap-6">
                <div className="w-24 h-24 rounded-full border-4 border-cyan-prime/20 flex items-center justify-center bg-cyan-prime/5 relative">
                    <div className="absolute inset-0 rounded-full border-2 border-dashed border-cyan-prime/30 animate-spin-slow" />
                    <User size={48} className="text-cyan-prime" />
                </div>
                <div>
                    <h1 className="text-3xl font-black orbitron text-white tracking-widest uppercase">Analyst_Sigma</h1>
                    <div className="flex items-center gap-3 mt-2">
                        <span className="px-2 py-0.5 rounded bg-green-prime/10 border border-green-prime/30 text-green-prime text-[10px] font-black ibm-mono">CLEARANCE: LEVEL_5</span>
                        <span className="px-2 py-0.5 rounded bg-cyan-prime/10 border border-cyan-prime/30 text-cyan-prime text-[10px] font-black ibm-mono">ROLE: LEAD_ARCHITECT</span>
                    </div>
                </div>
            </div>

            <div className="grid grid-cols-3 gap-6">
                <div className="bg-[#0a1220] border border-white/5 p-6 rounded-sm space-y-4">
                    <h2 className="text-[11px] font-black orbitron text-[#445577] flex items-center gap-2 uppercase">
                        <ShieldCheck size={14} /> SECURITY_STATS
                    </h2>
                    <div className="space-y-3">
                        <div className="flex justify-between items-center">
                            <span className="text-[10px] text-white font-bold ibm-mono uppercase">Veto_Power</span>
                            <span className="text-green-prime text-[10px] font-black uppercase">Active</span>
                        </div>
                        <div className="flex justify-between items-center">
                            <span className="text-[10px] text-white font-bold ibm-mono uppercase">Auth_Bypass</span>
                            <span className="text-yellow-prime text-[10px] font-black uppercase">Restricted</span>
                        </div>
                        <div className="flex justify-between items-center">
                            <span className="text-[10px] text-white font-bold ibm-mono uppercase">System_Purge</span>
                            <span className="text-red-prime text-[10px] font-black uppercase">Emergency_Only</span>
                        </div>
                    </div>
                </div>

                <div className="bg-[#0a1220] border border-white/5 p-6 rounded-sm space-y-4">
                    <h2 className="text-[11px] font-black orbitron text-[#445577] flex items-center gap-2 uppercase">
                        <Terminal size={14} /> SESSION_METADATA
                    </h2>
                    <div className="space-y-3">
                        <div className="flex justify-between items-center">
                            <span className="text-[10px] text-white font-bold ibm-mono uppercase">Node_ID</span>
                            <span className="text-cyan-prime text-[10px] font-black uppercase">SENTINEL-01</span>
                        </div>
                        <div className="flex justify-between items-center">
                            <span className="text-[10px] text-white font-bold ibm-mono uppercase">Tunnel</span>
                            <span className="text-cyan-prime text-[10px] font-black uppercase">0x882A...F311</span>
                        </div>
                        <div className="flex justify-between items-center">
                            <span className="text-[10px] text-white font-bold ibm-mono uppercase">Latency</span>
                            <span className="text-green-prime text-[10px] font-black uppercase">12ms</span>
                        </div>
                    </div>
                </div>

                <div className="bg-[#0a1220] border border-white/5 p-6 rounded-sm space-y-4">
                    <h2 className="text-[11px] font-black orbitron text-[#445577] flex items-center gap-2 uppercase">
                        <Award size={14} /> REPUTATION
                    </h2>
                    <div className="flex items-end justify-between">
                        <div className="text-4xl font-black orbitron text-white">4.8</div>
                        <div className="h-1 flex-1 mx-4 bg-white/5 mb-2 rounded-full overflow-hidden">
                            <div className="h-full bg-cyan-prime" style={{ width: '96%' }} />
                        </div>
                        <div className="text-[10px] font-black text-cyan-prime uppercase">Tier_5</div>
                    </div>
                </div>
            </div>

            <div className="flex-1 bg-black/40 border border-white/5 p-8 rounded-sm relative overflow-hidden">
                <div className="absolute top-0 right-0 p-4">
                    <Lock size={120} className="text-white/5 -rotate-12" />
                </div>
                <h3 className="text-xs font-black orbitron text-white mb-6 tracking-widest uppercase">AUTHENTICATED_COMMAND_HISTORY</h3>
                <div className="space-y-3 font-mono text-[11px]">
                    <p className="text-[#445577]"><span className="text-cyan-prime">[MAR 24 19:22]</span> SYNC_AUTH_TOKEN_ROTATION_SUCCESSFUL</p>
                    <p className="text-[#445577]"><span className="text-cyan-prime">[MAR 24 18:45]</span> ACCESS_GRANTED: CORE_DEFENSE_LAYER_V2</p>
                    <p className="text-[#445577]"><span className="text-cyan-prime">[MAR 24 15:12]</span> GLOBAL_PURGE_REQUEST_REJECTED (INSUFFICIENT_THREAT_LEVEL)</p>
                    <p className="text-[#445577] flex items-center gap-2">
                        <span className="text-cyan-prime animate-pulse">_</span>
                        <span className="text-white">AWAITING_INPUT...</span>
                    </p>
                </div>
            </div>
        </div>
    )
}
