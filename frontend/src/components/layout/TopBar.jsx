import React, { useState, useEffect } from 'react'
import { motion } from 'framer-motion'

export default function TopBar({ connected, stats, alerts }) {
    const [time, setTime] = useState(new Date())

    useEffect(() => {
        const timer = setInterval(() => setTime(new Date()), 1000)
        return () => clearInterval(timer)
    }, [])

    const criticalAlerts = alerts.filter(a => a.severity >= 8)

    return (
        <header className="h-12 bg-[#03050a] border-b border-[#1c2f4a] flex items-center px-4 shrink-0 z-50">
            {/* Left: Logo */}
            <div className="flex items-center gap-2 mr-8">
                <svg className="w-5 h-5 text-[#00fff0]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                </svg>
                <div className="flex flex-col">
                    <h1 className="text-sm font-black orbitron tracking-tighter text-white">
                        SENTINEL<span className="text-[#00fff0]">_AI</span>
                    </h1>
                    <span className="text-[8px] ibm-mono text-[#00a8a0] tracking-[0.2em] font-bold">V3.0 AUTONOMOUS</span>
                </div>
            </div>

            {/* Center Left: Status */}
            <div className="flex items-center gap-6 mr-auto">
                <div className="flex items-center gap-3 border-x border-white/5 px-6 h-8">
                    <span className="text-[10px] uppercase text-[#445577] font-bold ibm-sans">Operational Domain:</span>
                    <span className="text-[11px] font-bold ibm-mono text-[#00fff0]">SOC_MAIN_HUB</span>
                </div>

                <div className={`
          flex items-center gap-2 px-3 py-1 rounded-sm 
          ${stats.critical > 0 ? 'bg-[#ff0033]/10 border border-[#ff0033]/30' : 'bg-[#39ff14]/5 border border-[#39ff14]/20'}
        `}>
                    <div className={`w-1.5 h-1.5 rounded-full ${stats.critical > 0 ? 'bg-[#ff0033] animate-pulse' : 'bg-[#39ff14]'}`} />
                    <span className={`text-[10px] font-black ibm-mono ${stats.critical > 0 ? 'text-[#ff0033]' : 'text-[#39ff14]'}`}>
                        {stats.critical > 0 ? 'THREAT DETECTED' : 'ALL SYSTEMS NOMINAL'}
                    </span>
                </div>
            </div>

            {/* Center: Threat Ticker */}
            <div className="hidden lg:flex flex-1 max-w-xl mx-8 bg-black/40 h-8 rounded border border-white/5 overflow-hidden relative items-center">
                <div className="absolute left-0 top-0 bottom-0 w-8 bg-gradient-to-r from-[#03050a] to-transparent z-10" />
                <div className="absolute right-0 top-0 bottom-0 w-8 bg-gradient-to-l from-[#03050a] to-transparent z-10" />

                <div className="whitespace-nowrap animate-ticker flex gap-12">
                    {criticalAlerts.length > 0 ? criticalAlerts.map(a => (
                        <div key={a.id} className="flex items-center gap-2">
                            <span className="text-[#ff0033] font-black">[!]</span>
                            <span className="text-[10px] ibm-mono font-bold text-white uppercase">{a.event_type}</span>
                            <span className="text-[10px] ibm-mono text-[#00fff0]">{a.source_ip}</span>
                        </div>
                    )) : (
                        <div className="flex items-center gap-2 opacity-30">
                            <span className="text-[#00fff0] font-black">[OK]</span>
                            <span className="text-[10px] ibm-mono font-bold text-[#8899bb] uppercase">SCANNING NETWORK TRAFFIC... NO THREATS IN RECENT BUFFER</span>
                        </div>
                    )}
                </div>
            </div>

            {/* Right: Time & AI Button */}
            <div className="flex items-center gap-6">
                <div className="flex flex-col items-end">
                    <span className="text-[9px] text-[#8899bb] font-bold ibm-sans">{time.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }).toUpperCase()}</span>
                    <span className="text-lg leading-none font-bold orbitron text-white">
                        {time.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                    </span>
                </div>

                <button className="
          bg-gradient-to-br from-[#1a0533] to-[#2d0a5e] 
          border border-[#8b5cf6]/50 rounded-md
          px-4 py-1.5 text-xs font-bold text-white
          hover:border-[#00fff0] hover:shadow-[0_0_10px_rgba(139,92,246,0.3)]
          transition-all flex items-center gap-2 group
        ">
                    <span className="group-hover:animate-pulse">✨</span>
                    ANALYST AI
                </button>
            </div>
        </header>
    )
}
