import React, { useMemo } from 'react'
import { motion } from 'framer-motion'

function AttackerNode({ ip, index, total }) {
    const angle = (index / total) * 360
    const distance = 140
    const x = Math.cos((angle * Math.PI) / 180) * distance
    const y = Math.sin((angle * Math.PI) / 180) * distance

    return (
        <div className="absolute" style={{ left: `calc(50% + ${x}px)`, top: `calc(50% + ${y}px)`, transform: 'translate(-50%, -50%)' }}>
            <motion.div
                initial={{ scale: 0, opacity: 0 }}
                animate={{ scale: 1, opacity: 1 }}
                className="relative group"
            >
                <div className="w-10 h-10 rounded-full bg-gradient-to-br from-[#ff0033] to-[#ff4500] border border-[#ff0033] flex items-center justify-center shadow-[0_0_15px_rgba(255,0,51,0.5)] z-20 relative">
                    <span className="text-white text-xs">☠</span>
                </div>

                {/* Connection Line to center */}
                <svg className="absolute top-1/2 left-1/2 overflow-visible pointer-events-none z-10" style={{ transform: 'translate(-50%, -50%)' }}>
                    <motion.line
                        x1={0} y1={0} x2={-x} y2={-y}
                        stroke="url(#attack-gradient)"
                        strokeWidth="1.5"
                        strokeDasharray="4 4"
                        initial={{ pathLength: 0 }}
                        animate={{ pathLength: 1 }}
                        transition={{ duration: 1 }}
                    />
                    {/* Traveling dots */}
                    <motion.circle
                        r="2" fill="#ff0033"
                        animate={{ cx: [0, -x], cy: [0, -y], opacity: [0, 1, 0] }}
                        transition={{ repeat: Infinity, duration: 2, ease: "linear" }}
                    />
                </svg>

                <div className="absolute -bottom-6 left-1/2 -translate-x-1/2 whitespace-nowrap bg-black/80 px-2 py-0.5 rounded border border-[#ff0033]/50">
                    <span className="text-[9px] ibm-mono text-[#ff0033] font-bold">{ip}</span>
                </div>
            </motion.div>
        </div>
    )
}

export default function AttackMap({ alerts }) {
    const attackers = useMemo(() => {
        const uniqueIps = Array.from(new Set(alerts.slice(0, 10).map(a => a.source_ip))).filter(Boolean)
        return uniqueIps
    }, [alerts])

    return (
        <div className="h-full bg-[#0a1220] border border-[#1c2f4a] rounded-md overflow-hidden flex flex-col relative">
            {/* Background Grid */}
            <div className="absolute inset-0 opacity-[0.2] pointer-events-none"
                style={{
                    backgroundImage: `radial-gradient(circle at 2px 2px, #1c2f4a 1px, transparent 0)`,
                    backgroundSize: '24px 24px'
                }}
            />

            <div className="px-4 py-3 flex items-center justify-between border-b border-white/5 relative z-30">
                <div className="flex items-center gap-2">
                    <h2 className="text-[11px] font-black orbitron text-white tracking-widest uppercase">Real-Time Attack Map</h2>
                    <div className="flex items-center gap-1.5 ml-2">
                        <div className="w-1.5 h-1.5 rounded-full bg-[#00fff0] animate-pulse" />
                        <span className="text-[9px] ibm-mono text-[#00fff0] font-bold">● GLOBAL WATCH ACTIVE</span>
                    </div>
                </div>
            </div>

            <div className="flex-1 relative overflow-hidden flex items-center justify-center">
                {/* Decorative Corner Brackets */}
                <div className="absolute top-4 left-4 w-4 h-4 border-t-2 border-l-2 border-[#1c2f4a]" />
                <div className="absolute top-4 right-4 w-4 h-4 border-t-2 border-r-2 border-[#1c2f4a]" />
                <div className="absolute bottom-4 left-4 w-4 h-4 border-b-2 border-l-2 border-[#1c2f4a]" />
                <div className="absolute bottom-4 right-4 w-4 h-4 border-b-2 border-r-2 border-[#1c2f4a]" />

                {/* Sentinel Core (Center) */}
                <div className="relative z-20">
                    <motion.div
                        animate={{ rotate: 360 }}
                        transition={{ repeat: Infinity, duration: 20, ease: "linear" }}
                        className="absolute inset-[-45px] border border-dashed border-[#00fff0]/30 rounded-full"
                    />
                    <motion.div
                        animate={{ rotate: -360 }}
                        transition={{ repeat: Infinity, duration: 40, ease: "linear" }}
                        className="absolute inset-[-35px] border border-segmented border-[#00fff0]/50 rounded-full"
                    />
                    <div className="w-16 h-16 rounded-full bg-[#0e1a2e] border-2 border-[#00fff0] shadow-[0_0_30px_rgba(0,255,240,0.3)] flex flex-col items-center justify-center gap-1">
                        <span className="text-xl">🛡️</span>
                    </div>
                    <div className="absolute -bottom-8 left-1/2 -translate-x-1/2 text-center whitespace-nowrap">
                        <p className="text-[9px] ibm-mono font-bold text-[#00fff0] tracking-tighter">SENTINEL_CORE</p>
                        <p className="text-[8px] ibm-mono text-[#445577]">10.0.0.1</p>
                    </div>
                </div>

                {/* Attacker Nodes */}
                {attackers.map((ip, idx) => (
                    <AttackerNode key={ip} ip={ip} index={idx} total={attackers.length} />
                ))}

                {/* Global SVG Definitions */}
                <svg className="hidden">
                    <defs>
                        <linearGradient id="attack-gradient" x1="0%" y1="0%" x2="100%" y2="0%">
                            <stop offset="0%" stopColor="#ff0033" stopOpacity="0.8" />
                            <stop offset="50%" stopColor="#ff0033" stopOpacity="0.1" />
                            <stop offset="100%" stopColor="#00fff0" stopOpacity="0.5" />
                        </linearGradient>
                    </defs>
                </svg>
            </div>

            {/* Legend */}
            <div className="px-4 py-2 flex items-center gap-6 border-t border-white/5 bg-[#03050a] relative z-30">
                <div className="flex items-center gap-2">
                    <div className="w-2 h-2 rounded-full bg-[#ff0033]" />
                    <span className="text-[9px] font-bold text-[#445577] uppercase">Attacker Node</span>
                </div>
                <div className="flex items-center gap-2">
                    <div className="w-2 h-2 rounded-full bg-[#00fff0]" />
                    <span className="text-[9px] font-bold text-[#445577] uppercase">Sentinel Core</span>
                </div>
                <div className="flex items-center gap-2">
                    <div className="w-4 h-[1px] bg-[#ff0033]/50" />
                    <span className="text-[9px] font-bold text-[#445577] uppercase">Active Vector</span>
                </div>
            </div>
        </div>
    )
}
