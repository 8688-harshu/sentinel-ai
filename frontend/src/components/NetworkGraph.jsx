import React, { useMemo } from 'react'
import { motion } from 'framer-motion'

export default function NetworkGraph({ alerts }) {
    const attackers = useMemo(() => {
        const map = {}
        alerts.forEach(a => {
            if (a.source_ip && a.source_ip !== '127.0.0.1') {
                map[a.source_ip] = (map[a.source_ip] || 0) + 1
            }
        })
        return Object.entries(map).map(([ip, count]) => ({ ip, count })).slice(0, 8)
    }, [alerts])

    const totalBlocked = alerts.filter(a => a.status === 'RESOLVED').length

    return (
        <div className="bg-[#0b1021] border border-[#1a2744] h-full rounded-lg relative overflow-hidden flex flex-col">
            {/* Background patterns */}
            <div className="absolute inset-0 bg-hex opacity-[0.03] pointer-events-none" />
            <div className="vignette" />

            {/* Header */}
            <div className="px-6 py-4 flex items-center justify-between relative z-20">
                <div className="flex flex-col">
                    <h2 className="text-[11px] font-bold text-white uppercase tracking-[0.2em]">Real-Time Attack Map</h2>
                    <div className="flex items-center gap-2 mt-1">
                        <div className="w-1.5 h-1.5 rounded-full bg-[#00ff88] animate-pulse" />
                        <span className="text-[8px] font-bold text-[#00ff88] uppercase tracking-widest">Global Watch Active</span>
                    </div>
                </div>

                <div className="flex gap-6">
                    <div className="text-right">
                        <p className="text-[8px] font-bold text-[#37474f] uppercase tracking-widest">Active Threats</p>
                        <p className="text-sm font-bold text-[#ff1744] jetbrains-mono">{attackers.length}</p>
                    </div>
                    <div className="text-right">
                        <p className="text-[8px] font-bold text-[#37474f] uppercase tracking-widest">IPs Blocked</p>
                        <p className="text-sm font-bold text-[#00e5ff] jetbrains-mono">{totalBlocked}</p>
                    </div>
                </div>
            </div>

            <div className="flex-1 relative flex items-center justify-center pointer-events-none">
                {/* Radar concentric circles */}
                <div className="absolute w-[180px] h-[180px] rounded-full border border-[#1a2744] opacity-40 shadow-[inset_0_0_20px_#1e3a6e30]" />
                <div className="absolute w-[360px] h-[360px] rounded-full border border-[#1a2744] opacity-20" />
                <div className="absolute w-[540px] h-[540px] rounded-full border border-[#1a2744] opacity-10" />

                {/* Center Node (Sentinel Core) */}
                <div className="relative z-20 flex flex-col items-center pointer-events-auto cursor-pointer group">
                    <div className="absolute inset-0 bg-[#00e5ff] rounded-full blur-2xl opacity-20 group-hover:opacity-40 transition-opacity" />
                    <div className="relative w-[70px] h-[70px] rounded-full bg-gradient-to-br from-[#060912] to-[#111e35] border-2 border-[#00e5ff] flex items-center justify-center shadow-[0_0_30px_#00e5ff20]">
                        <span className="text-3xl filter drop-shadow-[0_0_10px_#00e5ff]">🛡️</span>
                        {/* Animated Ring */}
                        <div className="absolute inset-[-4px] border border-[#00e5ff30] rounded-full animate-orbit" />
                        <div className="absolute inset-[-10px] border border-dashed border-[#00e5ff10] rounded-full animate-orbit" style={{ animationDirection: 'reverse', animationDuration: '15s' }} />
                    </div>
                    <div className="mt-4 text-center">
                        <p className="text-[10px] font-bold text-white uppercase tracking-[0.2em]">Sentinel_Core</p>
                        <p className="text-[8px] font-bold text-[#00e5ff] jetbrains-mono opacity-60">10.0.0.1</p>
                    </div>
                </div>

                {/* Attacker Nodes */}
                {attackers.map((node, i) => {
                    // Semi-random deterministic position based on IP
                    const seed = node.ip.split('.').reduce((a, b) => a + parseInt(b), 0)
                    const angle = (seed % 360) * (Math.PI / 180)
                    const distance = 160 + (seed % 100)
                    const x = Math.cos(angle) * distance
                    const y = Math.sin(angle) * distance

                    return (
                        <motion.div
                            key={node.ip}
                            initial={{ scale: 0, opacity: 0 }}
                            animate={{ x, y, scale: 1, opacity: 1 }}
                            transition={{ delay: i * 0.1, duration: 0.5, type: 'spring' }}
                            className="absolute z-10 pointer-events-auto"
                        >
                            <div className="flex flex-col items-center group cursor-crosshair">
                                <div className="relative w-[44px] h-[44px] rounded-full bg-gradient-to-br from-[#110505] to-[#2a0d0d] border border-[#ff1744] flex items-center justify-center shadow-[0_0_15px_#ff174420] group-hover:scale-110 group-hover:border-[#ff1744] transition-all">
                                    <span className="text-xl">💀</span>
                                    {/* Attack Count Badge */}
                                    <div className="absolute -top-1 -right-1 bg-[#ff1744] text-white text-[8px] font-bold w-4 h-4 rounded-full flex items-center justify-center border border-black">
                                        {node.count}
                                    </div>
                                </div>
                                <div className="mt-2 bg-black/60 px-2 py-0.5 rounded border border-[#ff174440] opacity-0 group-hover:opacity-100 transition-opacity">
                                    <p className="text-[8px] font-bold text-[#ff1744] jetbrains-mono">{node.ip}</p>
                                </div>

                                {/* Attack Line */}
                                <svg className="absolute top-1/2 left-1/2 -ml-[2px] -mt-[2px] pointer-events-none -z-10 overflow-visible"
                                    style={{ width: '400px', height: '400px', transform: `rotate(${angle + Math.PI}rad)`, originX: '2px', originY: '2px' }}>
                                    <defs>
                                        <linearGradient id={`grad-${i}`} x1="0%" y1="0%" x2="100%" y2="0%">
                                            <stop offset="0%" stopColor="#00e5ff" stopOpacity="0.4" />
                                            <stop offset="100%" stopColor="#ff1744" stopOpacity="0.1" />
                                        </linearGradient>
                                    </defs>
                                    <line x1="0" y1="0" x2={distance} y2="0" stroke={`url(#grad-${i})`} strokeWidth="1" strokeDasharray="4 6" opacity="0.4" />

                                    {/* Animated attacking dot */}
                                    <motion.circle
                                        r="2"
                                        fill="#ff1744"
                                        animate={{ cx: [distance, 0] }}
                                        transition={{ duration: 2, repeat: Infinity, ease: 'linear' }}
                                    />
                                </svg>
                            </div>
                        </motion.div>
                    )
                })}

                {/* Empty State */}
                {attackers.length === 0 && (
                    <div className="flex flex-col items-center opacity-10">
                        <div className="w-64 h-64 rounded-full border-2 border-dashed border-[#1a2744] animate-orbit" />
                        <p className="text-[10px] font-bold uppercase tracking-[0.5em] mt-8 text-[#78909c]">No Perimeter Violations</p>
                    </div>
                )}
            </div>

            {/* Legend */}
            <div className="absolute bottom-4 left-6 z-20 flex gap-4 text-[8px] font-bold text-[#37474f] uppercase tracking-widest">
                <div className="flex items-center gap-1.5"><div className="w-1.5 h-1.5 rounded-full bg-[#ff1744]" /> Attacker Node</div>
                <div className="flex items-center gap-1.5"><div className="w-1.5 h-1.5 rounded-full bg-[#00e5ff]" /> Sentinel Core</div>
                <div className="flex items-center gap-1.5"><div className="w-3 h-[1px] bg-red-500 opacity-40 border-t border-dashed" /> Active Vector</div>
            </div>
        </div>
    )
}
