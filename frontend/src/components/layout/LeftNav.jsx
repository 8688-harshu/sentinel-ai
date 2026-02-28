import React, { useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Activity, Cpu, Ghost, Search, ShieldCheck } from 'lucide-react'

const NAV_ITEMS = [
    { id: 'OPERATIONS', label: 'Operations', icon: Activity, color: '#00faff' },
    { id: 'AUTONOMOUS', label: 'Autonomous', icon: Cpu, color: '#fb923c' },
    { id: 'DECEPTION', label: 'Deception', icon: Ghost, color: '#a855f7' },
    { id: 'THREAT_INTEL', label: 'Threat Intel', icon: Search, color: '#94a3b8' },
]

export default function LeftNav({ activeTab, onTabChange, connected }) {
    const [hovered, setHovered] = useState(null)

    return (
        <nav className="w-16 bg-surface border-r border-border flex flex-col items-center py-6 relative z-[60] glass-panel shadow-2xl">
            {/* Logo */}
            <div className="mb-8 p-1 rounded-full bg-cyan-glow/5 border border-cyan-glow/20">
                <ShieldCheck size={20} className="text-cyan-glow animate-pulse" />
            </div>

            <div className="flex-1 flex flex-col gap-3 w-full items-center">
                {NAV_ITEMS.map((item) => {
                    const Icon = item.icon
                    const isActive = activeTab === item.id
                    return (
                        <div
                            key={item.id}
                            className="relative w-full flex justify-center"
                            onMouseEnter={() => setHovered(item.id)}
                            onMouseLeave={() => setHovered(null)}
                        >
                            <button
                                onClick={() => onTabChange(item.id)}
                                className={`relative w-11 h-11 flex items-center justify-center rounded-xl transition-all duration-300 ${isActive
                                        ? 'bg-white/5 border border-white/10 shadow-lg'
                                        : 'text-text-dim hover:bg-surface-brighter hover:text-text-bright'
                                    }`}
                                style={isActive ? { color: item.color, boxShadow: `0 0 18px ${item.color}22` } : {}}
                            >
                                {isActive && (
                                    <motion.div
                                        layoutId="nav-active"
                                        className="absolute left-[-2px] top-2 bottom-2 w-[3px] rounded-r-full"
                                        style={{ backgroundColor: item.color, boxShadow: `0 0 10px ${item.color}` }}
                                    />
                                )}
                                <Icon size={20} />
                            </button>

                            <AnimatePresence>
                                {hovered === item.id && (
                                    <motion.div
                                        initial={{ opacity: 0, x: -8 }}
                                        animate={{ opacity: 1, x: 0 }}
                                        exit={{ opacity: 0, x: -8 }}
                                        className="absolute left-[70px] bg-surface-brighter border border-border px-3 py-1.5 rounded-lg shadow-2xl z-[100] whitespace-nowrap glass-panel"
                                    >
                                        <div className="flex items-center gap-2">
                                            <div className="w-1.5 h-3 rounded-full" style={{ backgroundColor: item.color }} />
                                            <span className="text-[10px] font-display font-extrabold tracking-widest uppercase text-text-bright">
                                                {item.label}
                                            </span>
                                        </div>
                                        <div className="absolute left-[-4px] top-1/2 -translate-y-1/2 w-2 h-2 bg-surface-brighter border-l border-b border-border rotate-45" />
                                    </motion.div>
                                )}
                            </AnimatePresence>
                        </div>
                    )
                })}
            </div>

            {/* Connection dot */}
            <div className="mt-auto flex flex-col items-center gap-2">
                <div className={`w-2 h-2 rounded-full ${connected ? 'bg-green-400 shadow-[0_0_8px_#4ade80]' : 'bg-red-500 animate-pulse'}`} />
                <span className="text-[7px] font-mono text-text-dim uppercase tracking-widest">
                    {connected ? 'LIVE' : 'DISC'}
                </span>
            </div>
        </nav>
    )
}

