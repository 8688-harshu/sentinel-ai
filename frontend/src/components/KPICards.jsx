import React, { useEffect, useState } from 'react'
import { motion } from 'framer-motion'

function Sparkline({ color, points = [30, 70, 45, 85, 50, 90, 60, 40, 80] }) {
    const pathData = points.map((p, i) => `${i * 12},${100 - p}`).join(' L ')
    return (
        <svg className="w-24 h-8 overflow-visible opacity-50" viewBox="0 0 100 100">
            <path
                d={`M 0,${100 - points[0]} L ${pathData}`}
                fill="none"
                stroke={color}
                strokeWidth="4"
                strokeLinecap="round"
                strokeLinejoin="round"
            />
        </svg>
    )
}

function StatusDots() {
    return (
        <div className="flex gap-1">
            {[...Array(5)].map((_, i) => (
                <div key={i} className="w-1.5 h-1.5 rounded-full bg-[#00ff88] shadow-[0_0_5px_#00ff8880]" />
            ))}
        </div>
    )
}

function KPICard({ label, value, color, icon, trend, sub, isUptime }) {
    const [displayValue, setDisplayValue] = useState(0)

    useEffect(() => {
        if (isUptime) return
        const target = parseInt(value) || 0
        let current = 0
        const step = Math.ceil(target / 20) || 1
        const timer = setInterval(() => {
            current += step
            if (current >= target) {
                setDisplayValue(target)
                clearInterval(timer)
            } else {
                setDisplayValue(current)
            }
        }, 50)
        return () => clearInterval(timer)
    }, [value, isUptime])

    return (
        <motion.div
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            className="bg-[#0d1628] border border-[#1a2744] h-[110px] rounded-lg p-5 relative overflow-hidden flex flex-col justify-between"
            style={{ borderLeft: `4px solid ${color}` }}
        >
            {/* Background Gradient */}
            <div className="absolute inset-0 bg-gradient-to-r from-transparent to-transparent opacity-10" style={{ backgroundImage: `linear-gradient(to right, ${color}20, transparent)` }} />

            <div className="flex justify-between items-start z-10">
                <div className="flex flex-col">
                    <span className="text-[9px] font-bold text-[#78909c] uppercase tracking-[0.2em] mb-1">{label}</span>
                    <h3 className={`text-3xl font-bold rajdhani tracking-tighter transition-all ${isUptime ? 'text-[#00ff88]' : 'text-white'}`}>
                        {isUptime ? value : displayValue}
                    </h3>
                </div>
                <div className="text-2xl opacity-40 group-hover:opacity-100 transition-opacity" style={{ color: color }}>
                    {icon}
                </div>
            </div>

            <div className="flex items-center justify-between z-10">
                <div className="flex items-center gap-2">
                    {isUptime ? (
                        <div className="flex items-center gap-1.5">
                            <div className="w-1.5 h-1.5 rounded-full bg-[#00ff88] animate-pulse" />
                            <span className="text-[9px] font-bold text-[#78909c] uppercase tracking-widest">Fully Operational</span>
                        </div>
                    ) : (
                        <>
                            <span className={`text-[10px] font-bold tajdhani ${trend > 0 ? 'text-[#ff1744]' : 'text-[#00ff88]'}`}>
                                {trend > 0 ? '▲' : '▼'} {Math.abs(trend)}%
                            </span>
                            <span className="text-[9px] text-[#37474f] font-bold uppercase tracking-widest">{sub}</span>
                        </>
                    )}
                </div>

                {label === 'AGENTS ACTIVE' ? <StatusDots /> : <Sparkline color={color} />}
            </div>
        </motion.div>
    )
}

export default function KPICards({ stats }) {
    const [uptime, setUptime] = useState("00:00:00")

    useEffect(() => {
        const start = Date.now()
        const timer = setInterval(() => {
            const diff = Date.now() - start
            const h = Math.floor(diff / 3600000).toString().padStart(2, '0')
            const m = Math.floor((diff % 3600000) / 60000).toString().padStart(2, '0')
            const s = Math.floor((diff % 60000) / 1000).toString().padStart(2, '0')
            setUptime(`${h}:${m}:${s}`)
        }, 1000)
        return () => clearInterval(timer)
    }, [])

    return (
        <div className="grid grid-cols-4 gap-3 w-full">
            <KPICard
                label="Threats Detected"
                value={stats.total}
                color="#ff1744"
                icon="🛡️"
                trend={24}
                sub="vs last 24h"
            />
            <KPICard
                label="Auto Blocked"
                value={stats.blocked}
                color="#00e5ff"
                icon="🚫"
                trend={-12}
                sub="Security Efficiency"
            />
            <KPICard
                label="Agents Active"
                value={stats.agents}
                color="#aa00ff"
                icon="🤖"
                trend={100}
                sub="fully operational"
            />
            <KPICard
                label="System Uptime"
                value={uptime}
                color="#00ff88"
                icon="⌛"
                trend={0.1}
                sub="real-time clock"
                isUptime
            />
        </div>
    )
}
