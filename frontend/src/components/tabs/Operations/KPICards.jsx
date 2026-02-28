import React, { useState, useEffect } from 'react'
import { motion } from 'framer-motion'
import { ShieldAlert, Ban, Zap, Clock, TrendingUp, TrendingDown, Activity } from 'lucide-react'

function Sparkline({ color, values = [30, 45, 35, 55, 40, 65, 50, 75, 60] }) {
    const points = values.map((v, i) => `${i * (100 / (values.length - 1))},${100 - v}`).join(' L ')
    return (
        <svg className="w-20 h-8 overflow-visible opacity-50" viewBox="0 0 100 100" preserveAspectRatio="none">
            <path
                d={`M 0,${100 - values[0]} L ${points}`}
                fill="none"
                stroke={color}
                strokeWidth="4"
                strokeLinecap="round"
                strokeLinejoin="round"
                className="animate-fadeIn"
            />
            {/* Area under the path */}
            <path
                d={`M 0,${100 - values[0]} L ${points} L 100,100 L 0,100 Z`}
                fill={`url(#gradient-${color.replace('#', '')})`}
                className="opacity-20"
            />
            <defs>
                <linearGradient id={`gradient-${color.replace('#', '')}`} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={color} stopOpacity="1" />
                    <stop offset="100%" stopColor={color} stopOpacity="0" />
                </linearGradient>
            </defs>
        </svg>
    )
}

function MiniGauge({ color, value, label }) {
    return (
        <div className="flex flex-col items-center gap-1">
            <div className="relative w-12 h-12 flex items-center justify-center">
                <svg className="w-full h-full -rotate-90">
                    <circle cx="24" cy="24" r="20" fill="none" stroke="rgba(255,255,255,0.05)" strokeWidth="4" />
                    <circle
                        cx="24" cy="24" r="20" fill="none"
                        stroke={color} strokeWidth="4"
                        strokeDasharray={125}
                        strokeDashoffset={125 - (125 * value) / 100}
                        strokeLinecap="round"
                        className="transition-all duration-1000 ease-out"
                    />
                </svg>
                <span className="absolute font-mono text-[10px] font-bold text-white">{value}%</span>
            </div>
            <span className="text-[8px] font-mono font-bold text-text-dim text-center uppercase tracking-tighter">{label}</span>
        </div>
    )
}

function Card({ label, value, color, icon: Icon, trend, sub, isUptime }) {
    const [displayValue, setDisplayValue] = useState(0)

    useEffect(() => {
        if (isUptime) return
        const target = parseInt(value) || 0
        let start = 0
        const duration = 2000
        const increment = target / (duration / 16)

        const timer = setInterval(() => {
            start += increment
            if (start >= target) {
                setDisplayValue(target)
                clearInterval(timer)
            } else {
                setDisplayValue(Math.floor(start))
            }
        }, 16)
        return () => clearInterval(timer)
    }, [value, isUptime])

    return (
        <motion.div
            className="flex-1 soc-panel rounded-lg p-5 flex flex-col justify-between group"
            initial={{ opacity: 0, scale: 0.95 }}
            animate={{ opacity: 1, scale: 1 }}
        >
            <div className="flex justify-between items-start">
                <div className="space-y-1">
                    <div className="flex items-center gap-2">
                        <div className={`w-1 h-3 rounded-full`} style={{ backgroundColor: color }} />
                        <span className="text-[10px] font-mono font-extrabold text-[#64748b] uppercase tracking-tactical">{label}</span>
                    </div>
                    <div className="flex items-center gap-2">
                        <Icon size={14} className="opacity-50" style={{ color: color }} />
                        <span className="text-[9px] font-bold text-[#445577] uppercase">{sub}</span>
                    </div>
                </div>
                <Activity size={12} className="text-white/10 group-hover:text-cyan-prime/30 transition-colors" />
            </div>

            <div className="flex items-end justify-between mt-4">
                <div className="space-y-0">
                    <h3 className={`text-4xl font-display font-extrabold tracking-tighter ${isUptime ? 'text-green-prime' : 'text-white'}`}>
                        {isUptime ? value : displayValue}
                    </h3>
                    {trend !== undefined && (
                        <div className={`flex items-center gap-1 text-[10px] font-bold ${trend > 0 ? 'text-red-prime' : 'text-green-prime'}`}>
                            {trend > 0 ? <TrendingUp size={10} /> : <TrendingDown size={10} />}
                            <span>{Math.abs(trend)}% SENSITIVITY</span>
                        </div>
                    )}
                </div>

                {isUptime ? (
                    <MiniGauge color="#00ffaa" value={98} label="Stability" />
                ) : (
                    <div className="w-16 h-8 opacity-20 group-hover:opacity-40 transition-opacity">
                        <svg className="w-full h-full" viewBox="0 0 100 40">
                            <path d="M 0 35 Q 10 5, 20 30 T 40 20 T 60 35 T 80 10 T 100 30" fill="none" stroke={color} strokeWidth="3" />
                        </svg>
                    </div>
                )}
            </div>
        </motion.div>
    )
}

const BOOT_TIME = Date.now();

export default function KPICards({ stats }) {
    const [uptime, setUptime] = useState("00:00:00")

    useEffect(() => {
        const timer = setInterval(() => {
            const diff = Date.now() - BOOT_TIME
            const h = Math.floor(diff / 3600000).toString().padStart(2, '0')
            const m = Math.floor((diff % 3600000) / 60000).toString().padStart(2, '0')
            const s = Math.floor((diff % 60000) / 1000).toString().padStart(2, '0')
            setUptime(`${h}:${m}:${s}`)
        }, 1000)
        return () => clearInterval(timer)
    }, [])

    return (
        <div className="grid grid-cols-4 gap-4 w-full h-[140px] shrink-0">
            <Card
                label="Total Alerts"
                value={stats.total}
                color="#ff1f1f"
                icon={ShieldAlert}
                trend={4.2}
                sub="Live Stream"
            />
            <Card
                label="Threats Blocked"
                value={stats.blocked}
                color="#00faff"
                icon={Ban}
                trend={-2.1}
                sub="Auto-Mitigated"
            />
            <Card
                label="Active Nodes"
                value={stats.agentsActive}
                color="#3b82f6"
                icon={Zap}
                sub="Nodes Ready"
            />
            <Card
                label="System Uptime"
                value={uptime}
                color="#00ffaa"
                icon={Clock}
                isUptime
                sub="Hub Stable"
            />
        </div>
    )
}
