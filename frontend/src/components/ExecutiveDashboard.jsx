import { motion } from 'framer-motion'
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer } from 'recharts'
import { executiveMetrics } from '../mockData'

const SEV_STYLES = {
    CRITICAL: { bg: '#7f1d1d', text: '#fca5a5', dot: '#ef4444' },
    HIGH: { bg: '#7c2d12', text: '#fdba74', dot: '#f97316' },
    MEDIUM: { bg: '#713f12', text: '#fde68a', dot: '#eab308' },
}

function ScoreGauge({ score }) {
    const color = score >= 80 ? '#22c55e' : score >= 60 ? '#f97316' : '#ef4444'
    const angle = (score / 100) * 180 - 90  // -90° to +90°
    const rad = (angle * Math.PI) / 180
    const r = 60
    const cx = 80, cy = 80
    const x = cx + r * Math.cos(rad)
    const y = cy + r * Math.sin(rad)

    return (
        <div className="flex flex-col items-center">
            <svg width={160} height={100} viewBox="0 0 160 100">
                {/* Background arc (semi-circle) */}
                <path d="M 20 80 A 60 60 0 0 1 140 80" fill="none" stroke="#1f2937" strokeWidth={12} strokeLinecap="round" />
                {/* Score arc */}
                <motion.path
                    d="M 20 80 A 60 60 0 0 1 140 80"
                    fill="none"
                    stroke={color}
                    strokeWidth={12}
                    strokeLinecap="round"
                    strokeDasharray={`${score * 1.885} 188.5`}
                    style={{ filter: `drop-shadow(0 0 6px ${color})` }}
                    initial={{ strokeDasharray: '0 188.5' }}
                    animate={{ strokeDasharray: `${score * 1.885} 188.5` }}
                    transition={{ duration: 1.5, ease: 'easeOut' }}
                />
                {/* Needle */}
                <motion.line
                    x1={cx} y1={cy}
                    x2={x} y2={y}
                    stroke={color}
                    strokeWidth={2.5}
                    strokeLinecap="round"
                    initial={{ rotate: -90 }}
                    animate={{ rotate: angle }}
                    transformOrigin={`${cx}px ${cy}px`}
                />
                <circle cx={cx} cy={cy} r={5} fill={color} />
                <text x={cx} y={cy + 22} textAnchor="middle" fill={color} fontSize={24} fontWeight="bold" fontFamily="monospace">{score}</text>
                <text x={cx} y={cy + 36} textAnchor="middle" fill="#6b7280" fontSize={10}>Security Score</text>
            </svg>
        </div>
    )
}

function KPICard({ label, value, sub, color, icon }) {
    return (
        <motion.div
            whileHover={{ scale: 1.03, y: -2 }}
            className="bg-gray-900/80 rounded-xl border border-gray-800 p-4 flex flex-col"
            style={{ boxShadow: `0 0 20px ${color}15` }}
        >
            <div className="flex items-center justify-between mb-2">
                <span className="text-gray-500 text-xs uppercase tracking-widest">{label}</span>
                <span className="text-2xl">{icon}</span>
            </div>
            <span className="text-2xl font-bold font-mono" style={{ color }}>{value}</span>
            {sub && <span className="text-xs text-gray-500 mt-1">{sub}</span>}
        </motion.div>
    )
}

export default function ExecutiveDashboard() {
    const m = executiveMetrics
    const scoreColor = m.securityScore >= 80 ? '#22c55e' : m.securityScore >= 60 ? '#f97316' : '#ef4444'

    return (
        <div className="space-y-5 p-1">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-2xl font-bold text-white">Executive Security Dashboard</h1>
                    <p className="text-gray-400 text-sm">Real-time posture overview • {new Date().toLocaleDateString('en-US', { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' })}</p>
                </div>
                <button
                    onClick={() => window.print()}
                    className="px-4 py-2 rounded-xl bg-blue-500/20 text-blue-400 border border-blue-500/30 text-sm font-bold hover:bg-blue-500/30 transition-all flex items-center gap-2 active:scale-95"
                >
                    📄 Export PDF Report
                </button>
            </div>

            {/* Score + KPIs */}
            <div className="flex gap-4">
                {/* Gauge */}
                <div className="bg-gray-900/80 rounded-xl border border-gray-800 p-4 flex flex-col items-center justify-center"
                    style={{ boxShadow: `0 0 30px ${scoreColor}20`, minWidth: 170 }}>
                    <ScoreGauge score={m.securityScore} />
                    <span className="text-xs text-gray-500 mt-1">
                        {m.securityScore >= 80 ? '🟢 Good' : m.securityScore >= 60 ? '🟡 Fair' : '🔴 Critical'}
                    </span>
                </div>

                {/* KPIs Grid */}
                <div className="grid grid-cols-2 gap-3 flex-1">
                    <KPICard label="Incidents Today" value={m.incidentsToday} icon="🚨" color="#ef4444" sub="+3 vs yesterday" />
                    <KPICard label="MTTR" value={m.mttr} icon="⏱️" color="#3b82f6" sub="Mean time to respond" />
                    <KPICard label="Threats Blocked" value={m.threatsBlocked} icon="🛡️" color="#22c55e" sub="Last 24h" />
                    <KPICard label="Honeytokens Active" value={m.honeytokensActive} icon="🍯" color="#f97316" sub="3 triggered today" />
                </div>
            </div>

            {/* Risk Trend */}
            <div className="bg-gray-900/80 rounded-xl border border-gray-800 p-4">
                <h3 className="text-white font-bold text-sm mb-3">📈 Security Score — 7 Day Trend</h3>
                <ResponsiveContainer width="100%" height={120}>
                    <AreaChart data={m.riskTrend} margin={{ top: 5, right: 5, left: -20, bottom: 0 }}>
                        <defs>
                            <linearGradient id="scoreGrad" x1="0" y1="0" x2="0" y2="1">
                                <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3} />
                                <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                            </linearGradient>
                        </defs>
                        <XAxis dataKey="day" tick={{ fill: '#6b7280', fontSize: 11 }} axisLine={false} tickLine={false} />
                        <YAxis tick={{ fill: '#6b7280', fontSize: 11 }} axisLine={false} tickLine={false} domain={[40, 100]} />
                        <Tooltip
                            contentStyle={{ background: '#111827', border: '1px solid #374151', borderRadius: 8 }}
                            labelStyle={{ color: '#9ca3af' }}
                            itemStyle={{ color: '#3b82f6' }}
                        />
                        <Area type="monotone" dataKey="score" stroke="#3b82f6" strokeWidth={2}
                            fill="url(#scoreGrad)" dot={{ fill: '#3b82f6', r: 4 }} />
                    </AreaChart>
                </ResponsiveContainer>
            </div>

            {/* Incident Summaries */}
            <div className="bg-gray-900/80 rounded-xl border border-gray-800 p-4">
                <h3 className="text-white font-bold text-sm mb-3">📋 Incident Summaries (Plain English)</h3>
                <div className="space-y-2">
                    {m.incidents.map((inc, i) => {
                        const st = SEV_STYLES[inc.severity]
                        return (
                            <motion.div key={i} initial={{ opacity: 0, x: -10 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: i * 0.1 }}
                                className="flex items-start gap-3 p-3 rounded-lg"
                                style={{ background: st.bg + '40', border: `1px solid ${st.dot}30` }}>
                                <div className="mt-0.5 w-2 h-2 rounded-full flex-shrink-0" style={{ background: st.dot, boxShadow: `0 0 6px ${st.dot}` }} />
                                <div>
                                    <span className="text-xs font-bold font-mono" style={{ color: st.text }}>[{inc.severity}] </span>
                                    <span className="text-gray-200 text-sm">{inc.summary}</span>
                                    <p className="text-gray-500 text-xs mt-0.5">{inc.time}</p>
                                </div>
                            </motion.div>
                        )
                    })}
                </div>
            </div>
        </div>
    )
}
