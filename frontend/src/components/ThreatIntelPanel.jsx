import { useState } from 'react'
import { motion } from 'framer-motion'
import { threatIntelIOCs } from '../mockData'

const SOURCE_COLORS = {
    'Feodo': { bg: '#ef4444', text: '#fca5a5', border: '#ef444440' },
    'URLhaus': { bg: '#f97316', text: '#fdba74', border: '#f9731640' },
    'MalBazaar': { bg: '#a855f7', text: '#d8b4fe', border: '#a855f740' },
    'OTX': { bg: '#22c55e', text: '#86efac', border: '#22c55e40' },
    'Manual': { bg: '#3b82f6', text: '#93c5fd', border: '#3b82f640' },
    'VirusTotal': { bg: '#06b6d4', text: '#67e8f9', border: '#06b6d440' },
}

const TYPE_ICONS = { IP: '🌐', URL: '🔗', Hash: '#️⃣', Domain: '🏠' }

function ConfidenceMeter({ value }) {
    const color = value >= 90 ? '#ef4444' : value >= 70 ? '#f97316' : '#eab308'
    return (
        <div className="flex items-center gap-2">
            <div className="w-20 h-1.5 bg-gray-700 rounded-full overflow-hidden">
                <motion.div
                    initial={{ width: 0 }}
                    animate={{ width: `${value}%` }}
                    transition={{ duration: 0.8 }}
                    className="h-full rounded-full"
                    style={{ background: color, boxShadow: `0 0 6px ${color}` }}
                />
            </div>
            <span className="text-xs font-mono font-bold" style={{ color }}>{value}%</span>
        </div>
    )
}

export default function ThreatIntelPanel() {
    const [iocs, setIOCs] = useState(threatIntelIOCs)
    const [blockedIds, setBlockedIds] = useState([])
    const [filterSource, setFilterSource] = useState('All')

    const handleBlock = (id) => {
        setBlockedIds(prev => [...prev, id])
        // In production: POST /api/remediation/block
    }

    const sources = ['All', ...new Set(iocs.map(i => i.source))]
    const filtered = filterSource === 'All' ? iocs : iocs.filter(i => i.source === filterSource)

    return (
        <div className="flex flex-col h-full bg-gray-950 rounded-xl border border-gray-800 overflow-hidden">
            {/* Header */}
            <div className="px-4 py-3 border-b border-gray-800 bg-gray-900/80 backdrop-blur flex-shrink-0">
                <div className="flex items-center justify-between mb-2">
                    <h2 className="text-white font-bold text-sm tracking-wide">
                        🛡️ Threat Intel Feed
                    </h2>
                    <div className="flex items-center gap-2">
                        <span className="inline-block w-2 h-2 rounded-full bg-green-500 animate-pulse" />
                        <span className="text-xs text-gray-400">Live</span>
                    </div>
                </div>
                {/* Source filter pills */}
                <div className="flex gap-1.5 flex-wrap">
                    {sources.map(src => {
                        const sc = SOURCE_COLORS[src]
                        return (
                            <button
                                key={src}
                                onClick={() => setFilterSource(src)}
                                className="text-xs px-2 py-0.5 rounded-full font-mono transition-all"
                                style={filterSource === src ? {
                                    background: sc ? sc.bg + '25' : '#374151',
                                    color: sc ? sc.text : '#e2e8f0',
                                    border: `1px solid ${sc ? sc.border : '#4b5563'}`,
                                } : {
                                    background: 'transparent',
                                    color: '#6b7280',
                                    border: '1px solid transparent',
                                }}
                            >
                                {src}
                            </button>
                        )
                    })}
                </div>
            </div>

            {/* IOC List */}
            <div className="flex-1 overflow-y-auto divide-y divide-gray-800/40">
                {filtered.map((ioc, i) => {
                    const sc = SOURCE_COLORS[ioc.source] || SOURCE_COLORS['Manual']
                    const isBlocked = blockedIds.includes(ioc.id)

                    return (
                        <motion.div
                            key={ioc.id}
                            initial={{ opacity: 0, x: -10 }}
                            animate={{ opacity: 1, x: 0 }}
                            transition={{ delay: i * 0.06 }}
                            className={`px-4 py-3 hover:bg-gray-900/60 transition-all ${isBlocked ? 'opacity-40' : ''}`}
                        >
                            <div className="flex items-start justify-between gap-2">
                                <div className="min-w-0 flex-1">
                                    {/* IOC Value */}
                                    <div className="flex items-center gap-2 mb-1">
                                        <span className="text-sm">{TYPE_ICONS[ioc.type] || '⚠️'}</span>
                                        <code className="text-xs text-gray-200 font-mono truncate">{ioc.value}</code>
                                    </div>

                                    {/* Tags + source */}
                                    <div className="flex items-center gap-2 flex-wrap">
                                        <span
                                            className="text-xs px-1.5 py-0.5 rounded font-mono font-bold"
                                            style={{ background: sc.bg + '20', color: sc.text, border: `1px solid ${sc.border}` }}
                                        >
                                            {ioc.source}
                                        </span>
                                        {ioc.tags.map(tag => (
                                            <span key={tag} className="text-xs px-1.5 py-0.5 rounded bg-gray-800 text-gray-400">
                                                {tag}
                                            </span>
                                        ))}
                                        <span className="text-xs text-gray-600 ml-auto">{ioc.ts}</span>
                                    </div>

                                    {/* Confidence */}
                                    <div className="mt-1.5">
                                        <ConfidenceMeter value={ioc.confidence} />
                                    </div>
                                </div>

                                {/* Block button */}
                                <button
                                    onClick={() => handleBlock(ioc.id)}
                                    disabled={isBlocked}
                                    className={`flex-shrink-0 text-xs px-3 py-1.5 rounded-lg font-bold transition-all ${isBlocked
                                            ? 'bg-gray-700 text-gray-500 cursor-not-allowed'
                                            : 'bg-red-500/20 text-red-400 border border-red-500/40 hover:bg-red-500/40'
                                        }`}
                                >
                                    {isBlocked ? '✓ Blocked' : '⛔ Block'}
                                </button>
                            </div>
                        </motion.div>
                    )
                })}
            </div>

            {/* Footer stats */}
            <div className="px-4 py-2 border-t border-gray-800 flex-shrink-0 flex gap-4 text-xs text-gray-500">
                <span>Total: <span className="text-white font-bold">{iocs.length}</span></span>
                <span>Blocked: <span className="text-red-400 font-bold">{blockedIds.length}</span></span>
                <span className="ml-auto">TIP DB: <span className="text-green-400">2,298 IOCs</span></span>
            </div>
        </div>
    )
}
