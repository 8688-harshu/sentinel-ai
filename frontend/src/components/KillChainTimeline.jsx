import { useState } from 'react'
import { motion } from 'framer-motion'
import { killChainStages } from '../mockData'

const SEVERITY_COLORS = { 0: '#374151', 1: '#eab308', 2: '#f97316', 3: '#ef4444', 4: '#a855f7' }

export default function KillChainTimeline({ onStageClick }) {
    const [activeStage, setActiveStage] = useState(null)
    const [hoveredStage, setHoveredStage] = useState(null)

    const maxAlerts = Math.max(...killChainStages.map(s => s.alerts), 1)

    return (
        <div className="w-full bg-gray-900/60 backdrop-blur rounded-xl border border-gray-800 p-4">
            <div className="flex items-center justify-between mb-4">
                <h2 className="text-white font-bold text-sm tracking-widest uppercase">
                    ⚔️ MITRE ATT&CK Kill Chain
                </h2>
                <span className="text-xs text-gray-500 font-mono">
                    {killChainStages.filter(s => s.active).length} / {killChainStages.length} stages active
                </span>
            </div>

            {/* Timeline Track */}
            <div className="relative flex items-end gap-1 overflow-x-auto pb-2">
                {/* Connection line */}
                <div className="absolute top-12 left-0 right-0 h-0.5 bg-gradient-to-r from-gray-700 via-orange-500/50 to-gray-700 z-0" />

                {killChainStages.map((stage, i) => {
                    const isActive = stage.active
                    const isSelected = activeStage?.id === stage.id
                    const isHovered = hoveredStage === stage.id
                    const alertColor = stage.alerts >= 3 ? '#ef4444' : stage.alerts >= 1 ? '#f97316' : '#374151'

                    return (
                        <motion.div
                            key={stage.id}
                            initial={{ opacity: 0, y: 20 }}
                            animate={{ opacity: 1, y: 0 }}
                            transition={{ delay: i * 0.05 }}
                            className="relative z-10 flex-shrink-0 flex flex-col items-center cursor-pointer group"
                            style={{ minWidth: 80 }}
                            onClick={() => {
                                setActiveStage(isSelected ? null : stage)
                                onStageClick?.(stage)
                            }}
                            onMouseEnter={() => setHoveredStage(stage.id)}
                            onMouseLeave={() => setHoveredStage(null)}
                        >
                            {/* Alert count bar */}
                            <div className="w-full px-1 mb-2 flex flex-col items-center">
                                {stage.alerts > 0 && (
                                    <motion.div
                                        initial={{ height: 0 }}
                                        animate={{ height: `${(stage.alerts / maxAlerts) * 48}px` }}
                                        className="w-8 rounded-t-sm"
                                        style={{ background: alertColor, boxShadow: `0 0 8px ${alertColor}60` }}
                                    />
                                )}
                                {stage.alerts > 0 && (
                                    <span className="text-xs font-bold mt-0.5" style={{ color: alertColor }}>
                                        {stage.alerts}
                                    </span>
                                )}
                            </div>

                            {/* Node circle */}
                            <motion.div
                                animate={{
                                    boxShadow: isActive
                                        ? `0 0 16px ${alertColor}, 0 0 32px ${alertColor}40`
                                        : 'none',
                                    scale: isHovered || isSelected ? 1.2 : 1,
                                }}
                                className="w-10 h-10 rounded-full flex items-center justify-center text-lg border-2 transition-all"
                                style={{
                                    background: isActive ? alertColor + '20' : '#1f2937',
                                    borderColor: isActive ? alertColor : '#374151',
                                }}
                            >
                                {stage.icon}
                            </motion.div>

                            {/* Connector arrow */}
                            {i < killChainStages.length - 1 && (
                                <div className="absolute right-0 top-[68px] translate-x-full -translate-y-1/2 text-gray-600 text-xs z-10">›</div>
                            )}

                            {/* Stage name */}
                            <p className="text-center mt-2 leading-tight"
                                style={{ fontSize: 9, color: isActive ? '#e2e8f0' : '#6b7280', maxWidth: 72 }}>
                                {stage.name}
                            </p>
                            <p className="font-mono mt-0.5" style={{ fontSize: 8, color: '#4b5563' }}>
                                {stage.technique}
                            </p>
                        </motion.div>
                    )
                })}
            </div>

            {/* Selected Stage Detail */}
            {activeStage && (
                <motion.div
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: 'auto' }}
                    exit={{ opacity: 0, height: 0 }}
                    className="mt-4 pt-4 border-t border-gray-700"
                >
                    <div className="flex items-center gap-3 mb-2">
                        <span className="text-2xl">{activeStage.icon}</span>
                        <div>
                            <h3 className="text-white font-bold">{activeStage.name}</h3>
                            <p className="text-gray-400 text-xs font-mono">{activeStage.technique}</p>
                        </div>
                        <span className={`ml-auto text-xs font-bold px-2 py-1 rounded ${activeStage.active ? 'bg-red-500/20 text-red-400' : 'bg-gray-700 text-gray-400'}`}>
                            {activeStage.active ? '🔴 ACTIVE' : '⚫ DORMANT'}
                        </span>
                    </div>
                    {activeStage.alerts > 0 ? (
                        <div className="space-y-1">
                            {[...Array(activeStage.alerts)].map((_, j) => (
                                <div key={j} className="flex items-center gap-2 bg-gray-800/60 rounded px-3 py-1.5 text-xs">
                                    <span className="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse" />
                                    <span className="text-gray-300 font-mono">Alert #{j + 1}: {activeStage.name} technique detected on {['WEB-SRV-01', 'DB-SRV-02', 'AD-DC-01'][j % 3]}</span>
                                </div>
                            ))}
                        </div>
                    ) : (
                        <p className="text-gray-500 text-xs">No active alerts for this stage.</p>
                    )}
                </motion.div>
            )}
        </div>
    )
}
