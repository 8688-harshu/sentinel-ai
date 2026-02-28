import { useState } from 'react'
import { ComposableMap, Geographies, Geography, Marker } from 'react-simple-maps'
import { motion, AnimatePresence } from 'framer-motion'
import { attackerLocations } from '../mockData'

const GEO_URL = 'https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json'

const HONEYTOKENS = [
    { id: 'h1', label: 'credentials.env', lat: 37.7749, lng: -122.4194 },  // SF HQ
    { id: 'h2', label: '/api/v2/admin', lat: 51.5074, lng: -0.1278 },  // London
]

function PulseDot({ lat, lng, color, score }) {
    return (
        <Marker coordinates={[lng, lat]}>
            <g>
                {[1, 2, 3].map(i => (
                    <motion.circle key={i} r={i * 6} fill="none" stroke={color} strokeWidth={0.8}
                        animate={{ r: [i * 6, i * 14], opacity: [0.8, 0] }}
                        transition={{ duration: 2, repeat: Infinity, delay: i * 0.4, ease: 'easeOut' }}
                    />
                ))}
                <circle r={5} fill={color} stroke="#000" strokeWidth={1} style={{ filter: `drop-shadow(0 0 4px ${color})` }} />
            </g>
        </Marker>
    )
}

export default function DeceptionMap() {
    const [hoveredAttacker, setHoveredAttacker] = useState(null)
    const [heatmapMode, setHeatmapMode] = useState(false)

    const getColor = (score) => {
        if (score >= 90) return '#ef4444'
        if (score >= 70) return '#f97316'
        return '#eab308'
    }

    return (
        <div className="relative w-full bg-gray-950 rounded-xl border border-gray-800 overflow-hidden">
            {/* Controls */}
            <div className="absolute top-3 left-3 z-10 flex gap-2">
                <button
                    onClick={() => setHeatmapMode(false)}
                    className={`text-xs px-3 py-1.5 rounded-lg transition-all ${!heatmapMode ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/40' : 'bg-gray-800/80 text-gray-500'}`}
                >
                    Live Attacks
                </button>
                <button
                    onClick={() => setHeatmapMode(true)}
                    className={`text-xs px-3 py-1.5 rounded-lg transition-all ${heatmapMode ? 'bg-orange-500/20 text-orange-400 border border-orange-500/40' : 'bg-gray-800/80 text-gray-500'}`}
                >
                    Heatmap
                </button>
            </div>

            {/* Stats */}
            <div className="absolute top-3 right-3 z-10 flex gap-2">
                <div className="bg-gray-900/80 backdrop-blur rounded-lg px-3 py-1.5 text-xs text-red-400 border border-red-500/20">
                    🔴 {attackerLocations.length} Active Attackers
                </div>
                <div className="bg-gray-900/80 backdrop-blur rounded-lg px-3 py-1.5 text-xs text-blue-400 border border-blue-500/20">
                    🍯 {HONEYTOKENS.length} Honeytokens
                </div>
            </div>

            {/* Map */}
            <ComposableMap
                projection="geoMercator"
                projectionConfig={{ scale: 140 }}
                style={{ width: '100%', height: '100%', minHeight: 320 }}
            >
                <Geographies geography={GEO_URL}>
                    {({ geographies }) =>
                        geographies.map(geo => (
                            <Geography
                                key={geo.rsmKey}
                                geography={geo}
                                fill={heatmapMode ? '#1a1a2e' : '#111827'}
                                stroke="#1f2937"
                                strokeWidth={0.3}
                                style={{ outline: 'none' }}
                            />
                        ))
                    }
                </Geographies>

                {/* Attack lines: attacker → nearest honeytoken */}
                {!heatmapMode && attackerLocations.map(atk => (
                    <Marker key={`line-${atk.id}`} coordinates={[atk.lng, atk.lat]}>
                        <motion.line
                            x1={0} y1={0}
                            x2={(HONEYTOKENS[0].lng - atk.lng) * 1.4}
                            y2={(HONEYTOKENS[0].lat - atk.lat) * 1.4}
                            stroke={getColor(atk.threat_score) + '60'}
                            strokeWidth={0.8}
                            strokeDasharray="4 4"
                            animate={{ strokeDashoffset: [0, -20] }}
                            transition={{ duration: 2, repeat: Infinity, ease: 'linear' }}
                        />
                    </Marker>
                ))}

                {/* Honeytoken markers */}
                {HONEYTOKENS.map(h => (
                    <Marker key={h.id} coordinates={[h.lng, h.lat]}>
                        <motion.rect
                            x={-8} y={-8} width={16} height={16}
                            rx={3}
                            fill="#3b82f6"
                            fillOpacity={0.25}
                            stroke="#3b82f6"
                            strokeWidth={1.5}
                            animate={{ opacity: [0.5, 1, 0.5] }}
                            transition={{ duration: 2, repeat: Infinity }}
                        />
                        <text fontSize={8} fill="#93bbfc" textAnchor="middle" dy={20} fontFamily="monospace">{h.label}</text>
                    </Marker>
                ))}

                {/* Attacker dots */}
                {attackerLocations.map(atk => (
                    <g key={atk.id} onMouseEnter={() => setHoveredAttacker(atk)} onMouseLeave={() => setHoveredAttacker(null)} style={{ cursor: 'pointer' }}>
                        <PulseDot lat={atk.lat} lng={atk.lng} color={getColor(atk.threat_score)} score={atk.threat_score} />
                    </g>
                ))}
            </ComposableMap>

            {/* Attacker Popup */}
            <AnimatePresence>
                {hoveredAttacker && (
                    <motion.div
                        initial={{ opacity: 0, scale: 0.9 }}
                        animate={{ opacity: 1, scale: 1 }}
                        exit={{ opacity: 0, scale: 0.9 }}
                        className="absolute bottom-4 left-4 z-20 bg-gray-900/95 backdrop-blur border border-gray-700 rounded-xl p-4 w-64"
                        style={{ borderColor: getColor(hoveredAttacker.threat_score) + '60' }}
                    >
                        <div className="flex items-center justify-between mb-2">
                            <span className="font-mono text-sm text-white">{hoveredAttacker.ip}</span>
                            <span className="text-xs font-bold px-2 py-0.5 rounded" style={{ background: getColor(hoveredAttacker.threat_score) + '30', color: getColor(hoveredAttacker.threat_score) }}>
                                Score {hoveredAttacker.threat_score}
                            </span>
                        </div>
                        <div className="space-y-1.5">
                            {[
                                ['🌍 Country', hoveredAttacker.country],
                                ['🏢 ISP', hoveredAttacker.isp],
                                ['🔧 Tool', hoveredAttacker.tool],
                                ['📍 Phase', hoveredAttacker.phase],
                            ].map(([label, value]) => (
                                <div key={label} className="flex justify-between text-xs">
                                    <span className="text-gray-500">{label}</span>
                                    <span className="text-gray-200">{value}</span>
                                </div>
                            ))}
                        </div>
                    </motion.div>
                )}
            </AnimatePresence>
        </div>
    )
}
