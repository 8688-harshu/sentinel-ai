import React from 'react'
import { motion } from 'framer-motion'
import EmptyState from '../shared/EmptyState'

export default function Deception({ data }) {
    const tokens = data.tokens || []

    return (
        <div className="h-full p-6 flex flex-col gap-6 overflow-hidden">
            <div className="flex items-center justify-between shrink-0">
                <div>
                    <h1 className="text-xl font-black orbitron text-white">DECEPTION OPS MANIFEST</h1>
                    <p className="text-[10px] ibm-mono text-[#ff0033] tracking-widest mt-1 uppercase">Honeytokens deployed and monitoring internal exfiltration</p>
                </div>
                <button
                    onClick={() => data.deployTrap()}
                    className="bg-[#ff0033]/10 border border-[#ff0033]/30 text-[#ff0033] px-4 py-2 rounded text-[11px] font-bold uppercase transition-all hover:bg-[#ff0033] hover:text-white active:scale-95"
                >
                    DEPLOY NEW HONEYTRAP
                </button>
            </div>

            {/* Trap Grid */}
            <div className="flex-1 overflow-y-auto custom-scrollbar pr-2 h-full">
                <div className="grid grid-cols-3 gap-6">
                    {tokens.length > 0 ? tokens.map(token => (
                        <motion.div
                            key={token.id || token.name}
                            initial={{ opacity: 0, scale: 0.95 }}
                            animate={{ opacity: 1, scale: 1 }}
                            className={`
                  bg-[#0a1220] border rounded-md p-5 flex flex-col gap-4 relative overflow-hidden group transition-all
                  ${token.triggered ? 'border-glow-red' : 'border-[#1c2f4a] hover:border-[#2a4a7a]'}
                `}
                        >
                            {token.triggered && (
                                <div className="absolute top-0 left-0 right-0 h-1 bg-[#ff0033] animate-pulse" />
                            )}

                            <div className="flex justify-between items-start">
                                <div className="w-12 h-12 rounded bg-black/40 border border-white/5 flex items-center justify-center text-3xl">
                                    {token.type === 'aws' ? '☁️' : token.type === 'pdf' ? '📄' : '⚙️'}
                                </div>
                                <div className="flex flex-col items-end">
                                    <span className={`text-[9px] font-bold ibm-mono border px-2 py-0.5 rounded-sm ${token.triggered ? 'bg-[#ff0033]/10 text-[#ff0033] border-[#ff0033]' : 'bg-[#39ff14]/10 text-[#39ff14] border-[#39ff14]'}`}>
                                        {token.triggered ? 'TRIGGERED' : 'ARMED'}
                                    </span>
                                    <span className="text-[9px] text-[#445577] mt-1 uppercase font-bold">{token.id || 'TK-001'}</span>
                                </div>
                            </div>

                            <div>
                                <h3 className="text-sm font-bold text-white uppercase mb-1">{token.name || (token.type?.toUpperCase() + '_TRAP')}</h3>
                                <p className="text-[10px] text-[#8899bb] ibm-mono truncate opacity-60">Location: {token.path || '/root/secrets/vault'}</p>
                            </div>

                            <div className="grid grid-cols-2 gap-3 mt-2">
                                <div className="bg-black/20 p-2 rounded">
                                    <span className="block text-[8px] text-[#445577] font-black uppercase mb-1">Alerts</span>
                                    <span className="text-lg font-bold orbitron text-white">{token.triggered ? '1' : '0'}</span>
                                </div>
                                <div className="bg-black/20 p-2 rounded">
                                    <span className="block text-[8px] text-[#445577] font-black uppercase mb-1">Health</span>
                                    <span className="text-lg font-bold orbitron text-[#39ff14]">100%</span>
                                </div>
                            </div>

                            <div className="mt-2 flex gap-2">
                                <button className="flex-1 py-1.5 rounded bg-[#03050a] border border-[#1c2f4a] text-[9px] font-black text-[#445577] uppercase hover:text-white hover:border-white/20 transition-all">Details</button>
                                <button
                                    onClick={() => data.disarmToken(token.id)}
                                    className="flex-1 py-1.5 rounded bg-[#03050a] border border-[#1c2f4a] text-[9px] font-black text-[#ff0033] uppercase hover:bg-[#ff0033]/10 transition-all active:scale-95"
                                >
                                    Disarm
                                </button>
                            </div>
                        </motion.div>
                    )) : (
                        [1, 2, 3, 4, 5, 6].map(i => (
                            <div key={i} className="bg-[#0a1220] border border-[#1c2f4a] border-dashed rounded-md h-[220px] flex flex-col items-center justify-center opacity-20">
                                <span className="text-3xl mb-2">🕸️</span>
                                <span className="text-[10px] font-bold ibm-mono uppercase">Node Available</span>
                            </div>
                        ))
                    )}
                </div>
            </div>

            <div className="h-48 border-t border-[#1c2f4a] bg-[#03050a] p-4 flex gap-6 shrink-0">
                <div className="flex-1">
                    <h4 className="text-[10px] font-black orbitron text-[#8899bb] mb-4 uppercase tracking-[0.2em]">Exfiltration Telemetry</h4>
                    <div className="h-24 flex items-end gap-1">
                        {[20, 45, 10, 80, 50, 20, 100, 30, 40, 10, 50, 40, 60, 20, 10].map((h, i) => (
                            <motion.div
                                key={i}
                                initial={{ height: 0 }}
                                animate={{ height: `${h}%` }}
                                className={`flex-1 rounded-t-sm ${h > 70 ? 'bg-[#ff0033]' : 'bg-[#00fff0]'}`}
                            />
                        ))}
                    </div>
                </div>
                <div className="w-[300px] border-l border-white/5 pl-6 flex flex-col justify-center gap-4">
                    <div className="flex items-center gap-3">
                        <div className="w-10 h-10 rounded bg-[#ff0033]/10 border border-[#ff0033]/30 flex items-center justify-center text-[#ff0033]">⚠️</div>
                        <div>
                            <span className="text-[10px] font-bold text-white uppercase block">High Interaction</span>
                            <span className="text-[9px] text-[#445577] ibm-mono">3 Traps Triggered Globally</span>
                        </div>
                    </div>
                    <div className="flex items-center gap-3">
                        <div className="w-10 h-10 rounded bg-[#39ff14]/10 border border-[#39ff14]/30 flex items-center justify-center text-[#39ff14]">🛡️</div>
                        <div>
                            <span className="text-[10px] font-bold text-white uppercase block">Covert Persistence</span>
                            <span className="text-[9px] text-[#445577] ibm-mono">Baseline Deception Intact</span>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    )
}
