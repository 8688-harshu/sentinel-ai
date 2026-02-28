import React from 'react'
import { Activity, Shield, Cpu, Database, Wifi } from 'lucide-react'

export default function StatusBar({ stats, connected }) {
    return (
        <footer className="h-7 bg-bg-deep border-t border-border-dim flex items-center px-6 shrink-0 justify-between font-mono text-[9px] font-bold text-text-dim z-[1000] relative backdrop-blur-md">
            {/* System Identifier */}
            <div className="flex items-center gap-6">
                <div className="flex items-center gap-2">
                    <Activity size={10} className="text-cyan-prime" />
                    <span className="tracking-widest">SNTL-NODE-01</span>
                </div>
                <div className="h-3 w-px bg-border-dim" />
                <div className="flex items-center gap-2">
                    <span className="opacity-50">LOCATION:</span>
                    <span className="text-white">EDR_EDGE_SERVER</span>
                </div>
            </div>

            {/* Global Telemetry Metrics */}
            <div className="flex items-center gap-10">
                <div className="flex items-center gap-2 group">
                    <Shield size={10} className="text-red-prime opacity-50 group-hover:opacity-100" />
                    <span className="opacity-50 uppercase">Alert_Buffer:</span>
                    <span className="text-white font-black">{stats.total}</span>
                </div>
                <div className="flex items-center gap-2 group">
                    <Cpu size={10} className="text-cyan-prime opacity-50 group-hover:opacity-100" />
                    <span className="opacity-50 uppercase">Active_Sentinels:</span>
                    <span className="text-white font-black">{stats.agentsActive}/05</span>
                </div>
                <div className="flex items-center gap-2 group">
                    <Database size={10} className="text-green-prime opacity-50 group-hover:opacity-100" />
                    <span className="opacity-50 uppercase">Storage_Link:</span>
                    <span className="text-green-prime font-black font-display">NOMINAL</span>
                </div>
            </div>

            {/* Connectivity Matrix */}
            <div className="flex items-center gap-6">
                <div className="flex items-center gap-2 px-2 py-0.5 rounded bg-white/5 border border-white/10">
                    <Wifi size={10} className={connected ? 'text-green-prime' : 'text-red-prime'} />
                    <span className={connected ? 'text-white' : 'text-red-prime'}>
                        {connected ? 'LINK_ESTABLISHED' : 'LINK_TIMEOUT'}
                    </span>
                </div>
                <div className="flex items-center gap-1 opacity-40">
                    <span className="font-display">v</span>
                    <span>3.4.0L-S</span>
                </div>
            </div>
        </footer>
    )
}

