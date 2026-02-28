import React from 'react';
import { Server, Activity, Cpu, Shield, Globe } from 'lucide-react';
import { motion } from 'framer-motion';

const SystemCard = ({ system }) => {
    const isOnline = system.status === 'ONLINE';

    return (
        <motion.div
            initial={{ opacity: 0, scale: 0.95 }}
            animate={{ opacity: 1, scale: 1 }}
            className={`
                p-4 rounded-xl border transition-all duration-300
                ${isOnline ? 'bg-slate-900/60 border-slate-800 hover:border-cyan-500/50' : 'bg-slate-950/40 border-slate-900 opacity-60'}
                relative overflow-hidden group
            `}
        >
            <div className="flex justify-between items-start mb-3 relative z-10">
                <div className="flex items-center gap-3">
                    <div className={`
                        p-2 rounded-lg bg-slate-950 border
                        ${isOnline ? 'border-cyan-500/30 text-cyan-400 shadow-[0_0_10px_rgba(6,182,212,0.1)]' : 'border-slate-800 text-slate-600'}
                    `}>
                        <Server size={18} />
                    </div>
                    <div>
                        <h4 className="text-sm font-bold text-slate-200 tracking-tight">{system.id}</h4>
                        <div className="flex items-center gap-2">
                            <span className={`w-1.5 h-1.5 rounded-full ${isOnline ? 'bg-cyan-500 animate-pulse' : 'bg-slate-700'}`}></span>
                            <span className="text-[10px] font-mono text-slate-500 uppercase tracking-widest">{system.status}</span>
                        </div>
                    </div>
                </div>
                {system.is_master && (
                    <span className="text-[8px] bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 px-1.5 py-0.5 rounded font-bold tracking-widest">MASTER_SOC</span>
                )}
            </div>

            <div className="space-y-3 relative z-10">
                <div className="flex justify-between items-center text-[10px]">
                    <span className="text-slate-500 flex items-center gap-1.5">
                        <Cpu size={12} className="text-slate-600" />
                        CPU LOAD
                    </span>
                    <span className={`font-mono ${isOnline ? 'text-cyan-400' : 'text-slate-600'}`}>
                        {isOnline ? (system.cpu_usage || Math.floor(Math.random() * 15 + 5)) + '%' : '--'}
                    </span>
                </div>
                <div className="h-1 bg-slate-950 rounded-full overflow-hidden">
                    <motion.div
                        initial={{ width: 0 }}
                        animate={{ width: isOnline ? (system.cpu_usage || 10) + '%' : 0 }}
                        className="h-full bg-cyan-500 shadow-[0_0_8px_#06b6d4]"
                    />
                </div>

                {system.details && (system.details.ssh_status || system.details.email_status) && (
                    <div className="flex gap-2 pt-1">
                        {system.details.ssh_status && (
                            <div className="flex items-center gap-1 bg-slate-950 px-1.5 py-0.5 rounded border border-slate-800">
                                <span className={`w-1 h-1 rounded-full ${system.details.ssh_status === 'CONNECTED' ? 'bg-green-500' : 'bg-red-500'}`}></span>
                                <span className="text-[7px] font-mono text-slate-500">SSH: {system.details.ssh_status}</span>
                            </div>
                        )}
                        {system.details.email_status && (
                            <div className="flex items-center gap-1 bg-slate-950 px-1.5 py-0.5 rounded border border-slate-800">
                                <span className={`w-1 h-1 rounded-full ${system.details.email_status === 'ACTIVE' ? 'bg-green-500' : 'bg-red-500'}`}></span>
                                <span className="text-[7px] font-mono text-slate-500">MAIL: {system.details.email_status}</span>
                            </div>
                        )}
                    </div>
                )}

                <div className="pt-2 border-t border-slate-800/50">
                    <p className="text-[9px] text-slate-500 font-mono truncate">
                        LATEST: <span className="text-slate-400">{system.last_event || 'Monitoring...'}</span>
                    </p>
                </div>
            </div>

            {/* Gradient Background for Online Systems */}
            {isOnline && (
                <div className="absolute inset-0 bg-gradient-to-br from-cyan-500/5 via-transparent to-transparent opacity-50 pointer-events-none"></div>
            )}
        </motion.div>
    );
};

export default function MultiNodeStatus({ systems = [] }) {
    return (
        <div className="space-y-4">
            <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold text-slate-400 tracking-widest uppercase flex items-center gap-2">
                    <Globe size={14} className="text-cyan-500" />
                    Distributed Network
                </h3>
                <span className="text-[10px] text-slate-500 font-mono bg-slate-900 border border-slate-800 px-2 py-0.5 rounded">
                    NODES: {systems.length}
                </span>
            </div>

            <div className="grid grid-cols-1 gap-3 max-h-[400px] overflow-y-auto custom-scrollbar pr-1">
                {systems.length === 0 ? (
                    <div className="p-8 text-center border border-dashed border-slate-800 rounded-xl">
                        <p className="text-xs text-slate-600 font-mono italic">Waiting for agents to connect...</p>
                    </div>
                ) : (
                    systems.map(sys => <SystemCard key={sys.id} system={sys} />)
                )}
            </div>
        </div>
    );
}
