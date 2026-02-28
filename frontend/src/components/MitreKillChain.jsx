import React from 'react'
import { motion } from 'framer-motion'

const STAGES = [
    { id: 'recon', name: 'Reconnaissance', tech: 'T1595', icon: '📡' },
    { id: 'initial_access', name: 'Initial Access', tech: 'T1190', icon: '🚪' },
    { id: 'execution', name: 'Execution', tech: 'T1059', icon: '⚙️' },
    { id: 'persistence', name: 'Persistence', tech: 'T1547', icon: '📌' },
    { id: 'priv_esc', name: 'Priv Escalation', tech: 'T1068', icon: '⬆️' },
    { id: 'evasion', name: 'Defense Evasion', tech: 'T1027', icon: '🌫️' },
    { id: 'creds', name: 'Credential Access', tech: 'T1110', icon: '🔑' },
    { id: 'lateral', name: 'Lateral Movement', tech: 'T1210', icon: '↔️' },
    { id: 'exfil', name: 'Exfiltration', tech: 'T1048', icon: '📤' },
    { id: 'impact', name: 'Impact', tech: 'T1486', icon: '💥' }
]

const getStageCount = (alerts, stageId) => {
    const mapping = {
        recon: ['port_scan', 'recon', 'SSH Scanner Detected'],
        initial_access: ['ssh_brute_force', 'phishing', 'SSH User Enumeration', 'SSH Brute Force Attempt', 'honeytoken_triggered', 'sql_injection'],
        execution: ['malware_execution', 'process_create', 'Suspicious Process Started', 'c2_communication'],
        persistence: ['scheduled_task', 'registry_change'],
        priv_esc: ['privilege_escalation', 'sudo_abuse'],
        evasion: ['log_cleared', 'process_injection'],
        creds: ['credential_dump', 'password_spray', 'Honeytoken File Accessed'],
        lateral: ['lateral_movement', 'smb_attack'],
        exfil: ['data_exfiltration', 'dns_tunnel', 'Potential Ransomware Activity'],
        impact: ['ransomware', 'dos_attack']
    }
    const relevantTypes = mapping[stageId] || []
    return alerts.filter(a => relevantTypes.some(t => a.event_type.includes(t))).length
}

export default function MitreKillChain({ alerts }) {
    return (
        <div className="bg-[#0d1628] border border-[#1a2744] h-full rounded-lg p-6 relative overflow-hidden flex flex-col">
            {/* Background Decor */}
            <div className="absolute inset-0 bg-hex opacity-[0.05] pointer-events-none" />

            {/* Header */}
            <div className="flex items-center justify-between mb-10 pb-4 border-b border-[#1a2744] relative z-10">
                <h2 className="text-[11px] font-bold text-white uppercase tracking-[0.2em] flex items-center gap-2">
                    <span className="text-[#ff1744]">✕</span> MITRE ATT&CK KILL CHAIN
                </h2>
                <span className="text-[9px] font-bold text-[#37474f] jetbrains-mono uppercase tracking-widest">Technique Correlation Engine V4.0</span>
                <div className="absolute bottom-0 left-0 w-32 h-[1px] bg-gradient-to-r from-[#00e5ff] to-transparent" />
            </div>

            <div className="flex-1 flex justify-between items-end gap-1 relative z-10">
                {/* Connecting Line */}
                <div className="absolute top-[calc(50%+10px)] left-0 w-full h-[1px] bg-white/[0.05] -translate-y-1/2" />

                {STAGES.map((s, i) => {
                    const count = getStageCount(alerts, s.id)
                    const isActive = count > 0
                    const barHeight = Math.min(count * 8, 50)

                    return (
                        <div key={s.id} className="flex flex-col items-center flex-1 min-w-0 group relative">
                            {/* Count Bar */}
                            <div className="h-[60px] flex items-end mb-3">
                                <motion.div
                                    initial={{ height: 0 }}
                                    animate={{ height: `${barHeight}px` }}
                                    className={`w-[4px] rounded-t-sm transition-all relative ${isActive ? 'bg-[#ff1744] shadow-[0_0_15px_#ff174480]' : 'bg-[#1a2744]'}`}
                                >
                                    {isActive && (
                                        <div className="absolute top-[-16px] left-1/2 -translate-x-1/2 text-[10px] font-bold text-[#ff1744] jetbrains-mono">
                                            {count}
                                        </div>
                                    )}
                                </motion.div>
                            </div>

                            {/* Circle Icon */}
                            <div
                                className={`w-[52px] h-[52px] rounded-full flex items-center justify-center text-xl transition-all duration-700 border-2 relative ${isActive ? 'bg-[#ff174410] border-[#ff1744] shadow-[0_0_20px_#ff174430] animate-pulse-red' : 'bg-black/40 border-[#1a2744]'}`}
                            >
                                <span className={isActive ? '' : 'grayscale opacity-20'}>{s.icon}</span>

                                {isActive && (
                                    <div className="absolute inset-0 rounded-full border border-[#ff1744] animate-ripple" />
                                )}
                            </div>

                            {/* Label Info */}
                            <div className="mt-5 text-center px-1">
                                <p className={`text-[8px] font-bold uppercase tracking-widest whitespace-nowrap overflow-hidden text-ellipsis ${isActive ? 'text-white' : 'text-[#37474f]'}`}>
                                    {s.name}
                                </p>
                                <p className="text-[7px] font-bold text-[#37474f] jetbrains-mono mt-1 opacity-60">
                                    {s.tech}
                                </p>
                            </div>

                            {/* Tooltip on hover */}
                            <div className="absolute -top-12 opacity-0 group-hover:opacity-100 transition-opacity bg-[#111e35] border border-[#1a2744] px-3 py-1.5 rounded pointer-events-none z-[100] whitespace-nowrap shadow-xl">
                                <p className="text-[9px] font-bold text-[#00e5ff] uppercase tracking-widest">{s.name}</p>
                                <p className="text-[8px] text-[#78909c] mt-0.5">{count} ACTIVE THREATS</p>
                            </div>
                        </div>
                    )
                })}
            </div>
        </div>
    )
}
