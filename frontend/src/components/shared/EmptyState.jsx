import React from 'react'
import { motion } from 'framer-motion'

export default function EmptyState({ message = "Sentinel Armed — No Active Threats", subtext = "All systems nominal. Monitoring active." }) {
    return (
        <div className="h-full flex flex-col items-center justify-center text-center p-12">
            <motion.div
                animate={{ scale: [1, 1.1, 1], opacity: [0.3, 0.6, 0.3] }}
                transition={{ repeat: Infinity, duration: 3 }}
                className="w-24 h-24 rounded-full border border-[#00fff0]/20 flex items-center justify-center mb-8 bg-[#00fff0]/5 shadow-[0_0_30px_rgba(0,255,240,0.05)]"
            >
                <svg className="w-10 h-10 text-[#00fff0]/40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                </svg>
            </motion.div>
            <h3 className="text-xs font-black uppercase tracking-[0.4em] text-[#00fff0] mb-2 orbitron">{message}</h3>
            <p className="text-[10px] text-[#445577] ibm-sans font-bold uppercase tracking-widest">{subtext}</p>

            <div className="mt-8 flex gap-4 opacity-10">
                <div className="w-12 h-1 bg-white/50 rounded-full" />
                <div className="w-12 h-1 bg-white/50 rounded-full" />
                <div className="w-12 h-1 bg-white/50 rounded-full" />
            </div>
        </div>
    )
}
