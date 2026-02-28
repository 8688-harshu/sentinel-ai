import React, { useState, useEffect } from 'react'
import { motion } from 'framer-motion'

export default function LoadingScreen({ onComplete }) {
    const [progress, setProgress] = useState(0)
    const [text, setText] = useState("INITIALIZING THREAT MATRIX...")

    useEffect(() => {
        const steps = [
            { p: 20, t: "INITIALIZING THREAT MATRIX..." },
            { p: 40, t: "LOADING 22 SIGMA RULES..." },
            { p: 65, t: "CONNECTING TO AGENTS..." },
            { p: 85, t: "THREAT INTEL: 2057 IOCs LOADED..." },
            { p: 100, t: "SYSTEM ARMED — ENTERING SOC..." }
        ]

        let currentStep = 0
        const interval = setInterval(() => {
            setProgress(prev => {
                const next = prev + 4
                if (next >= steps[currentStep].p && currentStep < steps.length - 1) {
                    setText(steps[currentStep + 1].t)
                    currentStep++
                }
                if (next >= 100) {
                    clearInterval(interval)
                    setTimeout(onComplete, 500)
                    return 100
                }
                return next
            })
        }, 40)

        return () => clearInterval(interval)
    }, [onComplete])

    return (
        <motion.div
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[10000] bg-[#03050a] flex flex-col items-center justify-center p-8"
        >
            <div className="noise-overlay" />

            <div className="relative mb-12">
                <h1 className="text-4xl font-black orbitron tracking-[0.2em] text-white animate-glitch">
                    SENTINEL<span className="text-[#00fff0]">_AI</span>
                </h1>
                <div className="absolute -bottom-2 left-0 right-0 h-[1px] bg-[#00fff0]/20" />
            </div>

            <div className="w-80 h-[2px] bg-white/5 rounded-full overflow-hidden relative mb-4">
                <motion.div
                    className="absolute left-0 top-0 bottom-0 bg-[#00fff0] shadow-[0_0_15px_#00fff0]"
                    style={{ width: `${progress}%` }}
                />
            </div>

            <p className="text-[10px] ibm-mono text-[#00fff0] tracking-[0.3em] font-medium animate-pulse">
                {text}
            </p>

            <div className="mt-24 grid grid-cols-3 gap-8 opacity-20">
                <div className="text-[8px] ibm-mono text-center">
                    <p>STREAMS</p>
                    <p className="text-[#39ff14]">ACTIVE</p>
                </div>
                <div className="text-[8px] ibm-mono text-center border-x border-white/10 px-8">
                    <p>DB_SYNC</p>
                    <p className="text-[#39ff14]">NORMAL</p>
                </div>
                <div className="text-[8px] ibm-mono text-center">
                    <p>AUTH</p>
                    <p className="text-[#39ff14]">SECURE</p>
                </div>
            </div>
        </motion.div>
    )
}
