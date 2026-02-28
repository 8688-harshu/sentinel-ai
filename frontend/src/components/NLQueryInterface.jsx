import { useState, useRef, useEffect, useCallback } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { nlExamples, nlQueryHistory } from '../mockData'

// Simulated streaming response for demo
const MOCK_RESPONSES = {
    default: 'Analyzing your query across all sensors... Found relevant data. Let me summarize the key findings based on current threat activity in the environment.',
    lateral: 'Found **4 lateral movement events** in the last 6h.\n\n- WEB-SRV-01 → DB-SRV-02 via **Pass-the-Hash** (T1550) at 14:23\n- DB-SRV-02 → AD-DC-01 via **SMB** at 15:44\n\n**2 user accounts flagged** as likely compromised.\n\n💡 *Suggested: Run `hunt:lateral_movement` playbook on AD-DC-01*',
    ip: 'IP **45.33.22.11** analysis:\n\n- **Feodo Tracker**: Active C2 (QakBot) — confidence 95%\n- **OTX**: Tagged APT28 infrastructure\n- **First seen today**: 14:21 UTC\n- **Sessions**: 847 failed SSH + 3 HTTP exploits\n\n⛔ Recommend immediate block at perimeter.',
    sigma: 'Generated Sigma rule for Mimikatz detection:\n\n```yaml\ntitle: Mimikatz Credential Dump\nstatus: experimental\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|contains:\n      - mimikatz\n      - sekurlsa\n      - lsadump\n  condition: selection\nlevel: critical\n```\n\nThis rule covers 3 known variants. Deploy to your SIEM for real-time detection.',
}

function getMockResponse(query) {
    const q = query.toLowerCase()
    if (q.includes('lateral')) return MOCK_RESPONSES.lateral
    if (q.includes('45.33') || q.includes('ip') || q.includes('what is')) return MOCK_RESPONSES.ip
    if (q.includes('sigma') || q.includes('rule')) return MOCK_RESPONSES.sigma
    return MOCK_RESPONSES.default
}

function StreamingText({ text, onDone }) {
    const [displayed, setDisplayed] = useState('')
    const idxRef = useRef(0)

    useEffect(() => {
        setDisplayed('')
        idxRef.current = 0
        const interval = setInterval(() => {
            if (idxRef.current >= text.length) {
                clearInterval(interval)
                onDone?.()
                return
            }
            idxRef.current += 3
            setDisplayed(text.slice(0, idxRef.current))
        }, 20)
        return () => clearInterval(interval)
    }, [text])

    return (
        <div className="text-gray-300 text-sm leading-relaxed whitespace-pre-wrap font-mono">
            {displayed}
            <span className="inline-block w-0.5 h-4 bg-cyan-400 animate-pulse ml-0.5 align-middle" />
        </div>
    )
}

export default function NLQueryInterface({ isOpen, onClose }) {
    const [query, setQuery] = useState('')
    const [history, setHistory] = useState(nlQueryHistory)
    const [streaming, setStreaming] = useState(null)
    const [loading, setLoading] = useState(false)
    const [selectedHistory, setSelectedHistory] = useState(null)
    const inputRef = useRef(null)

    useEffect(() => {
        if (isOpen) setTimeout(() => inputRef.current?.focus(), 100)
    }, [isOpen])

    const submit = useCallback(async (q) => {
        if (!q.trim()) return
        setLoading(true)
        setStreaming(null)
        const response = getMockResponse(q)

        // Simulate network delay
        await new Promise(r => setTimeout(r, 600))
        setLoading(false)
        setStreaming(response)
        setHistory(prev => [{ q, a: response, ts: new Date().toLocaleTimeString('en', { hour: '2-digit', minute: '2-digit' }) }, ...prev])
        setQuery('')
    }, [])

    const followUps = [
        'Show me the full timeline',
        'Generate a containment playbook',
        'Export this as a PDF report',
    ]

    if (!isOpen) return null

    return (
        <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm"
            onClick={e => { if (e.target === e.currentTarget) onClose() }}
        >
            <motion.div
                initial={{ scale: 0.9, y: 30 }}
                animate={{ scale: 1, y: 0 }}
                exit={{ scale: 0.9, y: 30 }}
                className="w-full max-w-3xl mx-4 bg-gray-950 border border-cyan-500/30 rounded-2xl shadow-2xl overflow-hidden"
                style={{ boxShadow: '0 0 80px rgba(6,182,212,0.15)' }}
            >
                {/* Header */}
                <div className="flex items-center justify-between px-6 py-4 border-b border-gray-800 bg-gray-900/60">
                    <div className="flex items-center gap-3">
                        <div className="w-8 h-8 rounded-full bg-cyan-500/20 border border-cyan-500/40 flex items-center justify-center text-base">🤖</div>
                        <div>
                            <h2 className="text-white font-bold text-sm">SOC AI Analyst</h2>
                            <p className="text-gray-500 text-xs">Ask anything about your environment</p>
                        </div>
                    </div>
                    <button onClick={onClose} className="text-gray-500 hover:text-white text-xl">×</button>
                </div>

                <div className="flex h-[520px]">
                    {/* Left: Query + Response */}
                    <div className="flex-1 flex flex-col min-w-0">
                        {/* Response area */}
                        <div className="flex-1 overflow-y-auto p-5">
                            {!streaming && !loading && (
                                <div>
                                    <p className="text-gray-500 text-sm mb-4">Try asking:</p>
                                    <div className="flex flex-wrap gap-2">
                                        {nlExamples.map((ex, i) => (
                                            <button
                                                key={i}
                                                onClick={() => submit(ex)}
                                                className="text-xs px-3 py-1.5 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 hover:bg-cyan-500/20 transition-all"
                                            >
                                                {ex}
                                            </button>
                                        ))}
                                    </div>
                                </div>
                            )}

                            {loading && (
                                <div className="flex items-center gap-3 text-cyan-400">
                                    <div className="flex gap-1">
                                        {[0, 1, 2].map(i => (
                                            <motion.div key={i} animate={{ opacity: [0.2, 1, 0.2] }} transition={{ duration: 1.2, repeat: Infinity, delay: i * 0.2 }}
                                                className="w-2 h-2 rounded-full bg-cyan-400" />
                                        ))}
                                    </div>
                                    <span className="text-sm">Analyzing…</span>
                                </div>
                            )}

                            {streaming && (
                                <div>
                                    <StreamingText text={streaming} onDone={() => { }} />
                                    <div className="mt-4 pt-4 border-t border-gray-800">
                                        <p className="text-xs text-gray-500 mb-2">Suggested follow-ups:</p>
                                        <div className="flex flex-wrap gap-2">
                                            {followUps.map((f, i) => (
                                                <button key={i} onClick={() => submit(f)}
                                                    className="text-xs px-2 py-1 rounded bg-gray-800 text-gray-400 hover:bg-gray-700 transition-all border border-gray-700">
                                                    {f}
                                                </button>
                                            ))}
                                        </div>
                                    </div>
                                </div>
                            )}
                        </div>

                        {/* Input */}
                        <div className="px-5 pb-5 flex-shrink-0">
                            <div className="flex items-center gap-2 bg-gray-900 border border-gray-700 rounded-xl px-4 py-3 focus-within:border-cyan-500/60 transition-colors">
                                <span className="text-cyan-400 text-sm">›</span>
                                <input
                                    ref={inputRef}
                                    value={query}
                                    onChange={e => setQuery(e.target.value)}
                                    onKeyDown={e => e.key === 'Enter' && !e.shiftKey && submit(query)}
                                    placeholder="Ask your SOC AI analyst anything…"
                                    className="flex-1 bg-transparent text-white text-sm outline-none placeholder-gray-600 font-mono"
                                />
                                <button
                                    onClick={() => submit(query)}
                                    disabled={!query.trim() || loading}
                                    className="text-xs px-3 py-1.5 rounded-lg bg-cyan-500 text-black font-bold hover:bg-cyan-400 disabled:opacity-40 disabled:cursor-not-allowed transition-all"
                                >
                                    Send ↵
                                </button>
                            </div>
                        </div>
                    </div>

                    {/* Right: History */}
                    <div className="w-64 border-l border-gray-800 flex flex-col bg-gray-900/40">
                        <div className="px-4 py-3 border-b border-gray-800 flex-shrink-0">
                            <span className="text-xs text-gray-500 uppercase tracking-widest">History</span>
                        </div>
                        <div className="flex-1 overflow-y-auto">
                            {history.map((h, i) => (
                                <button
                                    key={i}
                                    onClick={() => { setStreaming(h.a); setSelectedHistory(i) }}
                                    className={`w-full text-left px-4 py-3 border-b border-gray-800/50 hover:bg-gray-800/40 transition-all ${selectedHistory === i ? 'bg-gray-800/60' : ''}`}
                                >
                                    <p className="text-gray-300 text-xs truncate">{h.q}</p>
                                    <p className="text-gray-600 text-xs mt-0.5">{h.ts}</p>
                                </button>
                            ))}
                        </div>
                    </div>
                </div>
            </motion.div>
        </motion.div>
    )
}
