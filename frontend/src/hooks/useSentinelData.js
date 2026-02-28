import { useState, useEffect, useCallback, useRef, useMemo } from 'react'

export function useSentinelData() {
    const [alerts, setAlerts] = useState([])
    const [allAlerts, setAllAlerts] = useState([])
    const [tokens, setTokens] = useState([])
    const [profiles, setProfiles] = useState([])
    const [iocs, setIOCs] = useState([])
    const [agents, setAgents] = useState([])
    const [playbooks, setPlaybooks] = useState([])
    const [playbookApprovals, setPlaybookApprovals] = useState([])
    const [agentLogs, setAgentLogs] = useState([])
    const [connected, setConnected] = useState(false)
    const [cloudSyncStatus, setCloudSyncStatus] = useState('synced') // 'synced' or 'buffering'
    const wsRef = useRef(null)
    const initialMaxIdRef = useRef(-1) // Track the DB ID baseline for this session

    // Fetch all data sources
    const fetchAll = useCallback(async () => {
        const hostname = window.location.hostname === 'localhost' ? '127.0.0.1' : window.location.hostname
        const BASE = `${window.location.protocol}//${hostname}:8000`
        try {
            const [alertsRes, tokensRes, iocsRes, agentsRes, playbooksRes, profilesRes, pbApprovalsRes] = await Promise.allSettled([
                fetch(`${BASE}/api/alerts?limit=500`),
                fetch(`${BASE}/api/deception/tokens`),
                fetch(`${BASE}/api/intel/iocs?limit=100`),
                fetch(`${BASE}/api/agents`),
                fetch(`${BASE}/api/playbooks`),
                fetch(`${BASE}/api/intel/profiles`),
                fetch(`${BASE}/api/playbooks/approvals/pending`),
            ])

            if (alertsRes.status === 'fulfilled') {
                const data = await alertsRes.value.json()
                if (Array.isArray(data)) {
                    setAllAlerts(data) // Global state for Asset tracking and Agent KPI

                    // Record max DB id at boot — used to filter out very old logs from live feed
                    if (initialMaxIdRef.current === -1) {
                        initialMaxIdRef.current = data.reduce((maxId, a) => (typeof a.id === 'number' && a.id > maxId) ? a.id : maxId, 0)
                    }

                    // Show alerts from last 24h OR any WS-pushed live alerts (string IDs)
                    // This ensures the matrix is never empty on page load when real data exists
                    const cutoff24h = Date.now() - 24 * 60 * 60 * 1000
                    const liveAlerts = data.filter(a => {
                        // Always show WS-pushed live events (string IDs like temp_xxx)
                        if (typeof a.id === 'string') return true
                        // Show any DB alert from the last 24 hours
                        let t = a.timestamp
                        if (t && !t.endsWith('Z') && !t.includes('+')) t += 'Z'
                        return new Date(t).getTime() > cutoff24h
                    })
                    setAlerts(liveAlerts)

                    // agentLogs (RightPanel) only populated from live WebSocket events — no DB seeding
                }
            }
            if (tokensRes.status === 'fulfilled') {
                const data = await tokensRes.value.json()
                if (data) setTokens(Array.isArray(data) ? data : data.tokens || [])
            }
            if (iocsRes.status === 'fulfilled') {
                const data = await iocsRes.value.json()
                if (data) setIOCs(Array.isArray(data) ? data : data.iocs || [])
            }
            if (agentsRes.status === 'fulfilled') {
                const data = await agentsRes.value.json()
                if (data) setAgents(Array.isArray(data) ? data : data.agents || [])
            }
            if (playbooksRes.status === 'fulfilled') {
                const data = await playbooksRes.value.json()
                if (data) setPlaybooks(Array.isArray(data) ? data : data.playbooks || [])
            }
            if (profilesRes.status === 'fulfilled') {
                const data = await profilesRes.value.json()
                if (data) setProfiles(Array.isArray(data) ? data : data.profiles || [])
            }
            if (pbApprovalsRes.status === 'fulfilled') {
                const data = await pbApprovalsRes.value.json()
                if (data) setPlaybookApprovals(Array.isArray(data) ? data : data.pending || [])
            }
        } catch (err) {
            console.error("Fetch all failed:", err)
        }
    }, [])

    // WebSocket with reconnect
    const connectWS = useCallback(() => {
        if (wsRef.current && (wsRef.current.readyState === WebSocket.OPEN || wsRef.current.readyState === WebSocket.CONNECTING)) return

        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const hostname = window.location.hostname === 'localhost' ? '127.0.0.1' : window.location.hostname
        const wsUrl = `${protocol}//${hostname}:8000/ws`;

        console.log(`📡 Connecting to Logic Node: ${wsUrl}`);
        const ws = new WebSocket(wsUrl)
        wsRef.current = ws

        ws.onopen = () => {
            console.log('✅ WS Connected')
            setConnected(true)
        }

        ws.onmessage = (e) => {
            try {
                const d = JSON.parse(e.data)

                // Cloud Sync
                if (d.type === 'cloud_sync_status') {
                    setCloudSyncStatus(d.status)
                }

                // Agent Actions (orchestrator dispatches)
                if (d.type === 'agent_action') {
                    setAgentLogs(prev => [...prev, {
                        ...d.data,
                        id: Date.now() + Math.random(),
                        timestamp: new Date().toISOString()
                    }].slice(-150))
                }

                // L1 Triage / Security Telemetry — feed into agentLogs as L1/L2 analysis cards
                if (d.type === 'security_telemetry' && d.data) {
                    const t = d.data
                    if ((t.score || 0) >= 20 || t.status === 'Escalated') {
                        const isEscalated = t.status === 'Escalated' || (t.score || 0) >= 80
                        const agentName = isEscalated ? 'L2_INVESTIGATOR' : 'L1_TRIAGE'
                        const action = isEscalated ? 'ESCALATE → L2' : 'DEEP SCAN'

                        // Build a structured, readable description
                        const eventType = t.vector || t.event_type || 'Unknown Event'
                        const node = t.system_id || 'Unknown Node'
                        const ip = t.ip || '?'
                        const score = t.score || 0
                        const status = t.status || 'TRIAGED'
                        let description = `[${status}] ${eventType} from ${ip} targeting ${node}. Risk score: ${score}/100.`
                        if (t.mitre_tactic) description += ` MITRE: ${t.mitre_tactic}.`
                        if (score >= 80) description += ' ⚠️ CRITICAL — autonomous block initiated.'
                        else if (score >= 60) description += ' Escalating for deep forensic review.'
                        else if (score >= 40) description += ' Anomaly confirmed. Monitoring elevated.'

                        setAgentLogs(prev => [...prev, {
                            id: Date.now() + Math.random(),
                            timestamp: new Date().toISOString(),
                            agent_name: agentName,
                            action,
                            reasoning: description,
                            source_ip: ip,
                            severity: Math.round(score / 10),
                            system_id: node,
                            event_type: eventType,
                        }].slice(-150))
                    }
                }

                // Alerts (WebSocket push)
                if (d.type === 'alert') {
                    const alert = d.data
                    if (alert?.id && alert?.event_type) {
                        setAlerts(prev => [alert, ...prev.filter(a => a.id !== alert.id)].slice(0, 200))
                        setAllAlerts(prev => [alert, ...prev.filter(a => a.id !== alert.id)].slice(0, 500))
                    }
                }
            } catch (err) {
                console.error('WS Parse Error:', err)
            }
        }

        ws.onclose = () => {
            setConnected(false)
            setTimeout(connectWS, 3000)
        }

        ws.onerror = () => ws.close()
    }, [])

    useEffect(() => {
        fetchAll()
        connectWS()
        // Poll every 15s — WebSocket handles real-time events.
        // HTTP polling is just a fallback for bulk/static data.
        const poll = setInterval(fetchAll, 15000)
        return () => {
            clearInterval(poll)
            if (wsRef.current) wsRef.current.close()
        }
    }, [fetchAll, connectWS])

    // Derived stats
    const stats = useMemo(() => {
        // Only count nodes that have sent telemetry in the last 24 hours as 'Active'
        const threshold = Date.now() - 24 * 60 * 60 * 1000
        const recentAlerts = allAlerts.filter(a => {
            let t = a.timestamp;
            if (t && !t.endsWith('Z') && !t.includes('+')) t += 'Z';
            return new Date(t).getTime() > threshold;
        })
        const activeRemoteNodes = new Set(recentAlerts.map(a => a.system_id).filter(sid => sid && sid !== 'My_PC')).size

        return {
            total: alerts.length,
            critical: alerts.filter(a => a.severity >= 8).length,
            blocked: alerts.filter(a => a.status === 'RESOLVED' || a.status === 'BLOCKED').length,
            real: alerts.filter(a => a.is_real === 1).length,
            remoteNodes: activeRemoteNodes,
            agentsActive: connected ? 1 + activeRemoteNodes : 0,
            threatLevel: alerts.filter(a => a.severity >= 8).length > 0 ? 'CRITICAL' : 'STABLE'
        }
    }, [alerts, allAlerts, connected])

    const executePlaybook = useCallback(async (playbookId, context = {}) => {
        const BASE = `${window.location.protocol}//${window.location.hostname}:8000`
        try {
            const res = await fetch(`${BASE}/api/playbooks/${playbookId}/execute`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(context)
            })
            const result = await res.json()
            console.log("Playbook Execution Result:", result)
            await fetchAll() // Refresh to see potential side effects
            return result
        } catch (err) {
            console.error("Playbook execution failed:", err)
        }
    }, [fetchAll])

    const updateAlert = useCallback(async (alertId, updates) => {
        const BASE = `${window.location.protocol}//${window.location.hostname}:8000`
        try {
            const res = await fetch(`${BASE}/api/alerts/${alertId}`, {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(updates)
            })
            const result = await res.json()
            setAlerts(prev => prev.map(a => a.id === alertId ? result : a))
            return result
        } catch (err) {
            console.error("Update alert failed:", err)
        }
    }, [])

    const approveExecution = useCallback(async (executionId, approved = true) => {
        const BASE = `${window.location.protocol}//${window.location.hostname}:8000`
        try {
            const res = await fetch(`${BASE}/api/playbooks/approve/${executionId}?approved=${approved}`, {
                method: 'POST'
            })
            const result = await res.json()
            console.log("Approval Result:", result)
            await fetchAll()
            return result
        } catch (err) {
            console.error("Approval failed:", err)
        }
    }, [fetchAll])

    const disarmToken = useCallback(async (tokenId) => {
        const BASE = `${window.location.protocol}//${window.location.hostname}:8000`
        try {
            const res = await fetch(`${BASE}/api/deception/tokens/${tokenId}`, {
                method: 'DELETE'
            })
            const result = await res.json()
            console.log("Disarm Result:", result)
            await fetchAll()
            return result
        } catch (err) {
            console.error("Disarm failed:", err)
        }
    }, [fetchAll])

    const deployTrap = useCallback(async () => {
        const BASE = `${window.location.protocol}//${window.location.hostname}:8000`
        try {
            const res = await fetch(`${BASE}/api/deception/deploy`, {
                method: 'POST'
            })
            const result = await res.json()
            console.log("Deploy Result:", result)
            await fetchAll()
            return result
        } catch (err) {
            console.error("Deploy failed:", err)
        }
    }, [fetchAll])

    return {
        alerts,
        allAlerts,
        tokens,
        profiles,
        iocs,
        agents,
        playbooks,
        playbookApprovals,
        agentLogs,
        connected,
        cloudSyncStatus,
        stats,
        refresh: fetchAll,
        executePlaybook,
        updateAlert,
        approveExecution,
        disarmToken,
        deployTrap
    }
}
