import { useState, useEffect, useCallback, useRef } from 'react'

export function useAlerts() {
    const [alerts, setAlerts] = useState([])
    const [connected, setConnected] = useState(false)
    const [stats, setStats] = useState({
        total: 0,
        critical: 0,
        blocked: 0,
        agents: 5
    })

    const wsRef = useRef(null)
    const reconnectTimer = useRef(null)

    const addAlert = useCallback((alert) => {
        console.log("Adding Alert:", alert.id, alert.event_type)
        setAlerts(prev => {
            // Check for duplicates by id
            const exists = prev.find(a => a.id === alert.id)
            if (exists) return prev

            const updated = [alert, ...prev].slice(0, 100)
            return updated
        })
    }, [])

    const fetchAlerts = useCallback(async () => {
        console.log("Fetching alerts from backend...")
        try {
            const res = await fetch('http://localhost:8000/api/alerts?limit=100')
            if (!res.ok) throw new Error("Fetch failed")
            const data = await res.json()

            console.log("Alerts count:", data.length)
            if (Array.isArray(data)) {
                setAlerts(data)
                setStats({
                    total: data.length,
                    critical: data.filter(a => a.severity >= 8).length,
                    blocked: data.filter(a => a.status === 'RESOLVED').length,
                    agents: 5
                })
            }
        } catch (err) {
            console.error('Fetch error:', err)
        }
    }, [])

    const connectWS = useCallback(() => {
        if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) return

        console.log("Connecting WebSocket to ws://localhost:8000/ws ...")
        try {
            const ws = new WebSocket('ws://localhost:8000/ws')
            wsRef.current = ws

            ws.onopen = () => {
                console.log('✅ WS Connected to SentinelAI')
                setConnected(true)
                if (reconnectTimer.current) {
                    clearTimeout(reconnectTimer.current)
                    reconnectTimer.current = null
                }
            }

            ws.onmessage = (event) => {
                try {
                    const envelope = JSON.parse(event.data)
                    console.log("WS Data Received:", envelope.type)

                    // Handle ALL possible message formats
                    let alertData = null
                    if (envelope.type === 'alert') alertData = envelope.data || envelope.payload
                    else if (envelope.type === 'new_alert') alertData = envelope.data
                    else if (envelope.type === 'real_alert') alertData = envelope.data
                    else if (envelope.id && envelope.event_type) alertData = envelope // Raw alert

                    if (alertData) {
                        addAlert(alertData)
                    } else if (envelope.alerts) {
                        setAlerts(envelope.alerts)
                    } else if (Array.isArray(envelope)) {
                        setAlerts(envelope)
                    }
                } catch (e) {
                    console.error('WS parse error:', e)
                }
            }

            ws.onerror = (err) => {
                console.error('❌ WS Socket Error:', err)
                setConnected(false)
            }

            ws.onclose = (e) => {
                console.log('🔌 WS Closed. Reconnecting in 3s...', e.reason)
                setConnected(false)
                if (!reconnectTimer.current) {
                    reconnectTimer.current = setTimeout(connectWS, 3000)
                }
            }

        } catch (err) {
            console.error('WS connection attempt failed:', err)
            if (!reconnectTimer.current) {
                reconnectTimer.current = setTimeout(connectWS, 3000)
            }
        }
    }, [addAlert])

    useEffect(() => {
        fetchAlerts()
        connectWS()

        const poll = setInterval(fetchAlerts, 5000) // Poll every 5s as backup

        return () => {
            clearInterval(poll)
            if (wsRef.current) {
                wsRef.current.onclose = null // Prevent reconnect loop on unmount
                wsRef.current.close()
            }
            if (reconnectTimer.current) {
                clearTimeout(reconnectTimer.current)
            }
        }
    }, [fetchAlerts, connectWS])

    return { alerts, connected, stats, addAlert, refresh: fetchAlerts }
}
