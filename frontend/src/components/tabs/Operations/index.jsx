import React, { useState, useEffect, useRef } from 'react'
import KPICards from './KPICards'
import ThreatFeed from './ThreatFeed'
import AssetInventory from './AssetInventory'

export default function Operations({ data }) {
    const [leftWidth, setLeftWidth] = useState(58) // Initial 58%
    const containerRef = useRef(null)
    const [isDragging, setIsDragging] = useState(false)

    useEffect(() => {
        const handleMouseMove = (e) => {
            if (!isDragging || !containerRef.current) return
            const containerRect = containerRef.current.getBoundingClientRect()
            // Calculate new percentage based on mouse X relative to container
            let newWidthPercent = ((e.clientX - containerRect.left) / containerRect.width) * 100

            // Constrain min/max widths (e.g. 20% to 80%)
            if (newWidthPercent < 20) newWidthPercent = 20
            if (newWidthPercent > 80) newWidthPercent = 80

            setLeftWidth(newWidthPercent)
        }

        const handleMouseUp = () => {
            if (isDragging) setIsDragging(false)
        }

        if (isDragging) {
            document.addEventListener('mousemove', handleMouseMove)
            document.addEventListener('mouseup', handleMouseUp)
        }

        return () => {
            document.removeEventListener('mousemove', handleMouseMove)
            document.removeEventListener('mouseup', handleMouseUp)
        }
    }, [isDragging])

    return (
        <div className="h-full w-full flex flex-col gap-4 overflow-hidden">
            {/* Row 1: KPI Summary Cards */}
            <KPICards stats={data.stats} />

            {/* Row 2: Threat Feed + Asset Inventory */}
            <div
                ref={containerRef}
                className={`flex-1 flex min-h-0 overflow-hidden ${isDragging ? 'select-none' : ''}`}
            >
                {/* Left — Live Threat Feed */}
                <div style={{ width: `${leftWidth}%` }} className="h-full flex flex-col min-h-0 shrink-0">
                    <ThreatFeed
                        alerts={data.alerts}
                        refresh={data.refresh}
                        updateAlert={data.updateAlert}
                    />
                </div>

                {/* Resizer Handle */}
                <div
                    onMouseDown={() => setIsDragging(true)}
                    className="w-4 h-full shrink-0 flex items-center justify-center cursor-col-resize group z-10 mx-2"
                >
                    {/* Visual drag indicator */}
                    <div className={`w-0.5 h-16 rounded-full transition-all duration-200 ${isDragging ? 'bg-cyan-prime shadow-[0_0_8px_var(--color-cyan-prime)] h-full' : 'bg-white/10 group-hover:bg-cyan-prime/50 group-hover:h-32'}`} />
                </div>

                {/* Right — Asset Inventory Table */}
                <div className="flex-1 h-full flex flex-col min-h-0 min-w-0">
                    <AssetInventory allAlerts={data.allAlerts || []} sessionAlerts={data.alerts || []} />
                </div>
            </div>
        </div>
    )
}
