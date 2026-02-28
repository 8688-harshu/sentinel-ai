import React from 'react'

export default function SeverityBadge({ level }) {
    const getStyle = () => {
        if (level >= 9) return 'bg-[#ff0033] text-white animate-pulse'
        if (level >= 7) return 'bg-[#ff4500] text-white'
        if (level >= 4) return 'bg-[#ffb300] text-black'
        return 'bg-[#39ff14] text-black'
    }

    return (
        <div className={`
      w-[52px] h-[24px] flex items-center justify-center 
      font-bold ibm-mono text-[10px] rounded-sm tracking-tighter
      ${getStyle()}
    `}>
            LVL {level}
        </div>
    )
}
