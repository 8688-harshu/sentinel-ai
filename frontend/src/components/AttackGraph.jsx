import { useEffect, useRef, useState } from 'react'
import ForceGraph3D from 'react-force-graph-3d'
import { motion, AnimatePresence } from 'framer-motion'
import { graphNodes, graphEdges } from '../mockData'
import * as THREE from 'three'

const STATUS_COLORS = {
    compromised: '#ef4444',
    suspicious: '#f97316',
    clean: '#22c55e',
    honeytoken: '#3b82f6',
    attacker: '#a855f7',
}

const TYPE_SHAPES = {
    host: 'sphere',
    attacker: 'cone',
    user: 'cylinder',
    process: 'box',
    ip: 'sphere',
    honeytoken: 'octahedron',
}

export default function AttackGraph({ onNodeClick }) {
    const fgRef = useRef()
    const [selectedNode, setSelectedNode] = useState(null)
    const [graphData] = useState({
        nodes: graphNodes.map(n => ({ ...n, val: n.type === 'attacker' ? 8 : 4 })),
        links: graphEdges.map(e => ({ ...e })),
    })

    // Animate camera orbit
    useEffect(() => {
        const timer = setTimeout(() => {
            if (fgRef.current) {
                fgRef.current.cameraPosition({ x: 0, y: 0, z: 600 }, { x: 0, y: 0, z: 0 }, 2000)
            }
        }, 500)
        return () => clearTimeout(timer)
    }, [])

    const nodeThreeObject = (node) => {
        const color = STATUS_COLORS[node.status] || '#ffffff'
        let geo
        if (node.type === 'attacker') geo = new THREE.ConeGeometry(6, 14, 4)
        else if (node.type === 'user') geo = new THREE.CylinderGeometry(4, 4, 10, 16)
        else if (node.type === 'process') geo = new THREE.BoxGeometry(10, 10, 10)
        else if (node.type === 'honeytoken') geo = new THREE.OctahedronGeometry(7)
        else geo = new THREE.SphereGeometry(5, 16, 16)

        const mat = new THREE.MeshPhongMaterial({
            color,
            emissive: color,
            emissiveIntensity: node.status === 'compromised' ? 0.5 : 0.15,
            transparent: true,
            opacity: 0.9,
        })
        const mesh = new THREE.Mesh(geo, mat)

        // Label sprite
        const canvas = document.createElement('canvas')
        canvas.width = 256; canvas.height = 64
        const ctx = canvas.getContext('2d')
        ctx.fillStyle = 'rgba(0,0,0,0)'
        ctx.fillRect(0, 0, 256, 64)
        ctx.font = 'bold 22px monospace'
        ctx.fillStyle = color
        ctx.fillText(node.label, 4, 44)
        const sprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: new THREE.CanvasTexture(canvas), transparent: true }))
        sprite.scale.set(60, 15, 1)
        sprite.position.set(0, 18, 0)
        mesh.add(sprite)

        return mesh
    }

    const linkColor = (link) => link.active ? STATUS_COLORS.compromised : 'rgba(100,120,180,0.4)'
    const linkWidth = (link) => link.active ? 2.5 : 0.8
    const linkDirectionalParticles = (link) => link.active ? 4 : 0
    const linkDirectionalParticleSpeed = () => 0.006
    const linkDirectionalParticleWidth = (link) => link.active ? 3 : 0

    const handleNodeClick = (node) => {
        setSelectedNode(node)
        onNodeClick?.(node)
        fgRef.current?.cameraPosition(
            { x: node.x + 60, y: node.y + 40, z: node.z + 120 },
            { x: node.x, y: node.y, z: node.z },
            800
        )
    }

    return (
        <div className="relative w-full h-full bg-gray-950 rounded-xl overflow-hidden border border-gray-800">
            {/* Legend */}
            <div className="absolute top-3 left-3 z-10 flex flex-wrap gap-2">
                {Object.entries(STATUS_COLORS).map(([status, color]) => (
                    <div key={status} className="flex items-center gap-1.5 bg-gray-900/80 rounded px-2 py-1 text-xs backdrop-blur">
                        <div className="w-2.5 h-2.5 rounded-full" style={{ background: color, boxShadow: `0 0 6px ${color}` }} />
                        <span className="text-gray-300 capitalize">{status}</span>
                    </div>
                ))}
            </div>

            <ForceGraph3D
                ref={fgRef}
                graphData={graphData}
                nodeThreeObject={nodeThreeObject}
                nodeThreeObjectExtend={false}
                linkColor={linkColor}
                linkWidth={linkWidth}
                linkDirectionalParticles={linkDirectionalParticles}
                linkDirectionalParticleSpeed={linkDirectionalParticleSpeed}
                linkDirectionalParticleWidth={linkDirectionalParticleWidth}
                onNodeClick={handleNodeClick}
                backgroundColor="#03050a"
                showNavInfo={false}
                enableNodeDrag={true}
            />

            {/* Node Detail Panel */}
            <AnimatePresence>
                {selectedNode && (
                    <motion.div
                        initial={{ x: 340, opacity: 0 }}
                        animate={{ x: 0, opacity: 1 }}
                        exit={{ x: 340, opacity: 0 }}
                        className="absolute top-4 right-4 w-72 bg-gray-900/95 backdrop-blur border rounded-xl p-4 z-20"
                        style={{ borderColor: STATUS_COLORS[selectedNode.status] + '80' }}
                    >
                        <div className="flex justify-between items-start mb-3">
                            <h3 className="text-white font-bold text-sm">{selectedNode.label}</h3>
                            <button onClick={() => setSelectedNode(null)} className="text-gray-500 hover:text-white text-lg leading-none">×</button>
                        </div>
                        <div className="space-y-2">
                            {[
                                ['Type', selectedNode.type],
                                ['Status', selectedNode.status],
                                ['ID', selectedNode.id],
                            ].map(([k, v]) => (
                                <div key={k} className="flex justify-between text-xs">
                                    <span className="text-gray-500">{k}</span>
                                    <span className="font-mono capitalize" style={{ color: STATUS_COLORS[v] || '#e2e8f0' }}>{v}</span>
                                </div>
                            ))}
                        </div>
                        <div className="mt-3 pt-3 border-t border-gray-700">
                            <p className="text-xs text-gray-400 mb-2">Active connections</p>
                            {graphEdges
                                .filter(e => e.source === selectedNode.id || e.target === selectedNode.id)
                                .slice(0, 4)
                                .map((e, i) => (
                                    <div key={i} className="text-xs text-gray-300 flex items-center gap-1 mb-1">
                                        <span className={`w-1.5 h-1.5 rounded-full ${e.active ? 'bg-red-500' : 'bg-gray-600'}`} />
                                        {e.label}
                                    </div>
                                ))}
                        </div>
                    </motion.div>
                )}
            </AnimatePresence>
        </div>
    )
}
