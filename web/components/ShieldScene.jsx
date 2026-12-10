// Real 3D centerpiece: a rotating shield core built from three.js geometry through
// react-three-fiber. The orbiting nodes are the technologies in the declared stack,
// so the scene reflects the actual data rather than decorating it.

import { useRef, useMemo } from 'react';
import { Canvas, useFrame } from '@react-three/fiber';
import * as THREE from 'three';

function ShieldCore({ nodes = 5, accent = '#3b82f6' }) {
  const core = useRef();
  const orbit = useRef();
  const group = useRef();

  const nodePositions = useMemo(() => {
    const count = Math.max(3, Math.min(nodes, 10));
    return Array.from({ length: count }, (_, i) => {
      const angle = (i / count) * Math.PI * 2;
      const radius = 1.9 + (i % 3) * 0.16;
      return {
        position: [Math.cos(angle) * radius, Math.sin(angle * 1.7) * 0.55, Math.sin(angle) * radius],
        scale: 0.055 + (i % 4) * 0.012,
        hue: i % 2 === 0 ? accent : '#60a5fa',
      };
    });
  }, [nodes, accent]);

  useFrame((state, delta) => {
    const t = state.clock.elapsedTime;
    if (core.current) {
      core.current.rotation.y += delta * 0.18;
      core.current.rotation.x = Math.sin(t * 0.25) * 0.12;
    }
    if (orbit.current) {
      orbit.current.rotation.y += delta * 0.32;
      orbit.current.rotation.z = Math.sin(t * 0.3) * 0.08;
    }
    if (group.current) {
      // Pointer parallax: the whole assembly leans toward the cursor.
      const { x, y } = state.pointer;
      group.current.rotation.y += (x * 0.35 - group.current.rotation.y) * 0.05;
      group.current.rotation.x += (-y * 0.22 - group.current.rotation.x) * 0.05;
    }
  });

  return (
    <group ref={group}>
      <ambientLight intensity={0.55} />
      <directionalLight position={[3, 4, 5]} intensity={1.5} color="#cfe2ff" />
      <pointLight position={[-3, -2, -2]} intensity={18} color={accent} distance={9} />
      <pointLight position={[2, -1.5, 3]} intensity={9} color="#38bdf8" distance={8} />

      <group ref={core}>
        <mesh>
          <icosahedronGeometry args={[1.18, 1]} />
          <meshStandardMaterial
            color="#0b1830"
            metalness={0.92}
            roughness={0.28}
            emissive="#0e2a55"
            emissiveIntensity={0.65}
          />
        </mesh>
        <mesh scale={1.16}>
          <icosahedronGeometry args={[1.18, 1]} />
          <meshBasicMaterial color={accent} wireframe transparent opacity={0.45} />
        </mesh>
        <mesh scale={0.62}>
          <sphereGeometry args={[1, 24, 24]} />
          <meshBasicMaterial color="#7fb0ff" transparent opacity={0.18} />
        </mesh>
      </group>

      <group ref={orbit}>
        {nodePositions.map((node, index) => (
          <mesh key={index} position={node.position} scale={node.scale}>
            <sphereGeometry args={[1, 16, 16]} />
            <meshBasicMaterial color={node.hue} />
          </mesh>
        ))}
        <mesh rotation={[Math.PI / 2.2, 0, 0]}>
          <torusGeometry args={[2.05, 0.006, 8, 96]} />
          <meshBasicMaterial color="#2f6fd0" transparent opacity={0.5} />
        </mesh>
        <mesh rotation={[Math.PI / 3, 0.6, 0]}>
          <torusGeometry args={[1.65, 0.004, 8, 96]} />
          <meshBasicMaterial color="#1f4a86" transparent opacity={0.45} />
        </mesh>
      </group>
    </group>
  );
}

function Dust() {
  const points = useRef();
  const positions = useMemo(() => {
    const arr = new Float32Array(240 * 3);
    for (let i = 0; i < 240; i += 1) {
      const r = 3.4 + Math.random() * 2.6;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      arr[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      arr[i * 3 + 1] = r * Math.cos(phi) * 0.7;
      arr[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
    }
    return arr;
  }, []);

  useFrame((state, delta) => {
    if (points.current) points.current.rotation.y += delta * 0.02;
  });

  return (
    <points ref={points}>
      <bufferGeometry>
        <bufferAttribute attach="attributes-position" args={[positions, 3]} />
      </bufferGeometry>
      <pointsMaterial color="#5b8fd6" size={0.035} sizeAttenuation transparent opacity={0.55} depthWrite={false} />
    </points>
  );
}

export default function ShieldScene({ nodes = 5, className = '' }) {
  return (
    <div className={`scene ${className}`.trim()} aria-hidden="true">
      <Canvas
        dpr={[1, 2]}
        camera={{ position: [0, 0, 4.6], fov: 45 }}
        gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
      >
        <ShieldCore nodes={nodes} />
        <Dust />
      </Canvas>
      <div className="scene-halo" />
    </div>
  );
}
