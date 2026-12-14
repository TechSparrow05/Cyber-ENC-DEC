import { Canvas, useFrame } from '@react-three/fiber';
import { useEffect, useMemo, useRef, type MutableRefObject } from 'react';
import * as THREE from 'three';

export interface ChoreoState {
  vaultX: number;
  vaultY: number;
  vaultRotX: number;
  vaultRotY: number;
  camX: number;
  camY: number;
  camZ: number;
  lookX: number;
  lookY: number;
  explode: number;
  rotorSep: number;
  pinRetract: number;
  scannerActive: number;
  crimsonMix: number;
}

export interface RuntimeState {
  threatMode: boolean;
  rotorBurst: number;
  scrollProgress: number;
}

interface WebGLStageProps {
  choreoRef: MutableRefObject<ChoreoState>;
  runtimeRef: MutableRefObject<RuntimeState>;
  hudTextRef: MutableRefObject<HTMLSpanElement | null>;
}

const STAGE_LABELS = [
  'STAGE_00: HERO',
  'STAGE_01: SURFACE_MONITORING',
  'STAGE_02: THREAT_DETECTION',
  'STAGE_03: ISOLATION',
  'STAGE_04: EXPLODED_TEARDOWN',
  'STAGE_05: LIVE_SANDBOX',
];

const TMP_EMERALD = new THREE.Color(0x10b981);
const TMP_CRIMSON = new THREE.Color(0xef4444);

function applyStudioEnvironment(
  gl: THREE.WebGLRenderer,
  scene: THREE.Scene
) {
  const pmrem = new THREE.PMREMGenerator(gl);
  const envScene = new THREE.Scene();
  envScene.background = new THREE.Color(0x09090b);

  const overheadStrip = new THREE.Mesh(
    new THREE.PlaneGeometry(14, 3),
    new THREE.MeshBasicMaterial({ color: 0xffffff, side: THREE.DoubleSide })
  );
  overheadStrip.position.set(0, 6, 0);
  overheadStrip.rotation.x = Math.PI / 2;
  envScene.add(overheadStrip);

  const leftSoftbox = new THREE.Mesh(
    new THREE.PlaneGeometry(8, 6),
    new THREE.MeshBasicMaterial({ color: 0xd4d4d8, side: THREE.DoubleSide })
  );
  leftSoftbox.position.set(-7, 2, 2);
  leftSoftbox.rotation.y = Math.PI / 2;
  envScene.add(leftSoftbox);

  const rightSoftbox = new THREE.Mesh(
    new THREE.PlaneGeometry(8, 6),
    new THREE.MeshBasicMaterial({ color: 0xa1a1aa, side: THREE.DoubleSide })
  );
  rightSoftbox.position.set(7, 1, -2);
  rightSoftbox.rotation.y = -Math.PI / 2;
  envScene.add(rightSoftbox);

  const envRT = pmrem.fromScene(envScene, 0.04);
  scene.environment = envRT.texture;
  pmrem.dispose();
}

function VaultStageScene({ choreoRef, runtimeRef, hudTextRef }: WebGLStageProps) {
  const vaultGroupRef = useRef<THREE.Group>(null);
  const plateRefs = useRef<(THREE.Group | null)[]>([]);
  const rotorRefs = useRef<(THREE.Group | null)[]>([]);
  const pinRefs = useRef<(THREE.Mesh | null)[]>([]);
  const quantumCoreRef = useRef<THREE.Group>(null);
  const innerCrystalMatRef = useRef<THREE.MeshStandardMaterial>(null);
  const coreCageMatRef = useRef<THREE.MeshBasicMaterial>(null);
  const coreLightRef = useRef<THREE.PointLight>(null);
  const scannerRingRef = useRef<THREE.Mesh>(null);
  const scannerMatRef = useRef<THREE.MeshBasicMaterial>(null);
  const particlesRef = useRef<THREE.Points>(null);
  const particlesMatRef = useRef<THREE.PointsMaterial>(null);

  const pointerRef = useRef({ x: 0, y: 0 });
  const tempColorRef = useRef(new THREE.Color());

  const s = 1.05;
  const t = 0.12;
  const len = s * 2 + t;

  const beamSpecs = useMemo(
    () =>
      [
        [[0, s, s], [len, t, t]],
        [[0, -s, s], [len, t, t]],
        [[0, s, -s], [len, t, t]],
        [[0, -s, -s], [len, t, t]],
        [[s, 0, s], [t, len, t]],
        [[-s, 0, s], [t, len, t]],
        [[s, 0, -s], [t, len, t]],
        [[-s, 0, -s], [t, len, t]],
        [[s, s, 0], [t, t, len]],
        [[-s, s, 0], [t, t, len]],
        [[s, -s, 0], [t, t, len]],
        [[-s, -s, 0], [t, t, len]],
      ] as [[number, number, number], [number, number, number]][],
    [len]
  );

  const cornerPositions = useMemo(() => {
    const coords: [number, number, number][] = [];
    [-s, s].forEach((x) =>
      [-s, s].forEach((y) =>
        [-s, s].forEach((z) => coords.push([x, y, z]))
      )
    );
    return coords;
  }, []);

  const faceDirs = useMemo(
    () => [
      { n: new THREE.Vector3(0, 0, 1), rot: [0, 0, 0] as [number, number, number] },
      { n: new THREE.Vector3(0, 0, -1), rot: [0, Math.PI, 0] as [number, number, number] },
      { n: new THREE.Vector3(1, 0, 0), rot: [0, Math.PI / 2, 0] as [number, number, number] },
      { n: new THREE.Vector3(-1, 0, 0), rot: [0, -Math.PI / 2, 0] as [number, number, number] },
      { n: new THREE.Vector3(0, 1, 0), rot: [-Math.PI / 2, 0, 0] as [number, number, number] },
      { n: new THREE.Vector3(0, -1, 0), rot: [Math.PI / 2, 0, 0] as [number, number, number] },
    ],
    []
  );

  const ringConfigs = useMemo(
    () => [
      { radius: 0.78, silver: false, teeth: 12 },
      { radius: 0.58, silver: true, teeth: 16 },
      { radius: 0.38, silver: false, teeth: 20 },
    ],
    []
  );

  const pinConfigs = useMemo(
    () =>
      Array.from({ length: 8 }, (_, i) => {
        const angle = (i / 8) * Math.PI * 2;
        return {
          angle,
          dir: new THREE.Vector3(Math.cos(angle), Math.sin(angle), 0),
        };
      }),
    []
  );

  const { particlePositions, shardData } = useMemo(() => {
    const isMobileViewport =
      typeof window !== 'undefined' && window.innerWidth < 768;
    const count = isMobileViewport ? 60 : 120;
    const posArr = new Float32Array(count * 3);
    const data: { base: THREE.Vector3; speed: number; phase: number }[] = [];
    for (let i = 0; i < count; i++) {
      const rad = 2.8 + ((i * 53) % 100) * 0.05;
      const theta = (i * 2.399963) % (Math.PI * 2);
      const phi = Math.acos(1 - 2 * ((i + 0.5) / count));
      const x = rad * Math.sin(phi) * Math.cos(theta);
      const y = rad * Math.sin(phi) * Math.sin(theta);
      const z = rad * Math.cos(phi);
      posArr[i * 3] = x;
      posArr[i * 3 + 1] = y;
      posArr[i * 3 + 2] = z;
      data.push({
        base: new THREE.Vector3(x, y, z),
        speed: 0.6 + ((i * 19) % 10) * 0.14,
        phase: (i * 1.7) % 10,
      });
    }
    return { particlePositions: posArr, shardData: data };
  }, []);

  useEffect(() => {
    const onMouseMove = (e: MouseEvent) => {
      pointerRef.current.x = (e.clientX / window.innerWidth - 0.5) * 2;
      pointerRef.current.y = (e.clientY / window.innerHeight - 0.5) * 2;
    };
    window.addEventListener('mousemove', onMouseMove, { passive: true });
    return () => window.removeEventListener('mousemove', onMouseMove);
  }, []);

  useFrame(({ clock, camera }) => {
    const tNow = clock.getElapsedTime();
    const c = choreoRef.current;
    const r = runtimeRef.current;
    const isMobile = window.innerWidth < 1024;
    const mobileScale = isMobile ? 0.68 : 1.0;

    // Decay rotor burst smoothly
    r.rotorBurst *= 0.93;

    const activeCrimson = r.threatMode ? 1.0 : c.crimsonMix;
    const speedMult = 1.0 + activeCrimson * 2.8 + r.rotorBurst * 8.0;

    if (vaultGroupRef.current) {
      const targetX = isMobile ? 0 : c.vaultX;
      vaultGroupRef.current.position.x +=
        (targetX - vaultGroupRef.current.position.x) * 0.1;
      vaultGroupRef.current.position.y +=
        (c.vaultY + Math.sin(tNow * 1.1) * 0.05 - vaultGroupRef.current.position.y) *
        0.1;
      vaultGroupRef.current.scale.setScalar(mobileScale);

      const desiredRotX = c.vaultRotX + pointerRef.current.y * 0.12;
      const desiredRotY = c.vaultRotY + pointerRef.current.x * 0.18 + tNow * 0.12;
      vaultGroupRef.current.rotation.x +=
        (desiredRotX - vaultGroupRef.current.rotation.x) * 0.08;
      vaultGroupRef.current.rotation.y +=
        (desiredRotY - vaultGroupRef.current.rotation.y) * 0.08;
    }

    // Camera choreography
    camera.position.x += (c.camX - camera.position.x) * 0.08;
    camera.position.y += (c.camY - camera.position.y) * 0.08;
    camera.position.z +=
      ((isMobile ? c.camZ + 1.4 : c.camZ) - camera.position.z) * 0.08;
    camera.lookAt(c.lookX, c.lookY, 0);

    // Armor plates explosion / lockdown
    const explodeDist = r.threatMode ? 0.0 : c.explode;
    faceDirs.forEach((face, idx) => {
      const plate = plateRefs.current[idx];
      if (!plate) return;
      plate.position.copy(face.n).multiplyScalar(s + explodeDist);
    });

    // Rotor rings separation & independent spin
    rotorRefs.current.forEach((ring, idx) => {
      if (!ring) return;
      const dir = idx % 2 === 0 ? 1 : -1;
      ring.rotation.z += 0.008 * dir * speedMult;
      ring.rotation.x = Math.sin(tNow * 0.6 + idx) * 0.15;
      ring.position.z = (idx - 1) * (0.14 + c.rotorSep * 0.65);
    });

    // Locking pins extend / retract
    const pinOffset = r.threatMode ? -0.06 : c.pinRetract * 0.55;
    pinConfigs.forEach((cfg, idx) => {
      const pin = pinRefs.current[idx];
      if (!pin) return;
      const d = 0.86 + pinOffset;
      pin.position.x = cfg.dir.x * d;
      pin.position.y = cfg.dir.y * d;
    });

    // Quantum core color crossfade & pulse
    tempColorRef.current.copy(TMP_EMERALD).lerp(TMP_CRIMSON, activeCrimson);
    if (quantumCoreRef.current) {
      quantumCoreRef.current.rotation.y += 0.016 * speedMult;
      quantumCoreRef.current.rotation.x += 0.01 * speedMult;
    }
    if (innerCrystalMatRef.current) {
      innerCrystalMatRef.current.emissive.copy(tempColorRef.current);
      innerCrystalMatRef.current.emissiveIntensity =
        0.65 + activeCrimson * 0.8 + r.rotorBurst * 1.2 + Math.sin(tNow * 4) * 0.15;
    }
    if (coreCageMatRef.current) {
      coreCageMatRef.current.color.copy(tempColorRef.current);
    }
    if (coreLightRef.current) {
      coreLightRef.current.color.copy(tempColorRef.current);
      coreLightRef.current.intensity =
        1.8 + activeCrimson * 1.4 + r.rotorBurst * 2.0;
    }

    // Scanner ring vertical sweep (Stage 01)
    if (scannerRingRef.current && scannerMatRef.current) {
      if (c.scannerActive > 0.02) {
        scannerMatRef.current.opacity = c.scannerActive * 0.85;
        scannerMatRef.current.color.copy(tempColorRef.current);
        scannerRingRef.current.position.y = Math.sin(tNow * 2.2) * 1.15;
      } else {
        scannerMatRef.current.opacity = 0;
      }
    }

    // Reactive threat particles
    if (particlesRef.current && particlesMatRef.current) {
      const posAttr = particlesRef.current.geometry.attributes.position;
      particlesMatRef.current.color.setHex(
        activeCrimson > 0.4 ? 0xef4444 : 0xa1a1aa
      );
      const vx = vaultGroupRef.current ? vaultGroupRef.current.position.x : 0;
      for (let i = 0; i < shardData.length; i++) {
        const d = shardData[i];
        if (activeCrimson > 0.35) {
          const cycle = ((tNow * d.speed + d.phase) % 2.0) / 2.0;
          const factor = 1.0 - cycle * 0.72;
          posAttr.setXYZ(
            i,
            d.base.x * factor + vx,
            d.base.y * factor,
            d.base.z * factor
          );
        } else {
          posAttr.setXYZ(
            i,
            d.base.x + Math.sin(tNow * 0.3 + d.phase) * 0.15,
            d.base.y + Math.cos(tNow * 0.3 + d.phase) * 0.15,
            d.base.z
          );
        }
      }
      posAttr.needsUpdate = true;
    }

    // Update bottom-left live telemetry HUD every frame
    if (hudTextRef.current) {
      const pct = (r.scrollProgress * 100).toFixed(1).padStart(4, '0');
      const stageIdx = Math.min(5, Math.floor(r.scrollProgress * 5.8));
      hudTextRef.current.textContent = `SCROLL: ${pct}% // ${STAGE_LABELS[stageIdx]} // VAULT_EXPLODE: ${explodeDist.toFixed(2)} // CAM_Z: ${camera.position.z.toFixed(2)}`;
    }
  });

  return (
    <>
      <fogExp2 attach="fog" args={[0x09090b, 0.055]} />

      <directionalLight position={[5, 7, 6]} intensity={1.5} color="#ffffff" />
      <directionalLight position={[-6, 3, -5]} intensity={1.1} color="#e4e4e7" />

      <gridHelper args={[24, 36, 0x3f3f46, 0x18181b]} position={[0, -2.25, 0]} />

      <group ref={vaultGroupRef}>
        {/* 1. Outer Titanium Frame */}
        <group>
          {beamSpecs.map(([pos, size], idx) => (
            <mesh key={idx} position={pos}>
              <boxGeometry args={size} />
              <meshStandardMaterial color="#3f3f46" metalness={0.92} roughness={0.25} />
            </mesh>
          ))}
          {cornerPositions.map((pos, idx) => (
            <mesh key={idx} position={pos}>
              <boxGeometry args={[0.22, 0.22, 0.22]} />
              <meshStandardMaterial color="#18181b" metalness={0.88} roughness={0.34} />
            </mesh>
          ))}
        </group>

        {/* 2. 6 Directional Armor Plates */}
        {faceDirs.map((face, idx) => (
          <group
            key={idx}
            ref={(el) => {
              plateRefs.current[idx] = el;
            }}
            rotation={face.rot}
            position={[face.n.x * s, face.n.y * s, face.n.z * s]}
          >
            <mesh>
              <planeGeometry args={[1.72, 1.72]} />
              <meshPhysicalMaterial
                color="#111114"
                metalness={0.1}
                roughness={0.07}
                transparent
                opacity={0.42}
                clearcoat={1.0}
                clearcoatRoughness={0.08}
                side={THREE.DoubleSide}
              />
            </mesh>
            <mesh position={[0, 0.84, 0.02]}>
              <boxGeometry args={[1.76, 0.14, 0.06]} />
              <meshStandardMaterial color="#18181b" metalness={0.88} roughness={0.34} />
            </mesh>
            <mesh position={[0, -0.84, 0.02]}>
              <boxGeometry args={[1.76, 0.14, 0.06]} />
              <meshStandardMaterial color="#18181b" metalness={0.88} roughness={0.34} />
            </mesh>
          </group>
        ))}

        {/* 3. 3 Concentric Machined Rotor Rings */}
        {ringConfigs.map((cfg, idx) => {
          const teeth = Array.from({ length: cfg.teeth }, (_, i) => i);
          return (
            <group
              key={idx}
              ref={(el) => {
                rotorRefs.current[idx] = el;
              }}
            >
              <mesh>
                <torusGeometry args={[cfg.radius, 0.042, 16, 48]} />
                <meshStandardMaterial
                  color={cfg.silver ? '#e4e4e7' : '#3f3f46'}
                  metalness={cfg.silver ? 0.94 : 0.92}
                  roughness={cfg.silver ? 0.18 : 0.25}
                />
              </mesh>
              {teeth.map((i) => {
                const a = (i / cfg.teeth) * Math.PI * 2;
                return (
                  <mesh
                    key={i}
                    position={[
                      Math.cos(a) * (cfg.radius + 0.04),
                      Math.sin(a) * (cfg.radius + 0.04),
                      0,
                    ]}
                    rotation={[0, 0, a + Math.PI / 2]}
                  >
                    <boxGeometry args={[0.035, 0.09, 0.05]} />
                    <meshStandardMaterial color="#e4e4e7" metalness={0.94} roughness={0.18} />
                  </mesh>
                );
              })}
            </group>
          );
        })}

        {/* 4. 8 Radial Locking Pins */}
        {pinConfigs.map((cfg, idx) => (
          <mesh
            key={idx}
            ref={(el) => {
              pinRefs.current[idx] = el;
            }}
            position={[cfg.dir.x * 0.86, cfg.dir.y * 0.86, 0.22]}
            rotation={[0, 0, cfg.angle + Math.PI / 2]}
          >
            <cylinderGeometry args={[0.032, 0.032, 0.42, 12]} />
            <meshStandardMaterial color="#e4e4e7" metalness={0.94} roughness={0.18} />
          </mesh>
        ))}

        {/* 5. Quantum Core */}
        <group ref={quantumCoreRef}>
          <mesh>
            <octahedronGeometry args={[0.28, 0]} />
            <meshStandardMaterial
              ref={innerCrystalMatRef}
              color="#e4e4e7"
              emissive="#10b981"
              emissiveIntensity={0.65}
              metalness={0.6}
              roughness={0.15}
            />
          </mesh>
          <mesh>
            <octahedronGeometry args={[0.36, 1]} />
            <meshBasicMaterial
              ref={coreCageMatRef}
              color="#10b981"
              wireframe
              transparent
              opacity={0.35}
            />
          </mesh>
          <mesh rotation={[Math.PI / 3, 0, 0]}>
            <torusGeometry args={[0.46, 0.008, 8, 64]} />
            <meshBasicMaterial color="#e4e4e7" transparent opacity={0.5} />
          </mesh>
          <pointLight ref={coreLightRef} color="#10b981" intensity={2.0} distance={6} />
        </group>

        {/* 6. Scanner Ring (Stage 01) */}
        <mesh ref={scannerRingRef} rotation={[Math.PI / 2, 0, 0]}>
          <torusGeometry args={[1.55, 0.009, 8, 80]} />
          <meshBasicMaterial ref={scannerMatRef} color="#10b981" transparent opacity={0} />
        </mesh>
      </group>

      {/* 7. Reactive Threat Particles */}
      <points ref={particlesRef}>
        <bufferGeometry>
          <bufferAttribute attach="attributes-position" args={[particlePositions, 3]} />
        </bufferGeometry>
        <pointsMaterial
          ref={particlesMatRef}
          color="#a1a1aa"
          size={0.045}
          transparent
          opacity={0.55}
        />
      </points>
    </>
  );
}

export function SceneCanvas({
  choreoRef,
  runtimeRef,
  hudTextRef,
}: WebGLStageProps) {
  return (
    <div id="webgl-stage-wrap" className="pointer-events-none" aria-hidden="true">
      <Canvas
        className="h-full w-full pointer-events-none"
        style={{ pointerEvents: 'none' }}
        dpr={[1, 2]}
        camera={{ position: [0, 0.35, 6.4], fov: 36, near: 0.1, far: 100 }}
        gl={{
          antialias: true,
          alpha: true,
          powerPreference: 'high-performance',
          toneMapping: THREE.ACESFilmicToneMapping,
          toneMappingExposure: 1.25,
        }}
        onCreated={({ gl, scene }) => applyStudioEnvironment(gl, scene)}
      >
        <VaultStageScene
          choreoRef={choreoRef}
          runtimeRef={runtimeRef}
          hudTextRef={hudTextRef}
        />
      </Canvas>
    </div>
  );
}
