export interface ScrollStage {
  id: string;
  stageNumber: string;
  progress: string;
  title: string;
  subtitle: string;
  description: string;
  align: 'left' | 'right';
  accent: 'cyan' | 'purple' | 'crimson';
  metrics: { label: string; value: string }[];
  hasCta?: boolean;
}

export interface BentoService {
  id: string;
  title: string;
  tag: string;
  description: string;
  metric: string;
  span: string;
  accent: 'cyan' | 'purple' | 'crimson';
}

export interface ComplianceItem {
  code: string;
  name: string;
  status: string;
  detail: string;
}

export const SCROLL_STAGES: ScrollStage[] = [
  {
    id: 'stage-1',
    stageNumber: '01',
    progress: '0%',
    title: 'Attack Surface Monitoring',
    subtitle: 'CONTINUOUS ASSET DISCOVERY',
    description:
      'Map every exposed endpoint, shadow API, cloud bucket, and ephemeral container in real time. Our autonomous telemetry mesh enumerates external and internal vectors before adversaries can probe them.',
    align: 'left',
    accent: 'cyan',
    metrics: [
      { label: 'ASSETS INDEXED', value: '148,920' },
      { label: 'SCAN CADENCE', value: '15s' },
    ],
  },
  {
    id: 'stage-2',
    stageNumber: '02',
    progress: '25%',
    title: 'Real-Time Threat Detection',
    subtitle: 'ANOMALY & INTRUSION TELEMETRY',
    description:
      'Behavioral neural engines correlate packet headers, identity tokens, and lateral movement signatures across hybrid infrastructure—flagging zero-day exploits and credential abuse in milliseconds.',
    align: 'right',
    accent: 'crimson',
    metrics: [
      { label: 'ACTIVE ALERTS', value: '3 BLOCKED' },
      { label: 'FALSE POSITIVES', value: '<0.02%' },
    ],
  },
  {
    id: 'stage-3',
    stageNumber: '03',
    progress: '50%',
    title: 'Automated Zero-Trust Isolation',
    subtitle: 'MICRO-SEGMENTATION ENFORCEMENT',
    description:
      'When an anomaly breaches threshold, compromised workloads are quarantined at the kernel and mesh layer automatically—revoking ephemeral keys and severing east-west lateral paths without downtime.',
    align: 'left',
    accent: 'purple',
    metrics: [
      { label: 'ISOLATION LATENCY', value: '11.4ms' },
      { label: 'POLICY ENGINE', value: 'STRICT' },
    ],
  },
  {
    id: 'stage-4',
    stageNumber: '04',
    progress: '75%',
    title: 'End-to-End Cloud & API Encryption',
    subtitle: 'POST-QUANTUM CRYPTOGRAPHIC FABRIC',
    description:
      'Enforce mutual TLS 1.3, hardware-backed envelope encryption, and automated key rotation across multi-cloud clusters, gRPC streams, and REST gateways with zero plaintext exposure.',
    align: 'right',
    accent: 'cyan',
    metrics: [
      { label: 'CIPHER SUITE', value: 'AES-256-GCM' },
      { label: 'KEY ROTATION', value: 'AUTO / 4H' },
    ],
  },
  {
    id: 'stage-5',
    stageNumber: '05',
    progress: '100%',
    title: '24/7 Managed SOC & Deployment',
    subtitle: 'AUTONOMOUS + HUMAN-IN-THE-LOOP',
    description:
      'Pair deterministic automated defense with elite Tier-3 threat hunters operating around the clock. Deploy our lightweight eBPF sensor and cryptographic proxy across your fleet in under 15 minutes.',
    align: 'left',
    accent: 'purple',
    metrics: [
      { label: 'SOC SLA', value: '<5 MIN' },
      { label: 'COVERAGE', value: '365 / 24 / 7' },
    ],
    hasCta: true,
  },
];

export const BENTO_SERVICES: BentoService[] = [
  {
    id: 'enc-dec-vault',
    title: 'Cryptographic Key Vault & KMS',
    tag: 'ENCRYPTION CORE',
    description:
      'Hardware-isolated HSM key management with automated envelope encryption, zero-knowledge secrets injection, and FIPS 140-3 readiness.',
    metric: '256-bit / PQ-Ready',
    span: 'md:col-span-2',
    accent: 'cyan',
  },
  {
    id: 'zero-trust-mesh',
    title: 'Zero-Trust Identity Mesh',
    tag: 'MICRO-SEGMENTATION',
    description:
      'Per-request cryptographic attestation for every microservice, user session, and CI/CD runner.',
    metric: '0 Implicit Trust',
    span: 'md:col-span-1',
    accent: 'purple',
  },
  {
    id: 'threat-intel',
    title: 'Autonomous Threat Hunting',
    tag: 'THREAT INTEL',
    description:
      'Live adversary telemetry feeds combined with eBPF kernel tracing to neutralize ransomware and C2 beacons.',
    metric: '<12ms Containment',
    span: 'md:col-span-1',
    accent: 'crimson',
  },
  {
    id: 'api-shield',
    title: 'Cloud & API Perimeter Shield',
    tag: 'EDGE DEFENSE',
    description:
      'Schema-aware WAF, DDoS absorption, and BOLA/IDOR exploit prevention across Kubernetes, serverless, and multi-region edges.',
    metric: '100 Gbps Scrubbing',
    span: 'md:col-span-2',
    accent: 'cyan',
  },
  {
    id: 'cloud-posture',
    title: 'Continuous Cloud Posture (CSPM)',
    tag: 'COMPLIANCE',
    description:
      'Real-time drift detection for AWS, GCP, and Azure IAM policies, Terraform plans, and container registries.',
    metric: '420+ Policy Rules',
    span: 'md:col-span-1',
    accent: 'purple',
  },
  {
    id: 'incident-response',
    title: 'Rapid Incident Forensics',
    tag: 'MANAGED SOC',
    description:
      'Immutable audit logs, memory snapshot capture, and dedicated Tier-3 responders on standby 24/7.',
    metric: '99.99% Uptime SLA',
    span: 'md:col-span-2',
    accent: 'cyan',
  },
];

export const COMPLIANCE_STANDARDS: ComplianceItem[] = [
  {
    code: 'ISO 27001',
    name: 'Information Security Management',
    status: 'CERTIFIED',
    detail: 'Annual independent ISMS audit & continuous control monitoring.',
  },
  {
    code: 'SOC 2 TYPE II',
    name: 'Security, Availability & Confidentiality',
    status: 'VERIFIED',
    detail: 'Attested operational controls across all production clusters.',
  },
  {
    code: 'OWASP',
    name: 'ASVS Level 3 & Top 10 Shield',
    status: 'ENFORCED',
    detail: 'Automated runtime protection against injection, broken auth & API flaws.',
  },
];
