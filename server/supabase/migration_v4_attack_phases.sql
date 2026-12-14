-- Idempotent v4 migration for Attack-Phase Telemetry, 1s Monitoring & User Report Dispatches

alter table public.security_events
  add column if not exists attack_phase text,
  add column if not exists node_id uuid references public.endpoint_nodes(id) on delete set null,
  add column if not exists node_label text,
  add column if not exists evidence jsonb;

alter table public.endpoint_nodes
  add column if not exists client_email text;

create table if not exists public.report_dispatches (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  recipient_email text not null,
  node_id uuid references public.endpoint_nodes(id) on delete set null,
  node_label text,
  filter_phase text default 'ALL',
  event_count int not null default 0,
  requested_by text not null default 'SOC_ADMIN',
  status text not null default 'PENDING',
  sent_at timestamptz
);

alter table public.report_dispatches enable row level security;

create index if not exists idx_security_events_attack_phase_created
  on public.security_events (attack_phase, created_at desc);

create index if not exists idx_report_dispatches_status_created
  on public.report_dispatches (status, created_at desc);
