-- Run this SQL in your Supabase SQL Editor to enable persistent storage
-- for [CYBER ENC-DEC] Security Gateway audit intakes and telemetry events.

create table if not exists public.audit_requests (
  id bigint generated always as identity primary key,
  reference_id text not null unique,
  full_name text not null,
  email text not null,
  organization text not null,
  scopes text[] not null default '{}',
  notes text not null default '',
  created_at timestamptz not null default now()
);

create table if not exists public.security_events (
  id bigint generated always as identity primary key,
  event_id text not null,
  level text not null check (level in ('SECURE', 'WARN', 'ISOLATED')),
  stage text not null,
  client_ip text not null,
  detail text not null,
  risk_score integer not null default 0,
  created_at timestamptz not null default now()
);

alter table public.audit_requests enable row level security;
alter table public.security_events enable row level security;
