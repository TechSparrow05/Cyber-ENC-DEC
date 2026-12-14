-- Idempotent v2 migration for [CYBER ENC-DEC] (SEC_ARCH v4.2)

create table if not exists public.burn_secrets (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  ciphertext text not null,
  iv text not null,
  auth_tag text not null
);

create index if not exists idx_burn_secrets_expires_at
  on public.burn_secrets (expires_at);

alter table public.burn_secrets enable row level security;

alter table public.audit_requests
  add column if not exists status text not null default 'NEW';
