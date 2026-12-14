-- Idempotent v3 migration for Endpoint Nodes & File Integrity Monitoring (FIM)

create table if not exists public.endpoint_nodes (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  label text not null,
  enrollment_key_hash text unique not null,
  node_token_hash text unique,
  hostname text,
  os_info text,
  cpu_model text,
  cpu_cores int,
  ram_total_gb numeric(6,2),
  ram_used_pct numeric(5,2),
  disk_used_pct numeric(5,2),
  local_ip text,
  uptime_sec bigint,
  watched_path text,
  status text not null default 'PENDING',
  last_seen_at timestamptz
);

create table if not exists public.endpoint_files (
  id uuid primary key default gen_random_uuid(),
  node_id uuid not null references public.endpoint_nodes(id) on delete cascade,
  relative_path text not null,
  file_name text not null,
  size_bytes bigint not null,
  permissions text,
  modified_at timestamptz,
  sha256 text not null,
  baseline_sha256 text not null,
  integrity_status text not null default 'VERIFIED',
  risk_flag text,
  updated_at timestamptz not null default now(),
  unique (node_id, relative_path)
);

create index if not exists idx_endpoint_nodes_status_last_seen
  on public.endpoint_nodes (status, last_seen_at);

create index if not exists idx_endpoint_files_node_status
  on public.endpoint_files (node_id, integrity_status);

alter table public.endpoint_nodes enable row level security;
alter table public.endpoint_files enable row level security;
