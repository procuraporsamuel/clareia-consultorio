create table if not exists public.admin_recovery_tokens (
  token_hash text primary key check (token_hash ~ '^[a-f0-9]{64}$'),
  target_user_id uuid not null references auth.users(id) on delete cascade,
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);
alter table public.admin_recovery_tokens enable row level security;
revoke all on table public.admin_recovery_tokens from public, anon, authenticated;
grant all on table public.admin_recovery_tokens to service_role;
