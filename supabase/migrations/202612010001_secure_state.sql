create table if not exists public.app_state (
  user_id uuid primary key references auth.users(id) on delete cascade,
  revision bigint not null default 0,
  payload jsonb not null default '{"patients":[],"appointments":[],"expenses":[]}'::jsonb,
  updated_at timestamptz not null default now()
);

alter table public.app_state enable row level security;

revoke all on public.app_state from anon, public;
grant select, insert, update on public.app_state to authenticated;

drop policy if exists "Each user can read their own Clareia data" on public.app_state;
create policy "Each user can read their own Clareia data"
  on public.app_state for select to authenticated
  using ((select auth.uid()) = user_id);

drop policy if exists "Each user can create their own Clareia data" on public.app_state;
create policy "Each user can create their own Clareia data"
  on public.app_state for insert to authenticated
  with check ((select auth.uid()) = user_id);

drop policy if exists "Each user can update their own Clareia data" on public.app_state;
create policy "Each user can update their own Clareia data"
  on public.app_state for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
