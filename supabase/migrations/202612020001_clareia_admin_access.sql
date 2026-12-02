create table if not exists public.clareia_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table public.clareia_admins enable row level security;
revoke all on public.clareia_admins from anon, public;
grant select on public.clareia_admins to authenticated;

drop policy if exists "Administrators can verify their own Clareia role" on public.clareia_admins;
create policy "Administrators can verify their own Clareia role"
  on public.clareia_admins for select to authenticated
  using ((select auth.uid()) = user_id);

create table if not exists public.account_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text not null,
  full_name text not null default '',
  updated_at timestamptz not null default now()
);

alter table public.account_profiles enable row level security;
revoke all on public.account_profiles from anon, public;
grant select, insert, update on public.account_profiles to authenticated;

drop policy if exists "Users can read their own account profile" on public.account_profiles;
create policy "Users can read their own account profile"
  on public.account_profiles for select to authenticated
  using ((select auth.uid()) = user_id);

drop policy if exists "Users can create their own account profile" on public.account_profiles;
create policy "Users can create their own account profile"
  on public.account_profiles for insert to authenticated
  with check ((select auth.uid()) = user_id);

drop policy if exists "Users can update their own account profile" on public.account_profiles;
create policy "Users can update their own account profile"
  on public.account_profiles for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create policy "Clareia administrators can read all account profiles"
  on public.account_profiles for select to authenticated
  using (exists (select 1 from public.clareia_admins a where a.user_id = (select auth.uid())));

grant delete on public.app_state to authenticated;

drop policy if exists "Clareia administrators can read all app state" on public.app_state;
create policy "Clareia administrators can read all app state"
  on public.app_state for select to authenticated
  using (exists (select 1 from public.clareia_admins a where a.user_id = (select auth.uid())));

drop policy if exists "Clareia administrators can create app state" on public.app_state;
create policy "Clareia administrators can create app state"
  on public.app_state for insert to authenticated
  with check (exists (select 1 from public.clareia_admins a where a.user_id = (select auth.uid())));

drop policy if exists "Clareia administrators can update app state" on public.app_state;
create policy "Clareia administrators can update app state"
  on public.app_state for update to authenticated
  using (exists (select 1 from public.clareia_admins a where a.user_id = (select auth.uid())))
  with check (exists (select 1 from public.clareia_admins a where a.user_id = (select auth.uid())));

drop policy if exists "Clareia administrators can delete app state" on public.app_state;
create policy "Clareia administrators can delete app state"
  on public.app_state for delete to authenticated
  using (exists (select 1 from public.clareia_admins a where a.user_id = (select auth.uid())));
