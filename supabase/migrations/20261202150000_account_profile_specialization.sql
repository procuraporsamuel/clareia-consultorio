alter table public.account_profiles
  add column if not exists specialization text not null default '';
