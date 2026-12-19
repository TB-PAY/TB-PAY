create table if not exists public.tbpay_profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  role text not null check (role in ('admin', 'merchant')),
  merchant_id text,
  created_at timestamptz not null default now(),
  constraint tbpay_profiles_role_merchant_id_check check (
    (role = 'admin' and merchant_id is null) or
    (role = 'merchant' and merchant_id is not null and length(trim(merchant_id)) > 0)
  ),
  constraint tbpay_profiles_merchant_id_unique unique (merchant_id)
);

create table if not exists public.tbpay_records (
  collection_name text not null,
  doc_id text not null,
  merchant_id text,
  data jsonb not null check (jsonb_typeof(data) = 'object'),
  updated_at timestamptz not null default now(),
  primary key (collection_name, doc_id)
);

create index if not exists tbpay_records_merchant_collection_idx
  on public.tbpay_records (merchant_id, collection_name);

create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.tbpay_payment_credentials (
  merchant_id text primary key,
  password_hash text not null,
  failed_attempts integer not null default 0,
  locked_until timestamptz,
  updated_at timestamptz not null default now()
);
alter table public.tbpay_payment_credentials
  add column if not exists failed_attempts integer not null default 0;
alter table public.tbpay_payment_credentials
  add column if not exists locked_until timestamptz;

alter table public.tbpay_profiles enable row level security;
alter table public.tbpay_records enable row level security;
alter table public.tbpay_payment_credentials enable row level security;

create or replace function public.tbpay_is_admin()
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select exists (
    select 1
    from public.tbpay_profiles
    where user_id = auth.uid()
      and role = 'admin'
  );
$$;

create or replace function public.tbpay_current_merchant_id()
returns text
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select merchant_id
  from public.tbpay_profiles
  where user_id = auth.uid()
    and role = 'merchant'
  limit 1;
$$;

revoke all on function public.tbpay_is_admin() from public, anon;
revoke all on function public.tbpay_current_merchant_id() from public, anon;
grant execute on function public.tbpay_is_admin() to authenticated;
grant execute on function public.tbpay_current_merchant_id() to authenticated;

drop policy if exists tbpay_profiles_select_scoped on public.tbpay_profiles;
create policy tbpay_profiles_select_scoped
  on public.tbpay_profiles
  for select
  to authenticated
  using (user_id = auth.uid() or public.tbpay_is_admin());

drop policy if exists tbpay_records_select_scoped on public.tbpay_records;
create policy tbpay_records_select_scoped
  on public.tbpay_records
  for select
  to authenticated
  using (
    (auth.jwt()->>'aal' = 'aal2')
    and (
      public.tbpay_is_admin()
      or (
        collection_name <> 'admin_config'
        and merchant_id = public.tbpay_current_merchant_id()
      )
    )
  );

drop policy if exists tbpay_records_admin_delete on public.tbpay_records;
create policy tbpay_records_admin_delete
  on public.tbpay_records
  for delete
  to authenticated
  using (auth.jwt()->>'aal' = 'aal2' and public.tbpay_is_admin());

revoke all on public.tbpay_profiles, public.tbpay_records, public.tbpay_payment_credentials from anon, authenticated;
grant select on public.tbpay_profiles, public.tbpay_records to authenticated;
grant delete on public.tbpay_records to authenticated;
grant all on public.tbpay_profiles, public.tbpay_records, public.tbpay_payment_credentials to service_role;

create or replace function public.tbpay_set_payment_password(p_merchant_id text, p_password text)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public, extensions
as $$
begin
  if auth.role() is distinct from 'service_role' then
    raise exception 'Service role required';
  end if;
  if p_merchant_id is null or length(p_merchant_id) = 0
    or p_password is null or p_password !~ '^[0-9]{6}$' then
    raise exception 'Invalid payment password input';
  end if;

  insert into public.tbpay_payment_credentials (merchant_id, password_hash, updated_at)
  values (p_merchant_id, extensions.crypt(p_password, extensions.gen_salt('bf')), now())
  on conflict (merchant_id) do update
    set password_hash = excluded.password_hash,
        updated_at = excluded.updated_at;
end;
$$;

create or replace function public.tbpay_verify_payment_password(p_password text)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public, extensions
as $$
declare
  v_merchant_id text;
  v_password_hash text;
  v_failed_attempts integer;
  v_locked_until timestamptz;
begin
  if auth.uid() is null or auth.jwt()->>'aal' is distinct from 'aal2' then
    raise exception 'A verified authenticator session is required';
  end if;

  select merchant_id into v_merchant_id
  from public.tbpay_profiles
  where user_id = auth.uid() and role = 'merchant';
  if v_merchant_id is null then
    raise exception 'Merchant profile required';
  end if;

  select password_hash, failed_attempts, locked_until
    into v_password_hash, v_failed_attempts, v_locked_until
  from public.tbpay_payment_credentials
  where merchant_id = v_merchant_id
  for update;
  if v_password_hash is null or (v_locked_until is not null and v_locked_until > now()) then
    return false;
  end if;

  if p_password is not null and extensions.crypt(p_password, v_password_hash) = v_password_hash then
    update public.tbpay_payment_credentials
      set failed_attempts = 0, locked_until = null, updated_at = now()
    where merchant_id = v_merchant_id;
    return true;
  end if;

  v_failed_attempts := coalesce(v_failed_attempts, 0) + 1;
  update public.tbpay_payment_credentials
    set failed_attempts = v_failed_attempts,
        locked_until = case when v_failed_attempts >= 5 then now() + interval '15 minutes' else null end,
        updated_at = now()
  where merchant_id = v_merchant_id;
  return false;
end;
$$;

create or replace function public.tbpay_change_payment_password(p_current_password text, p_new_password text)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public, extensions
as $$
declare
  v_merchant_id text;
  v_password_hash text;
  v_failed_attempts integer;
  v_locked_until timestamptz;
begin
  if auth.uid() is null or auth.jwt()->>'aal' is distinct from 'aal2' then
    raise exception 'A verified authenticator session is required';
  end if;
  if p_new_password is null or p_new_password !~ '^[0-9]{6}$' then
    raise exception 'New payment password must contain exactly 6 digits';
  end if;

  select merchant_id into v_merchant_id
  from public.tbpay_profiles
  where user_id = auth.uid() and role = 'merchant';
  if v_merchant_id is null then
    raise exception 'Merchant profile required';
  end if;

  select password_hash, failed_attempts, locked_until
    into v_password_hash, v_failed_attempts, v_locked_until
  from public.tbpay_payment_credentials
  where merchant_id = v_merchant_id
  for update;
  if v_password_hash is null or (v_locked_until is not null and v_locked_until > now()) then
    raise exception 'Payment password is unavailable or temporarily locked';
  end if;
  if p_current_password is null
    or extensions.crypt(p_current_password, v_password_hash) <> v_password_hash then
    v_failed_attempts := coalesce(v_failed_attempts, 0) + 1;
    update public.tbpay_payment_credentials
      set failed_attempts = v_failed_attempts,
          locked_until = case when v_failed_attempts >= 5 then now() + interval '15 minutes' else null end,
          updated_at = now()
    where merchant_id = v_merchant_id;
    return false;
  end if;

  update public.tbpay_payment_credentials
    set password_hash = extensions.crypt(p_new_password, extensions.gen_salt('bf')),
        failed_attempts = 0,
        locked_until = null,
        updated_at = now()
  where merchant_id = v_merchant_id;
  return true;
end;
$$;

create or replace function public.tbpay_complete_first_login()
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_merchant_id text;
begin
  if auth.uid() is null or auth.jwt()->>'aal' is distinct from 'aal2' then
    raise exception 'A verified authenticator session is required';
  end if;

  select merchant_id into v_merchant_id
  from public.tbpay_profiles
  where user_id = auth.uid() and role = 'merchant';
  if v_merchant_id is null then
    raise exception 'Merchant profile required';
  end if;

  update public.tbpay_records
  set data = jsonb_set(data, '{isFirstLogin}', 'false'::jsonb, true),
      updated_at = now()
  where collection_name = 'merchants'
    and doc_id = v_merchant_id
    and data->>'isFirstLogin' = 'true';
  return found;
end;
$$;

revoke all on function public.tbpay_set_payment_password(text, text) from public, anon, authenticated;
grant execute on function public.tbpay_set_payment_password(text, text) to service_role;
revoke all on function public.tbpay_verify_payment_password(text) from public, anon;
grant execute on function public.tbpay_verify_payment_password(text) to authenticated;
revoke all on function public.tbpay_change_payment_password(text, text) from public, anon;
grant execute on function public.tbpay_change_payment_password(text, text) to authenticated;
revoke all on function public.tbpay_complete_first_login() from public, anon;
grant execute on function public.tbpay_complete_first_login() to authenticated;

create or replace function public.tbpay_commit_records(p_writes jsonb)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_uid uuid := auth.uid();
  v_role text;
  v_merchant_id text;
  v_item jsonb;
  v_collection text;
  v_id text;
  v_data jsonb;
  v_current jsonb;
  v_next jsonb;
  v_row_merchant_id text;
  v_exists boolean;
  v_merge boolean;
  v_has_expected boolean;
  v_expected jsonb;
  v_amount numeric;
  v_fee numeric;
  v_balance numeric;
  v_pending_total numeric;
begin
  if v_uid is null then
    raise exception 'Authentication required';
  end if;

  select role, merchant_id
    into v_role, v_merchant_id
  from public.tbpay_profiles
  where user_id = v_uid;

  if v_role is null then
    raise exception 'Authenticated user has no TB PAY profile';
  end if;
  if auth.jwt()->>'aal' is distinct from 'aal2' then
    raise exception 'A verified authenticator session is required';
  end if;

  if p_writes is null or jsonb_typeof(p_writes) is distinct from 'array' then
    raise exception 'Writes must be a JSON array';
  end if;
  if jsonb_array_length(p_writes) > 400 then
    raise exception 'Writes must be an array containing at most 400 records';
  end if;

  for v_item in select value from jsonb_array_elements(p_writes)
  loop
    v_collection := v_item->>'collection';
    v_id := v_item->>'id';
    v_data := v_item->'data';
    v_merge := coalesce((v_item->>'merge')::boolean, false);
    v_has_expected := coalesce((v_item->>'has_expected')::boolean, false);
    v_expected := v_item->'expected_data';

    if v_collection is null or v_collection not in (
      'merchants', 'deposits', 'payouts', 'activity_logs',
      'cash_flow', 'ledger_entries', 'admin_config'
    ) or v_id is null or length(v_id) = 0 or length(v_id) > 200
      or jsonb_typeof(v_data) is distinct from 'object' then
      raise exception 'Invalid TB PAY record';
    end if;

    perform pg_advisory_xact_lock(hashtextextended(v_collection || '/' || v_id, 0));

    select data
      into v_current
    from public.tbpay_records
    where collection_name = v_collection and doc_id = v_id
    for update;
    v_exists := found;

    if v_has_expected and (
      (v_exists and v_current is distinct from v_expected)
      or (not v_exists and v_expected is not null and v_expected <> 'null'::jsonb)
    ) then
      raise exception 'Record changed since it was read: %/%', v_collection, v_id;
    end if;

    if v_role = 'merchant' then
      if v_collection = 'merchants' then
        if v_id <> v_merchant_id
          or (v_data - array['savedBankAccounts', 'id']) <> '{}'::jsonb then
          raise exception 'Merchants may only update their saved bank accounts';
        end if;
      elsif v_collection = 'deposits' then
        if v_data->>'merchantId' is distinct from v_merchant_id then
          raise exception 'Merchant may only submit its own deposits';
        end if;
        if not v_exists then
          if v_data->>'status' is distinct from 'Pending'
            or coalesce((v_data->>'amount')::numeric, 0) <= 0
            or coalesce((v_data->>'fee')::numeric, -1) < 0 then
            raise exception 'Invalid pending deposit';
          end if;
        elsif v_current->>'status' is distinct from 'Pending'
          or v_data->>'status' is distinct from 'Pending'
          or (v_data - array['utr', 'utrSubmitted']) is distinct from
             (v_current - array['utr', 'utrSubmitted']) then
          raise exception 'Merchants may only add a UTR to their pending deposits';
        end if;
      elsif v_collection = 'payouts' then
        if v_exists or v_data->>'merchantId' is distinct from v_merchant_id
          or v_data->>'status' is distinct from 'Pending' then
          raise exception 'Merchants may only create their own pending withdrawals';
        end if;
        v_amount := coalesce((v_data->>'amount')::numeric, 0);
        v_fee := coalesce((v_data->>'fee')::numeric, -1);
        if v_amount <= 0 or v_fee < 0 then
          raise exception 'Invalid pending withdrawal amount or fee';
        end if;
        select coalesce((data->>'balance')::numeric, 0)
          into v_balance
        from public.tbpay_records
        where collection_name = 'merchants' and doc_id = v_merchant_id
        for update;
        if not found then
          raise exception 'Merchant wallet is not provisioned';
        end if;
        select coalesce(sum(coalesce((data->>'amount')::numeric, 0) +
                            coalesce((data->>'fee')::numeric, 0)), 0)
          into v_pending_total
        from public.tbpay_records
        where collection_name = 'payouts'
          and merchant_id = v_merchant_id
          and data->>'status' = 'Pending';
        if v_amount + v_fee + v_pending_total > v_balance then
          raise exception 'Insufficient available balance for withdrawal';
        end if;
      elsif v_collection = 'activity_logs' then
        if v_exists
          or v_data->>'merchantId' is distinct from v_merchant_id
          or v_data->>'actorUid' is distinct from v_uid::text then
          raise exception 'Invalid merchant activity record';
        end if;
      else
        raise exception 'Merchants cannot write to %', v_collection;
      end if;
    end if;

    if v_collection = 'merchants' then
      v_row_merchant_id := v_id;
    else
      v_row_merchant_id := coalesce(v_data->>'merchantId', v_current->>'merchantId');
    end if;

    if v_role = 'merchant' and v_row_merchant_id is distinct from v_merchant_id then
      raise exception 'Merchant data must belong to the authenticated merchant';
    end if;

    if v_merge and v_exists then
      v_next := v_current || v_data;
    else
      v_next := v_data;
    end if;

    insert into public.tbpay_records (collection_name, doc_id, merchant_id, data, updated_at)
    values (v_collection, v_id, v_row_merchant_id, v_next, now())
    on conflict (collection_name, doc_id) do update
      set merchant_id = excluded.merchant_id,
          data = excluded.data,
          updated_at = excluded.updated_at;
  end loop;
end;
$$;

revoke all on function public.tbpay_commit_records(jsonb) from public, anon;
grant execute on function public.tbpay_commit_records(jsonb) to authenticated;
