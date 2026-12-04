-- סבב בלאי · schema, RLS and RPC functions
-- All client access goes through SECURITY DEFINER functions. Tables have RLS on and no policies.

create extension if not exists pgcrypto with schema extensions;
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

-- ---------- tables ----------
create table public.platoons(
  code text primary key check (code ~ '^[12][ab]$'),
  name text not null,
  sort int not null,
  pin_hash text not null
);

create table public.rounds(
  id bigint generated always as identity primary key,
  platoon text not null references public.platoons(code),
  number int not null,
  open boolean not null default true,
  next_bag int not null default 1,
  created_at timestamptz not null default now(),
  closed_at timestamptz,
  unique(platoon, number)
);

create table public.bags(
  id bigint generated always as identity primary key,
  round_id bigint not null references public.rounds(id) on delete cascade,
  number int not null,
  name text not null check (char_length(name) between 1 and 60),
  sh_have smallint check (sh_have between 0 and 7),
  sh_want smallint check (sh_want between 0 and 7),
  sh_torn boolean not null default false,
  pa_have smallint check (pa_have between 0 and 7),
  pa_want smallint check (pa_want between 0 and 7),
  pa_torn boolean not null default false,
  status text not null default 'sub' check (status in ('sub','in','ready','out')),
  edit_token uuid not null default gen_random_uuid() unique,
  by_sergeant boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(round_id, number),
  check ((sh_have is null) = (sh_want is null)),
  check ((pa_have is null) = (pa_want is null)),
  check (sh_have is not null or pa_have is not null)
);

create table public.admin(
  id int primary key default 1 check (id = 1),
  pw_hash text not null
);

create table public.sessions(
  token uuid primary key default gen_random_uuid(),
  role text not null check (role in ('sgt','admin')),
  platoon text references public.platoons(code) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

create table public.login_fails(
  id bigint generated always as identity primary key,
  ip text not null,
  at timestamptz not null default now()
);

create index on public.rounds(platoon);
create index on public.bags(round_id);
create index on public.sessions(platoon);
create index on public.login_fails(at);

alter table public.platoons enable row level security;
alter table public.rounds enable row level security;
alter table public.bags enable row level security;
alter table public.admin enable row level security;
alter table public.sessions enable row level security;
alter table public.login_fails enable row level security;
revoke all on all tables in schema public from anon, authenticated;

-- ---------- private helpers ----------
create function private.client_ip() returns text
language sql stable set search_path = '' as $$
  select coalesce(nullif(btrim(split_part(
    coalesce(current_setting('request.headers', true), '{}')::json->>'x-forwarded-for', ',', 1)), ''), 'unknown')
$$;

-- raises too_many when one IP failed 8 times in 15 minutes, or 300 failures overall in an hour
create function private.check_throttle() returns void
language plpgsql set search_path = '' as $$
declare v_ip text := private.client_ip();
begin
  if (select count(*) from public.login_fails where ip = v_ip and at > now() - interval '15 minutes') >= 8
     or (select count(*) from public.login_fails where at > now() - interval '1 hour') >= 300 then
    raise exception 'too_many';
  end if;
end $$;

create function private.note_fail() returns void
language sql set search_path = '' as $$
  delete from public.login_fails where at < now() - interval '1 day';
  insert into public.login_fails(ip) values (private.client_ip());
$$;

-- returns the platoon the token may read; sergeants get their own, admin must name one.
-- p_write: refuse admin (view-only) tokens.
create function private.auth(p_token uuid, p_platoon text default null, p_write boolean default false) returns text
language plpgsql stable set search_path = '' as $$
declare s public.sessions;
begin
  select * into s from public.sessions where token = p_token and expires_at > now();
  if not found then raise exception 'auth'; end if;
  if s.role = 'sgt' then return s.platoon; end if;
  if p_write then raise exception 'readonly'; end if;
  if p_platoon is null or not exists (select 1 from public.platoons where code = p_platoon) then
    raise exception 'platoon';
  end if;
  return p_platoon;
end $$;

create function private.auth_admin(p_token uuid) returns void
language plpgsql stable set search_path = '' as $$
begin
  if not exists (select 1 from public.sessions where token = p_token and role = 'admin' and expires_at > now()) then
    raise exception 'auth';
  end if;
end $$;

create function private.cur_round(p_platoon text) returns public.rounds
language sql stable set search_path = '' as $$
  select * from public.rounds where platoon = p_platoon order by number desc limit 1
$$;

-- normalise and validate a bag's contents (name + items); torn means want = have
create function private.fill(p_name text, p_sh_have int, p_sh_want int, p_sh_torn boolean,
                             p_pa_have int, p_pa_want int, p_pa_torn boolean) returns public.bags
language plpgsql immutable set search_path = '' as $$
declare b public.bags;
begin
  b.name := btrim(coalesce(p_name, ''));
  if char_length(b.name) = 0 or char_length(b.name) > 60 then raise exception 'invalid_name'; end if;
  if p_sh_have is null and p_pa_have is null then raise exception 'invalid_empty'; end if;

  b.sh_have := p_sh_have;
  b.sh_torn := p_sh_have is not null and coalesce(p_sh_torn, false);
  b.sh_want := case when p_sh_have is null then null when b.sh_torn then p_sh_have else p_sh_want end;
  if p_sh_have is not null and (p_sh_have not between 0 and 7 or b.sh_want is null
     or b.sh_want not between 0 and 7 or (b.sh_want = b.sh_have and not b.sh_torn)) then
    raise exception 'invalid_size';
  end if;

  b.pa_have := p_pa_have;
  b.pa_torn := p_pa_have is not null and coalesce(p_pa_torn, false);
  b.pa_want := case when p_pa_have is null then null when b.pa_torn then p_pa_have else p_pa_want end;
  if p_pa_have is not null and (p_pa_have not between 0 and 7 or b.pa_want is null
     or b.pa_want not between 0 and 7 or (b.pa_want = b.pa_have and not b.pa_torn)) then
    raise exception 'invalid_size';
  end if;
  return b;
end $$;

create function private.bag_json(b public.bags) returns jsonb
language sql immutable set search_path = '' as $$
  select jsonb_build_object('id', b.id, 'n', b.number, 'name', b.name, 'st', b.status, 'bs', b.by_sergeant,
    'sh', case when b.sh_have is null then null else jsonb_build_object('have', b.sh_have, 'want', b.sh_want, 'torn', b.sh_torn) end,
    'pa', case when b.pa_have is null then null else jsonb_build_object('have', b.pa_have, 'want', b.pa_want, 'torn', b.pa_torn) end)
$$;

create function private.round_json(r public.rounds) returns jsonb
language sql stable set search_path = '' as $$
  select jsonb_build_object('id', r.id, 'round', r.number, 'open', r.open, 'date', r.created_at, 'closed_at', r.closed_at,
    'bags', coalesce((select jsonb_agg(private.bag_json(b) order by b.number) from public.bags b where b.round_id = r.id), '[]'::jsonb))
$$;

-- bag owned by the platoon, locked for update
create function private.own_bag(p_bag bigint, p_platoon text) returns public.bags
language plpgsql set search_path = '' as $$
declare b public.bags;
begin
  select b2.* into b from public.bags b2 join public.rounds r on r.id = b2.round_id
   where b2.id = p_bag and r.platoon = p_platoon for update of b2;
  if not found then raise exception 'notfound'; end if;
  return b;
end $$;

-- ---------- soldier ----------
create function public.round_status(p_platoon text) returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object('name', p.name, 'id', r.id, 'round', r.number, 'open', r.open)
    from public.platoons p join public.rounds r on r.platoon = p.code
   where p.code = p_platoon order by r.number desc limit 1
$$;

create function public.submit_bag(p_platoon text, p_name text,
  p_sh_have int default null, p_sh_want int default null, p_sh_torn boolean default false,
  p_pa_have int default null, p_pa_want int default null, p_pa_torn boolean default false) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r public.rounds; v public.bags; b public.bags;
begin
  select * into r from public.rounds where platoon = p_platoon order by number desc limit 1 for update;
  if not found then raise exception 'platoon'; end if;
  if not r.open then raise exception 'closed'; end if;
  if (select count(*) from public.bags where round_id = r.id) >= 300 then raise exception 'full'; end if;
  v := private.fill(p_name, p_sh_have, p_sh_want, p_sh_torn, p_pa_have, p_pa_want, p_pa_torn);
  insert into public.bags(round_id, number, name, sh_have, sh_want, sh_torn, pa_have, pa_want, pa_torn)
  values (r.id, r.next_bag, v.name, v.sh_have, v.sh_want, v.sh_torn, v.pa_have, v.pa_want, v.pa_torn)
  returning * into b;
  update public.rounds set next_bag = next_bag + 1 where id = r.id;
  return jsonb_build_object('n', b.number, 'token', b.edit_token, 'round_id', r.id);
end $$;

create function public.get_my_bag(p_token uuid) returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object('bag', private.bag_json(b), 'round_id', r.id,
           'current', r.id = (private.cur_round(r.platoon)).id, 'open', r.open,
           'editable', b.status = 'sub' and r.open and r.id = (private.cur_round(r.platoon)).id)
    from public.bags b join public.rounds r on r.id = b.round_id
   where b.edit_token = p_token
$$;

create function public.update_bag(p_token uuid, p_name text,
  p_sh_have int default null, p_sh_want int default null, p_sh_torn boolean default false,
  p_pa_have int default null, p_pa_want int default null, p_pa_torn boolean default false) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare b public.bags; r public.rounds; v public.bags;
begin
  select * into b from public.bags where edit_token = p_token for update;
  if not found then raise exception 'notfound'; end if;
  select * into r from public.rounds where id = b.round_id;
  if r.id <> (private.cur_round(r.platoon)).id or not r.open then raise exception 'closed'; end if;
  if b.status <> 'sub' then raise exception 'locked'; end if;
  v := private.fill(p_name, p_sh_have, p_sh_want, p_sh_torn, p_pa_have, p_pa_want, p_pa_torn);
  update public.bags set name = v.name, sh_have = v.sh_have, sh_want = v.sh_want, sh_torn = v.sh_torn,
         pa_have = v.pa_have, pa_want = v.pa_want, pa_torn = v.pa_torn, updated_at = now()
   where id = b.id;
  return jsonb_build_object('n', b.number, 'token', b.edit_token, 'round_id', r.id);
end $$;

-- ---------- sergeant ----------
create function public.sgt_login(p_pin text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare p public.platoons; t uuid;
begin
  perform private.check_throttle();
  if p_pin ~ '^\d{4}$' then
    select * into p from public.platoons where pin_hash = extensions.crypt(p_pin, pin_hash) limit 1;
  end if;
  if p.code is null then
    perform private.note_fail();
    return jsonb_build_object('ok', false, 'err', 'bad_pin');
  end if;
  delete from public.sessions where expires_at < now();
  insert into public.sessions(role, platoon, expires_at) values ('sgt', p.code, now() + interval '120 days')
  returning token into t;
  return jsonb_build_object('ok', true, 'token', t, 'platoon', p.code, 'name', p.name);
end $$;

create function public.logout(p_token uuid) returns void
language sql security definer set search_path = '' as $$
  delete from public.sessions where token = p_token
$$;

create function public.sgt_state(p_token uuid, p_platoon text default null) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare pl text := private.auth(p_token, p_platoon); r public.rounds;
begin
  r := private.cur_round(pl);
  return jsonb_build_object('platoon', pl,
    'name', (select name from public.platoons where code = pl),
    'current', private.round_json(r),
    'has_history', exists (select 1 from public.rounds where platoon = pl and number < r.number));
end $$;

create function public.list_rounds(p_token uuid, p_platoon text default null) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare pl text := private.auth(p_token, p_platoon); cur int := (private.cur_round(pl)).number;
begin
  return coalesce((select jsonb_agg(private.round_json(r) order by r.number desc)
                     from public.rounds r where r.platoon = pl and r.number < cur), '[]'::jsonb);
end $$;

create function public.set_status(p_token uuid, p_bag bigint, p_status text) returns void
language plpgsql security definer set search_path = '' as $$
declare pl text := private.auth(p_token, null, true); b public.bags;
begin
  if p_status not in ('sub','in','ready','out') then raise exception 'invalid_status'; end if;
  b := private.own_bag(p_bag, pl);
  if b.round_id <> (private.cur_round(pl)).id and p_status <> 'out' then raise exception 'past'; end if;
  update public.bags set status = p_status, updated_at = now() where id = b.id;
end $$;

-- every not-returned bag of the round becomes 'out', except the numbers in p_keep ('sub' ones among them become 'in')
create function public.bulk_return(p_token uuid, p_round bigint, p_keep int[] default '{}') returns int
language plpgsql security definer set search_path = '' as $$
declare pl text := private.auth(p_token, null, true); n int;
begin
  if not exists (select 1 from public.rounds where id = p_round and platoon = pl) then raise exception 'notfound'; end if;
  update public.bags set status = case when number = any(coalesce(p_keep, '{}'))
                                       then (case when status = 'sub' then 'in' else status end) else 'out' end,
         updated_at = now()
   where round_id = p_round and status <> 'out';
  get diagnostics n = row_count;
  return n;
end $$;

create function public.add_bag(p_token uuid, p_name text,
  p_sh_have int default null, p_sh_want int default null, p_sh_torn boolean default false,
  p_pa_have int default null, p_pa_want int default null, p_pa_torn boolean default false) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare pl text := private.auth(p_token, null, true); r public.rounds; v public.bags; b public.bags;
begin
  select * into r from public.rounds where platoon = pl order by number desc limit 1 for update;
  v := private.fill(p_name, p_sh_have, p_sh_want, p_sh_torn, p_pa_have, p_pa_want, p_pa_torn);
  insert into public.bags(round_id, number, name, sh_have, sh_want, sh_torn, pa_have, pa_want, pa_torn, status, by_sergeant)
  values (r.id, r.next_bag, v.name, v.sh_have, v.sh_want, v.sh_torn, v.pa_have, v.pa_want, v.pa_torn, 'in', true)
  returning * into b;
  update public.rounds set next_bag = next_bag + 1 where id = r.id;
  return private.bag_json(b);
end $$;

create function public.edit_bag(p_token uuid, p_bag bigint, p_name text,
  p_sh_have int default null, p_sh_want int default null, p_sh_torn boolean default false,
  p_pa_have int default null, p_pa_want int default null, p_pa_torn boolean default false) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare pl text := private.auth(p_token, null, true); b public.bags; v public.bags;
begin
  b := private.own_bag(p_bag, pl);
  if b.round_id <> (private.cur_round(pl)).id then raise exception 'past'; end if;
  v := private.fill(p_name, p_sh_have, p_sh_want, p_sh_torn, p_pa_have, p_pa_want, p_pa_torn);
  update public.bags set name = v.name, sh_have = v.sh_have, sh_want = v.sh_want, sh_torn = v.sh_torn,
         pa_have = v.pa_have, pa_want = v.pa_want, pa_torn = v.pa_torn, updated_at = now()
   where id = b.id returning * into b;
  return private.bag_json(b);
end $$;

create function public.delete_bag(p_token uuid, p_bag bigint) returns void
language plpgsql security definer set search_path = '' as $$
declare pl text := private.auth(p_token, null, true); b public.bags;
begin
  b := private.own_bag(p_bag, pl);
  if b.round_id <> (private.cur_round(pl)).id then raise exception 'past'; end if;
  delete from public.bags where id = b.id;
end $$;

create function public.toggle_open(p_token uuid, p_open boolean) returns boolean
language plpgsql security definer set search_path = '' as $$
declare pl text := private.auth(p_token, null, true); r public.rounds := private.cur_round(pl);
begin
  update public.rounds set open = p_open, closed_at = case when p_open then null else now() end where id = r.id;
  return p_open;
end $$;

create function public.new_round(p_token uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare pl text := private.auth(p_token, null, true); r public.rounds; n public.rounds;
begin
  select * into r from public.rounds where platoon = pl order by number desc limit 1 for update;
  update public.rounds set open = false, closed_at = coalesce(closed_at, now()) where id = r.id;
  insert into public.rounds(platoon, number, open) values (pl, r.number + 1, true) returning * into n;
  return private.round_json(n);
end $$;

-- ---------- admin ----------
create function public.admin_login(p_pw text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare t uuid;
begin
  perform private.check_throttle();
  if not exists (select 1 from public.admin where pw_hash = extensions.crypt(coalesce(p_pw, ''), pw_hash)) then
    perform private.note_fail();
    return jsonb_build_object('ok', false, 'err', 'bad_pw');
  end if;
  delete from public.sessions where expires_at < now();
  insert into public.sessions(role, expires_at) values ('admin', now() + interval '30 days') returning token into t;
  return jsonb_build_object('ok', true, 'token', t);
end $$;

create function public.admin_overview(p_token uuid) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  perform private.auth_admin(p_token);
  return (select jsonb_agg(jsonb_build_object('code', p.code, 'name', p.name,
                   'current', private.round_json(private.cur_round(p.code))) order by p.sort)
            from public.platoons p);
end $$;

-- new random 4-digit PIN, different from every other platoon's; signs that platoon's sergeants out
create function public.reset_pin(p_token uuid, p_platoon text) returns text
language plpgsql security definer set search_path = '' as $$
declare pin text;
begin
  perform private.auth_admin(p_token);
  if not exists (select 1 from public.platoons where code = p_platoon) then raise exception 'platoon'; end if;
  loop
    pin := lpad((floor(random() * 10000))::int::text, 4, '0');
    exit when not exists (select 1 from public.platoons where code <> p_platoon and pin_hash = extensions.crypt(pin, pin_hash));
  end loop;
  update public.platoons set pin_hash = extensions.crypt(pin, extensions.gen_salt('bf')) where code = p_platoon;
  delete from public.sessions where role = 'sgt' and platoon = p_platoon;
  return pin;
end $$;

-- ---------- grants ----------
revoke execute on all functions in schema public from public, anon, authenticated;
revoke execute on all functions in schema private from public, anon, authenticated;
grant execute on function
  public.round_status(text),
  public.submit_bag(text, text, int, int, boolean, int, int, boolean),
  public.get_my_bag(uuid),
  public.update_bag(uuid, text, int, int, boolean, int, int, boolean),
  public.sgt_login(text),
  public.logout(uuid),
  public.sgt_state(uuid, text),
  public.list_rounds(uuid, text),
  public.set_status(uuid, bigint, text),
  public.bulk_return(uuid, bigint, int[]),
  public.add_bag(uuid, text, int, int, boolean, int, int, boolean),
  public.edit_bag(uuid, bigint, text, int, int, boolean, int, int, boolean),
  public.delete_bag(uuid, bigint),
  public.toggle_open(uuid, boolean),
  public.new_round(uuid),
  public.admin_login(text),
  public.admin_overview(uuid),
  public.reset_pin(uuid, text)
to anon;
