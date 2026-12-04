-- Demo platoon for the projector presentation (#show). Soldiers scan a QR and submit to it;
-- it never mixes with the four real platoons and has no usable PIN.

alter table public.platoons drop constraint platoons_code_check;
alter table public.platoons add constraint platoons_code_check check (code ~ '^([12][ab]|demo)$');

insert into public.platoons(code, name, sort, pin_hash)
values ('demo', 'הדגמה', 99, extensions.crypt(gen_random_uuid()::text, extensions.gen_salt('bf')));
insert into public.rounds(platoon, number, open) values ('demo', 1, true);

-- read-only, no login: the projector shows this live
create function public.demo_state() returns jsonb
language sql stable security definer set search_path = '' as $$
  select private.round_json(private.cur_round('demo'))
$$;

-- admin only: wipe the demo submissions
create function public.demo_reset(p_token uuid) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform private.auth_admin(p_token);
  delete from public.bags where round_id in (select id from public.rounds where platoon = 'demo');
  update public.rounds set next_bag = 1, open = true, closed_at = null where platoon = 'demo';
end $$;

-- keep the demo platoon out of logins, PIN resets and the admin overview
create or replace function public.sgt_login(p_pin text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare p public.platoons; t uuid;
begin
  perform private.check_throttle();
  if p_pin ~ '^\d{4}$' then
    select * into p from public.platoons where code <> 'demo' and pin_hash = extensions.crypt(p_pin, pin_hash) limit 1;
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

create or replace function public.admin_overview(p_token uuid) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  perform private.auth_admin(p_token);
  return (select jsonb_agg(jsonb_build_object('code', p.code, 'name', p.name,
                   'current', private.round_json(private.cur_round(p.code))) order by p.sort)
            from public.platoons p where p.code <> 'demo');
end $$;

create or replace function public.reset_pin(p_token uuid, p_platoon text) returns text
language plpgsql security definer set search_path = '' as $$
declare pin text;
begin
  perform private.auth_admin(p_token);
  if p_platoon = 'demo' or not exists (select 1 from public.platoons where code = p_platoon) then raise exception 'platoon'; end if;
  loop
    pin := lpad((floor(random() * 10000))::int::text, 4, '0');
    exit when not exists (select 1 from public.platoons where code <> p_platoon and pin_hash = extensions.crypt(pin, pin_hash));
  end loop;
  update public.platoons set pin_hash = extensions.crypt(pin, extensions.gen_salt('bf')) where code = p_platoon;
  delete from public.sessions where role = 'sgt' and platoon = p_platoon;
  return pin;
end $$;

revoke execute on function public.demo_state(), public.demo_reset(uuid) from public, anon, authenticated;
grant execute on function public.demo_state(), public.demo_reset(uuid) to anon;
