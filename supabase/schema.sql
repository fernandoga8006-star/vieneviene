-- Viene Viene Digital · esquema del servidor (Supabase / PostgreSQL)
-- Todas las escrituras pasan por funciones que validan permisos, licencias y horario en el servidor.

create extension if not exists pgcrypto with schema extensions;

-- ---------- tablas ----------
create table if not exists public.admins(
  user_id uuid primary key references auth.users on delete cascade
);

create table if not exists public.businesses(
  id uuid primary key default gen_random_uuid(),
  name text not null,
  owner_id uuid unique references auth.users on delete set null,
  claim_code text unique,
  status text not null default 'active' check (status in ('active','suspended')),
  courtesy boolean not null default true,
  any_hours boolean not null default false,
  created_at timestamptz not null default now()
);

create table if not exists public.catalog(
  id uuid primary key default gen_random_uuid(),
  biz_id uuid not null references public.businesses on delete cascade,
  name text not null,
  price numeric(10,2),
  needs_model boolean not null default true,
  active boolean not null default true,
  icon text not null default 'gen',
  sort int not null default 0
);

create table if not exists public.employees(
  id uuid primary key default gen_random_uuid(),
  biz_id uuid not null references public.businesses on delete cascade,
  name text not null,
  active boolean not null default true,
  invite_code text unique not null,
  pin_hash text,
  pin_fails int not null default 0,
  token_hash text,
  created_at timestamptz not null default now()
);

create table if not exists public.licenses(
  biz_id uuid references public.businesses on delete cascade,
  j date,
  qty int not null default 0,
  primary key(biz_id,j)
);

create table if not exists public.license_use(
  biz_id uuid references public.businesses on delete cascade,
  j date,
  emp_id uuid references public.employees on delete cascade,
  ts timestamptz not null default now(),
  primary key(biz_id,j,emp_id)
);

create table if not exists public.requests(
  id uuid primary key default gen_random_uuid(),
  biz_id uuid not null references public.businesses on delete cascade,
  qty int not null check (qty between 1 and 100),
  days int not null check (days between 1 and 60),
  j0 date not null,
  pay text not null,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  decided_pay text
);

create table if not exists public.records(
  id uuid primary key default gen_random_uuid(),
  client_id uuid unique not null,
  biz_id uuid not null references public.businesses on delete cascade,
  emp_id uuid not null references public.employees on delete cascade,
  emp_name text not null,
  j date not null,
  ts timestamptz not null,
  created_at timestamptz not null default now(),
  cat_id uuid,
  cat_name text not null,
  model text not null default '',
  price numeric(10,2) not null default 0,
  undone_at timestamptz,
  cancelled_at timestamptz,
  cancel_reason text
);
create index if not exists records_biz_j on public.records(biz_id,j);

create table if not exists public.settlements(
  biz_id uuid references public.businesses on delete cascade,
  j date,
  emp_id uuid references public.employees on delete cascade,
  amount numeric(10,2) not null,
  ts timestamptz not null default now(),
  primary key(biz_id,j,emp_id)
);

create table if not exists public.audit(
  id bigserial primary key,
  ts timestamptz not null default now(),
  actor uuid,
  kind text,
  biz_id uuid,
  action text,
  detail jsonb
);

-- ---------- utilidades ----------
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path=public as $$
  select exists(select 1 from admins where user_id = auth.uid())
$$;

-- negocio que C.E.O_DATA está atendiendo en modo soporte
create table if not exists public.admin_acting(
  user_id uuid primary key references auth.users on delete cascade,
  biz_id uuid references public.businesses on delete cascade
);
alter table public.admin_acting enable row level security;

create or replace function public.my_biz() returns uuid
language sql stable security definer set search_path=public as $$
  select coalesce(
    (select id from businesses where owner_id = auth.uid() and status = 'active' limit 1),
    (select a.biz_id from admin_acting a join admins d on d.user_id = a.user_id where a.user_id = auth.uid())
  )
$$;

create or replace function public.can_read(p_biz uuid) returns boolean
language sql stable security definer set search_path=public as $$
  select public.is_admin() or p_biz = public.my_biz()
$$;

create or replace function public.j_of(p_ts timestamptz) returns date
language sql immutable as $$
  select ((p_ts at time zone 'America/Mexico_City') - interval '6 hours')::date
$$;

create or replace function public.log(p_kind text, p_biz uuid, p_action text, p_detail jsonb)
returns void language sql security definer set search_path=public as $$
  insert into audit(actor,kind,biz_id,action,detail) values(auth.uid(),p_kind,p_biz,p_action,p_detail)
$$;

create or replace function public.new_code(p_prefix text) returns text
language plpgsql volatile set search_path=public,extensions as $$
declare c text; abc text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
begin
  loop
    c := p_prefix || (select string_agg(substr(abc, 1 + (get_byte(gen_random_bytes(1),0) % 32), 1), '') from generate_series(1,6));
    exit when not exists(select 1 from employees where invite_code = c)
          and not exists(select 1 from businesses where claim_code = c);
  end loop;
  return c;
end $$;

-- ---------- seguridad por filas ----------
alter table public.admins enable row level security;
alter table public.businesses enable row level security;
alter table public.catalog enable row level security;
alter table public.employees enable row level security;
alter table public.licenses enable row level security;
alter table public.license_use enable row level security;
alter table public.requests enable row level security;
alter table public.records enable row level security;
alter table public.settlements enable row level security;
alter table public.audit enable row level security;

revoke all on all tables in schema public from anon, authenticated;

drop policy if exists r on public.businesses;
create policy r on public.businesses for select to authenticated using (owner_id = auth.uid() or public.is_admin());
drop policy if exists r on public.catalog;
create policy r on public.catalog for select to authenticated using (public.can_read(biz_id));
drop policy if exists r on public.employees;
create policy r on public.employees for select to authenticated using (public.can_read(biz_id));
drop policy if exists r on public.licenses;
create policy r on public.licenses for select to authenticated using (public.can_read(biz_id));
drop policy if exists r on public.license_use;
create policy r on public.license_use for select to authenticated using (public.can_read(biz_id));
drop policy if exists r on public.requests;
create policy r on public.requests for select to authenticated using (public.can_read(biz_id));
drop policy if exists r on public.records;
create policy r on public.records for select to authenticated using (public.can_read(biz_id));
drop policy if exists r on public.settlements;
create policy r on public.settlements for select to authenticated using (public.can_read(biz_id));
drop policy if exists r on public.audit;
create policy r on public.audit for select to authenticated using (public.is_admin());

grant select on public.businesses, public.catalog, public.licenses, public.license_use,
  public.requests, public.records, public.settlements, public.audit to authenticated;
grant select (id, biz_id, name, active, invite_code, created_at) on public.employees to authenticated;

-- ---------- EMPLEADO (sin cuenta: código de invitación + PIN) ----------
create or replace function public.emp_from_token(p_token text) returns public.employees
language sql stable security definer set search_path=public,extensions as $$
  select * from employees where token_hash = encode(digest(coalesce(p_token,''),'sha256'),'hex') limit 1
$$;

create or replace function public.emp_claim(p_code text, p_pin text) returns json
language plpgsql security definer set search_path=public,extensions as $$
declare e employees; b businesses; tok text;
begin
  if coalesce(p_pin,'') !~ '^[0-9]{4}$' then raise exception 'El PIN debe tener 4 números'; end if;
  select * into e from employees where invite_code = upper(trim(p_code));
  if not found or not e.active then raise exception 'Código no válido. Pide al dueño un enlace nuevo.'; end if;
  if e.pin_fails >= 5 then raise exception 'Bloqueado por intentos fallidos. Pide al dueño un enlace nuevo.'; end if;
  select * into b from businesses where id = e.biz_id;
  if e.pin_hash is null then
    update employees set pin_hash = crypt(p_pin, gen_salt('bf')) where id = e.id;
  elsif e.pin_hash <> crypt(p_pin, e.pin_hash) then
    update employees set pin_fails = pin_fails + 1 where id = e.id;
    raise exception 'PIN incorrecto';
  end if;
  tok := encode(gen_random_bytes(24),'hex');
  update employees set token_hash = encode(digest(tok,'sha256'),'hex'), pin_fails = 0 where id = e.id;
  perform log('emp', e.biz_id, 'emp_login', json_build_object('emp', e.name)::jsonb);
  return json_build_object('token', tok, 'name', e.name, 'biz', b.name);
end $$;

create or replace function public.emp_session(p_token text) returns json
language plpgsql stable security definer set search_path=public,extensions as $$
declare e employees; b businesses; v_j date := j_of(now()); h int; lq int; lu int; mine boolean;
begin
  e := emp_from_token(p_token);
  if e.id is null then raise exception 'SESION'; end if;
  select * into b from businesses where id = e.biz_id;
  h := extract(hour from now() at time zone 'America/Mexico_City');
  select coalesce(max(qty),0) into lq from licenses where biz_id = b.id and j = v_j;
  select count(*) into lu from license_use where biz_id = b.id and j = v_j;
  mine := exists(select 1 from license_use where biz_id = b.id and j = v_j and emp_id = e.id);
  return json_build_object(
    'name', e.name, 'active', e.active, 'biz', b.name, 'status', b.status,
    'open', b.any_hours or h >= 11 or h < 6,
    'license', mine or lu < lq,
    'catalog', coalesce((select json_agg(json_build_object('id',id,'name',name,'price',price,'needs_model',needs_model,'icon',icon) order by sort, name)
                from catalog where biz_id = b.id and active), '[]'::json),
    'models', coalesce((select json_agg(model) from (select model from records where biz_id = b.id and model <> '' and ts > now() - interval '30 days'
                group by model order by count(*) desc limit 6) m), '[]'::json));
end $$;

create or replace function public.emp_capture(p_token text, p_cat uuid, p_model text, p_client uuid, p_ts timestamptz)
returns json language plpgsql security definer set search_path=public,extensions as $$
declare e employees; b businesses; c catalog; r records; v_ts timestamptz; v_j date; h int; lq int; lu int; m text;
begin
  e := emp_from_token(p_token);
  if e.id is null then raise exception 'SESION'; end if;
  select * into r from records where client_id = p_client;
  if found then return row_to_json(r); end if;
  if not e.active then raise exception 'Tu acceso está desactivado. Habla con el dueño.'; end if;
  select * into b from businesses where id = e.biz_id;
  if b.status <> 'active' then raise exception 'Servicio suspendido. Habla con el dueño.'; end if;
  v_ts := least(now(), greatest(coalesce(p_ts, now()), now() - interval '12 hours'));
  v_j := j_of(v_ts);
  h := extract(hour from v_ts at time zone 'America/Mexico_City');
  if not b.any_hours and h >= 6 and h < 11 then raise exception 'Fuera de horario: la jornada es de 11:00 am a 6:00 am'; end if;
  select * into c from catalog where id = p_cat and biz_id = b.id and active;
  if not found then raise exception 'Ese servicio ya no está disponible'; end if;
  m := regexp_replace(trim(coalesce(p_model,'')), '\s+', ' ', 'g');
  if c.needs_model and length(m) < 2 then raise exception 'Escribe el modelo del vehículo'; end if;
  if not c.needs_model then m := ''; else m := upper(left(m,1)) || substr(m,2); end if;
  if not exists(select 1 from license_use where biz_id = b.id and j = v_j and emp_id = e.id) then
    perform pg_advisory_xact_lock(hashtext(b.id::text || v_j::text));
    select coalesce(max(qty),0) into lq from licenses where biz_id = b.id and j = v_j;
    select count(*) into lu from license_use where biz_id = b.id and j = v_j;
    if lu >= lq then raise exception 'No hay licencia disponible hoy. Avisa al dueño.'; end if;
    insert into license_use(biz_id, j, emp_id) values (b.id, v_j, e.id);
  end if;
  insert into records(client_id, biz_id, emp_id, emp_name, j, ts, cat_id, cat_name, model, price)
  values (p_client, b.id, e.id, e.name, v_j, v_ts, c.id, c.name, m, coalesce(c.price,0))
  returning * into r;
  return row_to_json(r);
end $$;

create or replace function public.emp_undo(p_token text, p_rec uuid) returns boolean
language plpgsql security definer set search_path=public,extensions as $$
declare e employees;
begin
  e := emp_from_token(p_token);
  if e.id is null then raise exception 'SESION'; end if;
  update records set undone_at = now()
   where id = p_rec and emp_id = e.id and undone_at is null and cancelled_at is null
     and now() - created_at <= interval '2 minutes';
  if not found then raise exception 'Ya pasaron 2 minutos: pide al dueño que lo cancele'; end if;
  return true;
end $$;

-- ---------- DUEÑO ----------
create or replace function public.req_biz() returns uuid
language plpgsql stable security definer set search_path=public as $$
declare b uuid;
begin
  b := my_biz();
  if b is null then raise exception 'Tu negocio no está activo. Contacta a C.E.O_DATA.'; end if;
  return b;
end $$;

create or replace function public.owner_claim(p_code text) returns uuid
language plpgsql security definer set search_path=public as $$
declare b uuid;
begin
  if auth.uid() is null then raise exception 'Inicia sesión'; end if;
  if exists(select 1 from businesses where owner_id = auth.uid()) then raise exception 'Tu cuenta ya tiene un negocio'; end if;
  update businesses set owner_id = auth.uid(), claim_code = null
   where claim_code = upper(trim(p_code)) and owner_id is null returning id into b;
  if b is null then raise exception 'Código de negocio no válido'; end if;
  perform log('owner', b, 'claim', '{}'::jsonb);
  return b;
end $$;

create or replace function public.owner_add_emp(p_name text) returns text
language plpgsql security definer set search_path=public as $$
declare b uuid := req_biz(); c text := new_code('');
begin
  if length(trim(coalesce(p_name,''))) < 1 then raise exception 'Escribe el nombre'; end if;
  insert into employees(biz_id, name, invite_code) values (b, trim(p_name), c);
  perform log('owner', b, 'emp_add', json_build_object('name', trim(p_name))::jsonb);
  return c;
end $$;

create or replace function public.owner_emp_set(p_emp uuid, p_active boolean) returns void
language plpgsql security definer set search_path=public as $$
declare b uuid := req_biz();
begin
  update employees set active = p_active, token_hash = case when p_active then token_hash else null end
   where id = p_emp and biz_id = b;
  perform log('owner', b, case when p_active then 'emp_on' else 'emp_off' end, json_build_object('emp', p_emp)::jsonb);
end $$;

create or replace function public.owner_emp_reset(p_emp uuid) returns text
language plpgsql security definer set search_path=public as $$
declare b uuid := req_biz(); c text := new_code('');
begin
  update employees set invite_code = c, pin_hash = null, token_hash = null, pin_fails = 0 where id = p_emp and biz_id = b;
  if not found then raise exception 'Empleado no encontrado'; end if;
  perform log('owner', b, 'emp_reset', json_build_object('emp', p_emp)::jsonb);
  return c;
end $$;

create or replace function public.owner_cat_save(p_id uuid, p_name text, p_price numeric, p_needs boolean, p_active boolean)
returns uuid language plpgsql security definer set search_path=public as $$
declare b uuid := req_biz(); v uuid;
begin
  if length(trim(coalesce(p_name,''))) < 1 then raise exception 'Escribe el nombre'; end if;
  if p_price is not null and p_price < 0 then raise exception 'Precio no válido'; end if;
  if p_id is null then
    insert into catalog(biz_id, name, price, needs_model, active, sort)
    values (b, trim(p_name), p_price, p_needs, p_active, (select coalesce(max(sort),0)+1 from catalog where biz_id = b)) returning id into v;
  else
    update catalog set name = trim(p_name), price = p_price, needs_model = p_needs, active = p_active
     where id = p_id and biz_id = b returning id into v;
  end if;
  perform log('owner', b, 'cat_save', json_build_object('name', p_name, 'price', p_price)::jsonb);
  return v;
end $$;

create or replace function public.owner_rename(p_name text) returns void
language plpgsql security definer set search_path=public as $$
declare b uuid := req_biz();
begin
  if length(trim(coalesce(p_name,''))) < 1 then raise exception 'Escribe el nombre'; end if;
  update businesses set name = trim(p_name) where id = b;
end $$;

create or replace function public.owner_request(p_qty int, p_days int, p_pay text) returns uuid
language plpgsql security definer set search_path=public as $$
declare b uuid := req_biz(); v uuid;
begin
  insert into requests(biz_id, qty, days, j0, pay) values (b, p_qty, p_days, j_of(now()), coalesce(p_pay,'Efectivo')) returning id into v;
  perform log('owner', b, 'request', json_build_object('qty', p_qty, 'days', p_days)::jsonb);
  return v;
end $$;

create or replace function public.owner_cancel(p_rec uuid, p_reason text) returns void
language plpgsql security definer set search_path=public as $$
declare b uuid := req_biz();
begin
  update records set cancelled_at = now(), cancel_reason = coalesce(nullif(trim(p_reason),''),'Sin motivo')
   where id = p_rec and biz_id = b and cancelled_at is null;
  perform log('owner', b, 'cancel', json_build_object('rec', p_rec, 'reason', p_reason)::jsonb);
end $$;

create or replace function public.owner_settle(p_j date, p_emp uuid, p_amount numeric) returns void
language plpgsql security definer set search_path=public as $$
declare b uuid := req_biz();
begin
  if p_amount is null then
    delete from settlements where biz_id = b and j = p_j and emp_id = p_emp;
  else
    insert into settlements(biz_id, j, emp_id, amount) values (b, p_j, p_emp, p_amount)
    on conflict (biz_id, j, emp_id) do update set amount = excluded.amount, ts = now();
  end if;
  perform log('owner', b, 'settle', json_build_object('j', p_j, 'emp', p_emp, 'amount', p_amount)::jsonb);
end $$;

create or replace function public.biz_days(p_biz uuid) returns table(j date, n bigint, total numeric)
language plpgsql stable security definer set search_path=public as $$
begin
  if not can_read(p_biz) then raise exception 'Sin acceso'; end if;
  return query select r.j, count(*), coalesce(sum(r.price),0) from records r
   where r.biz_id = p_biz and r.undone_at is null and r.cancelled_at is null
   group by r.j order by r.j desc limit 90;
end $$;

-- ---------- C.E.O_DATA ----------
create or replace function public.admin_act(p_biz uuid) returns void
language plpgsql security definer set search_path=public as $$
begin
  if not is_admin() then raise exception 'Solo C.E.O_DATA'; end if;
  if p_biz is null then delete from admin_acting where user_id = auth.uid(); return; end if;
  insert into admin_acting(user_id, biz_id) values (auth.uid(), p_biz)
    on conflict (user_id) do update set biz_id = excluded.biz_id;
  perform log('admin', p_biz, 'soporte', '{}'::jsonb);
end $$;

create or replace function public.admin_delete_biz(p_biz uuid) returns void
language plpgsql security definer set search_path=public as $$
declare n text; st text;
begin
  if not is_admin() then raise exception 'Solo C.E.O_DATA'; end if;
  select name, status into n, st from businesses where id = p_biz;
  if n is null then raise exception 'Ese negocio ya no existe'; end if;
  if st <> 'suspended' then raise exception 'Primero suspende el negocio'; end if;
  delete from businesses where id = p_biz;
  perform log('admin', null, 'biz_delete', jsonb_build_object('name', n, 'id', p_biz));
end $$;

create or replace function public.req_admin() returns void
language plpgsql stable security definer set search_path=public as $$
begin
  if not is_admin() then raise exception 'Solo C.E.O_DATA'; end if;
end $$;

create or replace function public.admin_create_biz(p_name text) returns text
language plpgsql security definer set search_path=public as $$
declare b uuid; c text := new_code('N');
begin
  perform req_admin();
  insert into businesses(name, claim_code) values (trim(p_name), c) returning id into b;
  insert into catalog(biz_id, name, price, needs_model, icon, sort) values
    (b,'Motocicleta',20,false,'moto',1),(b,'Automóvil',50,false,'auto',2),
    (b,'Camioneta',70,false,'cam',3),(b,'Carga',null,false,'carga',4);
  perform log('admin', b, 'biz_create', json_build_object('name', p_name)::jsonb);
  return c;
end $$;

create or replace function public.admin_overview() returns json
language plpgsql stable security definer set search_path=public as $$
declare v_j date := j_of(now());
begin
  perform req_admin();
  return coalesce((select json_agg(x order by x.created_at) from (
    select b.id, b.name, b.status, b.courtesy, b.claim_code, b.created_at, b.any_hours,
      (select email from auth.users u where u.id = b.owner_id) as owner_email,
      (select coalesce(max(qty),0) from licenses l where l.biz_id = b.id and l.j = v_j) as lic_qty,
      (select count(*) from license_use l where l.biz_id = b.id and l.j = v_j) as lic_used,
      (select count(*) from employees e where e.biz_id = b.id and e.active) as emps,
      (select count(*) from records r where r.biz_id = b.id and r.j = v_j and r.undone_at is null and r.cancelled_at is null) as recs,
      (select coalesce(sum(price),0) from records r where r.biz_id = b.id and r.j = v_j and r.undone_at is null and r.cancelled_at is null) as total,
      (select count(*) from requests q where q.biz_id = b.id and q.status = 'pending') as pending
    from businesses b) x), '[]'::json);
end $$;

create or replace function public.admin_decide(p_req uuid, p_ok boolean, p_pay text) returns void
language plpgsql security definer set search_path=public as $$
declare q requests;
begin
  perform req_admin();
  select * into q from requests where id = p_req and status = 'pending' for update;
  if not found then raise exception 'La solicitud ya fue atendida'; end if;
  if p_ok then
    for i in 0 .. q.days - 1 loop
      insert into licenses(biz_id, j, qty) values (q.biz_id, q.j0 + i, q.qty)
      on conflict (biz_id, j) do update set qty = licenses.qty + excluded.qty;
    end loop;
  end if;
  update requests set status = case when p_ok then 'approved' else 'rejected' end, decided_at = now(), decided_pay = coalesce(p_pay, q.pay) where id = q.id;
  perform log('admin', q.biz_id, case when p_ok then 'approve' else 'reject' end, json_build_object('req', q.id, 'qty', q.qty, 'days', q.days, 'pay', p_pay)::jsonb);
end $$;

create or replace function public.admin_grant(p_biz uuid, p_qty int, p_days int, p_pay text) returns void
language plpgsql security definer set search_path=public as $$
declare v uuid;
begin
  perform req_admin();
  insert into requests(biz_id, qty, days, j0, pay) values (p_biz, p_qty, p_days, j_of(now()), coalesce(p_pay,'Efectivo')) returning id into v;
  perform admin_decide(v, true, p_pay);
end $$;

create or replace function public.admin_set(p_biz uuid, p_status text, p_any_hours boolean) returns void
language plpgsql security definer set search_path=public as $$
begin
  perform req_admin();
  update businesses set status = coalesce(p_status, status), any_hours = coalesce(p_any_hours, any_hours) where id = p_biz;
  perform log('admin', p_biz, 'set', json_build_object('status', p_status, 'any_hours', p_any_hours)::jsonb);
end $$;

-- ---------- permisos de ejecución ----------
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function public.emp_claim(text,text), public.emp_session(text),
  public.emp_capture(text,uuid,text,uuid,timestamptz), public.emp_undo(text,uuid) to anon, authenticated;
grant execute on function public.is_admin(), public.my_biz(), public.can_read(uuid), public.j_of(timestamptz),
  public.owner_claim(text), public.owner_add_emp(text), public.owner_emp_set(uuid,boolean), public.owner_emp_reset(uuid),
  public.owner_cat_save(uuid,text,numeric,boolean,boolean), public.owner_rename(text), public.owner_request(int,int,text),
  public.owner_cancel(uuid,text), public.owner_settle(date,uuid,numeric), public.biz_days(uuid),
  public.admin_create_biz(text), public.admin_overview(), public.admin_decide(uuid,boolean,text),
  public.admin_grant(uuid,int,int,text), public.admin_set(uuid,text,boolean), public.admin_act(uuid), public.admin_delete_biz(uuid) to authenticated;

-- ---------- tiempo real ----------
do $$ begin
  begin alter publication supabase_realtime add table public.records; exception when others then null; end;
  begin alter publication supabase_realtime add table public.requests; exception when others then null; end;
  begin alter publication supabase_realtime add table public.licenses; exception when others then null; end;
  begin alter publication supabase_realtime add table public.businesses; exception when others then null; end;
end $$;
