-- GRO.V GYM 회원 앱: 테이블, 역할, 행 단위 권한(RLS), 가입 코드, 로그인 잠금, 사진 저장소
create extension if not exists pgcrypto with schema extensions;

create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated, service_role;

create type public.role_t as enum ('member','trainer','admin');

-- ── 사람 ──────────────────────────────────────────────
create table public.profiles (
  id uuid primary key default gen_random_uuid(),
  user_id uuid unique references auth.users(id) on delete set null,
  role public.role_t not null,
  name text not null check (char_length(name) between 1 and 30),
  trainer_id uuid references public.profiles(id) on delete set null,
  goal text check (char_length(goal) <= 60),
  tag text check (char_length(tag) <= 40),
  plan text check (char_length(plan) <= 40),
  start_date date,
  end_date date,
  pt_left int check (pt_left >= 0),
  pt_total int check (pt_total >= 0),
  active boolean not null default true,
  created_at timestamptz not null default now()
);
create index on public.profiles (trainer_id);

-- 로그인 정보(클라이언트는 관리자만 전화번호 열람)
create table public.accounts (
  profile_id uuid primary key references public.profiles(id) on delete cascade,
  phone text not null unique check (phone ~ '^01[0-9]{8,9}$'),
  login_email text unique
);
create table public.signup_codes (
  profile_id uuid primary key references public.profiles(id) on delete cascade,
  code_hash text not null,
  expires_at timestamptz not null,
  attempts int not null default 0
);
create table public.login_guard (
  phone text primary key,
  fails int not null default 0,
  locked_until timestamptz
);
create table public.auth_allow (
  email text primary key,
  created_at timestamptz not null default now()
);

-- ── 기록 ──────────────────────────────────────────────
create table public.workout_logs (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.profiles(id) on delete cascade,
  d date not null,
  ex text not null check (char_length(ex) between 1 and 40),
  g text check (char_length(g) <= 10),
  kg numeric(6,2) not null default 0 check (kg >= 0 and kg <= 1000),
  reps int not null check (reps between 1 and 1000),
  sets int not null default 1 check (sets between 1 and 100),
  created_at timestamptz not null default now()
);
create index on public.workout_logs (member_id, d);

create table public.pt_notes (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.profiles(id) on delete cascade,
  trainer_id uuid not null references public.profiles(id),
  d date not null,
  title text not null check (char_length(title) between 1 and 60),
  items jsonb not null default '[]' check (jsonb_typeof(items) = 'array' and jsonb_array_length(items) <= 30),
  comment text not null default '' check (char_length(comment) <= 2000),
  home text not null default '' check (char_length(home) <= 300),
  photos text[] not null default '{}' check (cardinality(photos) <= 6),
  created_at timestamptz not null default now()
);
create index on public.pt_notes (member_id, d);

create table public.plans (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.profiles(id) on delete cascade,
  trainer_id uuid not null references public.profiles(id),
  d date not null,
  title text not null check (char_length(title) between 1 and 60),
  items jsonb not null default '[]' check (jsonb_typeof(items) = 'array' and jsonb_array_length(items) <= 30),
  memo text not null default '' check (char_length(memo) <= 300),
  unique (member_id, d)
);

create table public.bookings (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.profiles(id) on delete cascade,
  trainer_id uuid not null references public.profiles(id),
  d date not null,
  t time not null,
  memo text not null default '' check (char_length(memo) <= 60),
  unique (trainer_id, d, t)
);
create index on public.bookings (member_id, d);

create table public.diet (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.profiles(id) on delete cascade,
  d date not null,
  meal text not null check (meal in ('아침','점심','저녁','간식')),
  name text not null check (char_length(name) between 1 and 40),
  qty numeric(5,2) not null check (qty > 0 and qty <= 20)
);
create index on public.diet (member_id, d);

create table public.diet_pics (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.profiles(id) on delete cascade,
  d date not null,
  meal text not null check (meal in ('아침','점심','저녁','간식')),
  memo text not null default '' check (char_length(memo) <= 200),
  path text not null,
  trainer_comment text not null default '' check (char_length(trainer_comment) <= 300),
  created_at timestamptz not null default now()
);
create index on public.diet_pics (member_id, d);

-- 회원 특이사항: 트레이너만 (회원 본인 포함 누구도 못 읽음)
create table public.traits (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.profiles(id) on delete cascade,
  trainer_id uuid not null references public.profiles(id),
  category text not null check (category in ('부상·통증','체형','성향','생활','기타')),
  body text not null check (char_length(body) between 1 and 300),
  d date not null default current_date
);
create index on public.traits (member_id);

create table public.gx_bookings (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.profiles(id) on delete cascade,
  class_id text not null check (char_length(class_id) <= 10),
  d date not null,
  unique (member_id, class_id, d)
);

create table public.inbody (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.profiles(id) on delete cascade,
  trainer_id uuid not null references public.profiles(id),
  d date not null,
  weight numeric(5,1) not null check (weight between 20 and 300),
  muscle numeric(5,1) check (muscle between 5 and 100),
  fat numeric(4,1) check (fat between 1 and 70),
  unique (member_id, d)
);

create table public.consents (
  id bigint generated always as identity primary key,
  profile_id uuid not null references public.profiles(id) on delete cascade,
  kind text not null check (kind in ('privacy','health')),
  version text not null check (char_length(version) <= 20),
  agreed_at timestamptz not null default now(),
  unique (profile_id, kind, version)
);

create table public.holds (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.profiles(id) on delete cascade,
  from_date date not null,
  days int not null check (days in (7,14,21,30)),
  status text not null default 'requested' check (status in ('requested','approved','rejected')),
  created_at timestamptz not null default now()
);

-- ── 권한 도우미 (API에 노출되지 않는 private 스키마) ──
create function private.my_pid() returns uuid language sql stable security definer set search_path = '' as $$
  select id from public.profiles where user_id = auth.uid() and active
$$;
create function private.my_role() returns public.role_t language sql stable security definer set search_path = '' as $$
  select role from public.profiles where user_id = auth.uid() and active
$$;
create function private.my_trainer() returns uuid language sql stable security definer set search_path = '' as $$
  select trainer_id from public.profiles where user_id = auth.uid() and active and role = 'member'
$$;
create function private.is_my_member(mid uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.profiles m join public.profiles t on t.id = m.trainer_id
    where m.id = mid and m.role = 'member' and t.user_id = auth.uid() and t.role = 'trainer' and t.active)
$$;
create function private.is_me_member(mid uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = mid and user_id = auth.uid() and role = 'member' and active)
$$;
create function private.can_see_member(mid uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select private.is_me_member(mid) or private.is_my_member(mid)
$$;
create function private.has_health_consent(mid uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.consents where profile_id = mid and kind = 'health')
$$;
create function private.path_member(p text) returns uuid language plpgsql immutable set search_path = '' as $$
begin
  return split_part(p, '/', 1)::uuid;
exception when others then
  return null;
end $$;
revoke all on all functions in schema private from public, anon;
grant execute on all functions in schema private to authenticated, service_role;

-- 트레이너 아이디는 항상 본인으로 채움
create function private.set_trainer_id() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is not null then
    new.trainer_id := private.my_pid();
  end if;
  return new;
end $$;
create trigger t_trainer before insert or update on public.pt_notes for each row execute function private.set_trainer_id();
create trigger t_trainer before insert or update on public.plans for each row execute function private.set_trainer_id();
create trigger t_trainer before insert or update on public.bookings for each row execute function private.set_trainer_id();
create trigger t_trainer before insert or update on public.traits for each row execute function private.set_trainer_id();
create trigger t_trainer before insert or update on public.inbody for each row execute function private.set_trainer_id();

-- PT 일지를 쓰면 회원 PT 잔여 1회 차감
create function private.pt_used() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  update public.profiles set pt_left = pt_left - 1 where id = new.member_id and pt_left > 0;
  return new;
end $$;
create trigger t_pt_used after insert on public.pt_notes for each row execute function private.pt_used();

-- 관리자가 만든 계정 외에는 가입 차단
create function private.guard_auth_signup() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if not exists (select 1 from public.auth_allow where email = new.email) then
    raise exception 'signup is disabled';
  end if;
  delete from public.auth_allow where email = new.email;
  return new;
end $$;
grant usage on schema private to supabase_auth_admin;
grant execute on function private.guard_auth_signup() to supabase_auth_admin;
create trigger guard_signup before insert on auth.users for each row execute function private.guard_auth_signup();

-- ── 테이블 권한 ───────────────────────────────────────
revoke all on all tables in schema public from anon;
revoke all on public.accounts, public.signup_codes, public.login_guard, public.auth_allow from authenticated;
grant select (profile_id, phone) on public.accounts to authenticated;

alter table public.profiles enable row level security;
alter table public.accounts enable row level security;
alter table public.signup_codes enable row level security;
alter table public.login_guard enable row level security;
alter table public.auth_allow enable row level security;
alter table public.workout_logs enable row level security;
alter table public.pt_notes enable row level security;
alter table public.plans enable row level security;
alter table public.bookings enable row level security;
alter table public.diet enable row level security;
alter table public.diet_pics enable row level security;
alter table public.traits enable row level security;
alter table public.gx_bookings enable row level security;
alter table public.inbody enable row level security;
alter table public.consents enable row level security;
alter table public.holds enable row level security;

-- profiles: 본인, 담당 회원, 내 트레이너, 관리자. 수정은 관리자만(정해진 칸만)
revoke insert, update, delete on public.profiles from authenticated;
grant update (name, trainer_id, goal, tag, plan, start_date, end_date, pt_left, pt_total, active) on public.profiles to authenticated;
create policy p_sel on public.profiles for select to authenticated using (
  id = (select private.my_pid()) or private.is_my_member(id) or id = (select private.my_trainer()) or (select private.my_role()) = 'admin');
create policy p_upd on public.profiles for update to authenticated
  using ((select private.my_role()) = 'admin') with check ((select private.my_role()) = 'admin');

create policy a_sel on public.accounts for select to authenticated using ((select private.my_role()) = 'admin');

-- 운동 기록: 회원 본인이 쓰고, 담당 트레이너는 읽기만
create policy w_sel on public.workout_logs for select to authenticated using (private.can_see_member(member_id));
create policy w_ins on public.workout_logs for insert to authenticated with check (private.is_me_member(member_id));
create policy w_upd on public.workout_logs for update to authenticated using (private.is_me_member(member_id)) with check (private.is_me_member(member_id));
create policy w_del on public.workout_logs for delete to authenticated using (private.is_me_member(member_id));

-- PT 일지: 담당 트레이너가 쓰고, 회원은 읽기만. 사진은 그 회원 폴더 것만
create policy n_sel on public.pt_notes for select to authenticated using (private.can_see_member(member_id));
create policy n_ins on public.pt_notes for insert to authenticated with check (
  private.is_my_member(member_id) and not exists (select 1 from unnest(photos) p where private.path_member(p) is distinct from member_id));
create policy n_upd on public.pt_notes for update to authenticated using (private.is_my_member(member_id)) with check (
  private.is_my_member(member_id) and not exists (select 1 from unnest(photos) p where private.path_member(p) is distinct from member_id));
create policy n_del on public.pt_notes for delete to authenticated using (private.is_my_member(member_id));

-- 루틴: 트레이너가 쓰고, 회원은 읽고 지우기("이대로 했어요"/"일정 지우기")
create policy pl_sel on public.plans for select to authenticated using (private.can_see_member(member_id));
create policy pl_ins on public.plans for insert to authenticated with check (private.is_my_member(member_id));
create policy pl_upd on public.plans for update to authenticated using (private.is_my_member(member_id)) with check (private.is_my_member(member_id));
create policy pl_del on public.plans for delete to authenticated using (private.can_see_member(member_id));

-- PT 예약: 트레이너만 넣고, 회원은 보기만
create policy b_sel on public.bookings for select to authenticated using (private.can_see_member(member_id));
create policy b_ins on public.bookings for insert to authenticated with check (private.is_my_member(member_id));
create policy b_upd on public.bookings for update to authenticated using (private.is_my_member(member_id)) with check (private.is_my_member(member_id));
create policy b_del on public.bookings for delete to authenticated using (private.is_my_member(member_id));

-- 식단: 회원 본인이 쓰고, 트레이너는 읽기
create policy d_sel on public.diet for select to authenticated using (private.can_see_member(member_id));
create policy d_ins on public.diet for insert to authenticated with check (private.is_me_member(member_id));
create policy d_del on public.diet for delete to authenticated using (private.is_me_member(member_id));
revoke update on public.diet from authenticated;

-- 식단 사진: 회원이 올리고 지움, 트레이너는 코멘트 칸만 수정
revoke update on public.diet_pics from authenticated;
grant update (trainer_comment) on public.diet_pics to authenticated;
create policy dp_sel on public.diet_pics for select to authenticated using (private.can_see_member(member_id));
create policy dp_ins on public.diet_pics for insert to authenticated with check (
  private.is_me_member(member_id) and private.path_member(path) = member_id and trainer_comment = '');
create policy dp_upd on public.diet_pics for update to authenticated using (private.is_my_member(member_id)) with check (private.is_my_member(member_id));
create policy dp_del on public.diet_pics for delete to authenticated using (private.is_me_member(member_id));

-- 특이사항: 담당 트레이너만. 회원이 건강정보 동의를 한 뒤에만 적을 수 있음
create policy tr_sel on public.traits for select to authenticated using (private.is_my_member(member_id));
create policy tr_ins on public.traits for insert to authenticated with check (private.is_my_member(member_id) and private.has_health_consent(member_id));
create policy tr_upd on public.traits for update to authenticated using (private.is_my_member(member_id)) with check (private.is_my_member(member_id) and private.has_health_consent(member_id));
create policy tr_del on public.traits for delete to authenticated using (private.is_my_member(member_id));

-- GX 예약: 회원 본인만
create policy gx_all on public.gx_bookings for all to authenticated using (private.is_me_member(member_id)) with check (private.is_me_member(member_id));

-- 인바디: 트레이너가 넣고, 회원은 보기
create policy ib_sel on public.inbody for select to authenticated using (private.can_see_member(member_id));
create policy ib_ins on public.inbody for insert to authenticated with check (private.is_my_member(member_id));
create policy ib_upd on public.inbody for update to authenticated using (private.is_my_member(member_id)) with check (private.is_my_member(member_id));
create policy ib_del on public.inbody for delete to authenticated using (private.is_my_member(member_id));

-- 동의: 본인만 기록·조회. 철회는 관리자 문의(기록 보존)
revoke update, delete on public.consents from authenticated;
create policy c_sel on public.consents for select to authenticated using (profile_id = (select private.my_pid()) or private.is_my_member(profile_id));
create policy c_ins on public.consents for insert to authenticated with check (profile_id = (select private.my_pid()));

-- 홀딩: 회원은 신청·취소, 관리자는 보기·승인
revoke update on public.holds from authenticated;
grant update (status) on public.holds to authenticated;
create policy h_sel on public.holds for select to authenticated using (private.is_me_member(member_id) or (select private.my_role()) = 'admin');
create policy h_ins on public.holds for insert to authenticated with check (private.is_me_member(member_id) and status = 'requested');
create policy h_del on public.holds for delete to authenticated using (private.is_me_member(member_id) and status = 'requested');
create policy h_upd on public.holds for update to authenticated using ((select private.my_role()) = 'admin') with check ((select private.my_role()) = 'admin');

-- ── 사진 저장소: 비공개, 회원 폴더 단위 권한 ─────────────
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('photos', 'photos', false, 3145728, array['image/jpeg']);

create policy ph_sel on storage.objects for select to authenticated using (
  bucket_id = 'photos' and private.can_see_member(private.path_member(name)));
create policy ph_ins on storage.objects for insert to authenticated with check (
  bucket_id = 'photos' and private.can_see_member(private.path_member(name)));
create policy ph_del on storage.objects for delete to authenticated using (
  bucket_id = 'photos' and private.can_see_member(private.path_member(name)));

-- ── 서버 전용 함수 (Edge Function이 secret 키로만 호출) ──
create function public.svc_issue_code(p_profile uuid) returns text
language plpgsql security definer set search_path = '' as $$
declare v_code text;
begin
  v_code := lpad(((('x' || lpad(encode(extensions.gen_random_bytes(4), 'hex'), 16, '0'))::bit(64)::bigint) % 1000000)::text, 6, '0');
  insert into public.signup_codes (profile_id, code_hash, expires_at, attempts)
  values (p_profile, extensions.crypt(v_code, extensions.gen_salt('bf', 8)), now() + interval '24 hours', 0)
  on conflict (profile_id) do update set code_hash = excluded.code_hash, expires_at = excluded.expires_at, attempts = 0;
  return v_code;
end $$;

create function public.svc_check_code(p_phone text, p_code text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r record; c record; v_ok boolean;
begin
  select a.profile_id, a.login_email, p.user_id, p.role into r
    from public.accounts a join public.profiles p on p.id = a.profile_id
   where a.phone = p_phone and p.active;
  if not found then
    perform extensions.crypt(p_code, extensions.gen_salt('bf', 8));
    return jsonb_build_object('error', 'invalid');
  end if;
  select * into c from public.signup_codes where profile_id = r.profile_id for update;
  if not found then
    perform extensions.crypt(p_code, extensions.gen_salt('bf', 8));
    return jsonb_build_object('error', 'invalid');
  end if;
  if c.expires_at < now() then
    delete from public.signup_codes where profile_id = r.profile_id;
    return jsonb_build_object('error', 'expired');
  end if;
  v_ok := c.code_hash = extensions.crypt(p_code, c.code_hash);
  if not v_ok then
    if c.attempts + 1 >= 5 then
      delete from public.signup_codes where profile_id = r.profile_id;
      return jsonb_build_object('error', 'burned');
    end if;
    update public.signup_codes set attempts = attempts + 1 where profile_id = r.profile_id;
    return jsonb_build_object('error', 'invalid', 'left', 5 - (c.attempts + 1));
  end if;
  return jsonb_build_object('profile_id', r.profile_id, 'user_id', r.user_id, 'login_email', r.login_email, 'role', r.role);
end $$;

create function public.svc_finish_activation(p_profile uuid, p_user uuid, p_email text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  update public.profiles set user_id = p_user where id = p_profile;
  update public.accounts set login_email = p_email where profile_id = p_profile;
  delete from public.signup_codes where profile_id = p_profile;
  delete from public.login_guard where phone = (select phone from public.accounts where profile_id = p_profile);
end $$;

create function public.svc_login(p_phone text, p_password text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare g record; r record; v_ok boolean := false; v_fails int;
begin
  select * into g from public.login_guard where phone = p_phone for update;
  if found and g.locked_until is not null and g.locked_until > now() then
    return jsonb_build_object('error', 'locked', 'seconds', ceil(extract(epoch from g.locked_until - now())));
  end if;
  select a.login_email, u.encrypted_password into r
    from public.accounts a
    join public.profiles p on p.id = a.profile_id and p.active
    join auth.users u on u.id = p.user_id
   where a.phone = p_phone;
  if found and r.encrypted_password is not null and r.encrypted_password <> '' then
    v_ok := r.encrypted_password = extensions.crypt(p_password, r.encrypted_password);
  else
    perform extensions.crypt(p_password, extensions.gen_salt('bf', 10));
  end if;
  if v_ok then
    delete from public.login_guard where phone = p_phone;
    return jsonb_build_object('email', r.login_email);
  end if;
  insert into public.login_guard (phone, fails) values (p_phone, 1)
  on conflict (phone) do update set fails = public.login_guard.fails + 1, locked_until = null
  returning fails into v_fails;
  if v_fails >= 5 then
    update public.login_guard set fails = 0, locked_until = now() + interval '15 minutes' where phone = p_phone;
    return jsonb_build_object('error', 'locked', 'seconds', 900);
  end if;
  return jsonb_build_object('error', 'invalid', 'left', 5 - v_fails);
end $$;

create function public.svc_allow_email(p_email text) returns void
language sql security definer set search_path = '' as $$
  insert into public.auth_allow (email) values (p_email) on conflict do nothing;
$$;

revoke all on function public.svc_issue_code(uuid), public.svc_check_code(text, text), public.svc_finish_activation(uuid, uuid, text),
  public.svc_login(text, text), public.svc_allow_email(text) from public, anon, authenticated;
grant execute on function public.svc_issue_code(uuid), public.svc_check_code(text, text), public.svc_finish_activation(uuid, uuid, text),
  public.svc_login(text, text), public.svc_allow_email(text) to service_role;
