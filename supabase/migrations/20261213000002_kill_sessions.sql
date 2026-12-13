-- 비밀번호 초기화 때 열려 있던 로그인(새로고침 토큰)을 모두 끊는다
create function public.svc_kill_sessions(p_user uuid) returns void
language sql security definer set search_path = '' as $$
  delete from auth.sessions where user_id = p_user;
$$;
revoke all on function public.svc_kill_sessions(uuid) from public, anon, authenticated;
grant execute on function public.svc_kill_sessions(uuid) to service_role;
