-- 이 프로젝트는 새 테이블에 자동 권한을 주지 않으므로, 앱이 쓰는 만큼만 명시적으로 준다 (행 단위 제한은 RLS 정책이 담당)
grant select on public.profiles to authenticated;
grant select (profile_id, phone) on public.accounts to authenticated;
grant select, insert, update, delete on public.workout_logs, public.pt_notes, public.plans, public.bookings, public.traits, public.inbody to authenticated;
grant select, insert, delete on public.diet, public.diet_pics, public.gx_bookings, public.holds to authenticated;
grant update (trainer_comment) on public.diet_pics to authenticated;
grant update (status) on public.holds to authenticated;
grant select, insert on public.consents to authenticated;
grant all on all tables in schema public to service_role;
