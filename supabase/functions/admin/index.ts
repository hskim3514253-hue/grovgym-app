// 관리자 전용: 회원·트레이너 등록(가입 코드 발급), 비밀번호 초기화(새 코드 발급)
import { createClient } from 'npm:@supabase/supabase-js@2';

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};
const json = (b: unknown, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { ...cors, 'Content-Type': 'application/json' } });
const secret = () => {
  try { return JSON.parse(Deno.env.get('SUPABASE_SECRET_KEYS') ?? '{}').default; } catch { return undefined; }
};
const admin = createClient(Deno.env.get('SUPABASE_URL')!, secret() ?? Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, {
  auth: { persistSession: false, autoRefreshToken: false },
});
const str = (v: unknown, max: number) => {
  const s = String(v ?? '').trim();
  return s ? s.slice(0, max) : null;
};
const date = (v: unknown) => (/^\d{4}-\d{2}-\d{2}$/.test(String(v ?? '')) ? String(v) : null);
const int = (v: unknown) => {
  const n = Number(v);
  return Number.isInteger(n) && n >= 0 && n <= 999 ? n : null;
};

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors });
  if (req.method !== 'POST') return json({ error: 'method' }, 405);

  // 호출한 사람이 로그인한 관리자인지 확인
  const token = (req.headers.get('Authorization') ?? '').replace(/^Bearer\s+/i, '');
  const { data: u } = await admin.auth.getUser(token);
  if (!u?.user) return json({ error: 'auth', message: '다시 로그인해 주세요.' }, 401);
  const { data: me } = await admin.from('profiles').select('id, role, active').eq('user_id', u.user.id).maybeSingle();
  if (!me || me.role !== 'admin' || !me.active) return json({ error: 'forbidden', message: '관리자만 할 수 있어요.' }, 403);

  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return json({ error: 'bad_request' }, 400); }

  if (body.action === 'create') {
    const role = body.role === 'trainer' ? 'trainer' : body.role === 'member' ? 'member' : null;
    const name = str(body.name, 30);
    const phone = String(body.phone ?? '').replace(/\D/g, '');
    if (!role || !name) return json({ error: 'invalid', message: '이름과 구분을 넣어주세요.' });
    if (!/^01\d{8,9}$/.test(phone)) return json({ error: 'invalid', message: '휴대폰 번호를 확인해 주세요.' });
    const { data: dup } = await admin.from('accounts').select('profile_id').eq('phone', phone).maybeSingle();
    if (dup) return json({ error: 'dup', message: '이미 등록된 번호예요.' });
    let trainer_id: string | null = null;
    if (role === 'member' && body.trainer_id) {
      const { data: t } = await admin.from('profiles').select('id').eq('id', String(body.trainer_id)).eq('role', 'trainer').eq('active', true).maybeSingle();
      if (!t) return json({ error: 'invalid', message: '담당 트레이너를 다시 골라주세요.' });
      trainer_id = t.id;
    }
    const row = role === 'member'
      ? { role, name, trainer_id, goal: str(body.goal, 60), plan: str(body.plan, 40), start_date: date(body.start_date), end_date: date(body.end_date), pt_total: int(body.pt_total), pt_left: int(body.pt_left ?? body.pt_total) }
      : { role, name, tag: str(body.tag, 40) };
    const { data: p, error } = await admin.from('profiles').insert(row).select('id').single();
    if (error) return json({ error: 'server', message: '등록하지 못했어요.' }, 500);
    const { error: ae } = await admin.from('accounts').insert({ profile_id: p.id, phone });
    if (ae) {
      await admin.from('profiles').delete().eq('id', p.id);
      return json({ error: 'server', message: '등록하지 못했어요.' }, 500);
    }
    const { data: code } = await admin.rpc('svc_issue_code', { p_profile: p.id });
    return json({ profile_id: p.id, code });
  }

  if (body.action === 'reset') {
    const { data: p } = await admin.from('profiles').select('id, user_id, role').eq('id', String(body.profile_id ?? '')).maybeSingle();
    if (!p || p.role === 'admin' && p.id !== me.id) return json({ error: 'invalid', message: '대상을 찾지 못했어요.' });
    // 예전 비밀번호는 바로 못 쓰게 무작위로 바꾸고, 열려 있던 로그인도 끊는다
    if (p.user_id) {
      await admin.auth.admin.updateUserById(p.user_id, { password: crypto.randomUUID() + 'Aa1' });
      await admin.rpc('svc_kill_sessions', { p_user: p.user_id });
    }
    const { data: code } = await admin.rpc('svc_issue_code', { p_profile: p.id });
    return json({ code });
  }

  return json({ error: 'bad_request' }, 400);
});
