// 로그인과 가입 코드 확인. 비밀번호 확인과 실패 잠금은 DB 함수(svc_login)가 한다.
// 성공하면 그 계정의 내부 로그인 주소를 돌려주고, 앱이 그 주소+비밀번호로 Supabase Auth에 로그인한다.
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
const phoneOf = (v: unknown) => String(v ?? '').replace(/\D/g, '');
const pwProblem = (pw: string, phone: string) => {
  if (pw.length < 8) return '비밀번호는 8자 이상으로 해주세요.';
  if (pw.length > 72) return '비밀번호가 너무 길어요.';
  if (!/[A-Za-z]/.test(pw) || !/[0-9]/.test(pw)) return '비밀번호에 영문과 숫자를 섞어주세요.';
  if (pw.includes(phone.slice(-8))) return '전화번호가 들어간 비밀번호는 쓸 수 없어요.';
  return null;
};

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors });
  if (req.method !== 'POST') return json({ error: 'method' }, 405);
  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return json({ error: 'bad_request' }, 400); }
  // 회원 탈퇴: 로그인한 회원이 비밀번호를 다시 넣으면 계정, 기록, 사진을 모두 지운다.
  // 트레이너·관리자 계정은 다른 회원 기록과 묶여 있어서 앱에서 못 지우고 운영사가 처리한다.
  if (body.action === 'delete') {
    const token = (req.headers.get('Authorization') ?? '').replace(/^Bearer\s+/i, '');
    const { data: who } = token ? await admin.auth.getUser(token) : { data: { user: null } };
    if (!who?.user) return json({ error: 'auth', message: '다시 로그인한 뒤 해주세요.' }, 401);
    const { data: prof } = await admin.from('profiles').select('id, role').eq('user_id', who.user.id).maybeSingle();
    if (!prof) return json({ error: 'auth', message: '계정을 찾지 못했어요.' }, 404);
    if (prof.role !== 'member') return json({ error: 'role', message: '트레이너·관리자 계정은 운영사에 탈퇴를 요청해 주세요.' }, 403);
    const { data: acc } = await admin.from('accounts').select('phone, login_email').eq('profile_id', prof.id).maybeSingle();
    if (!acc) return json({ error: 'server' }, 500);
    const pw = String(body.password ?? '');
    if (!pw || pw.length > 72) return json({ error: 'invalid', message: '비밀번호가 맞지 않아요.' });
    const { data: chk, error: ce } = await admin.rpc('svc_login', { p_phone: acc.phone, p_password: pw });
    if (ce) return json({ error: 'server' }, 500);
    if (chk.error === 'locked') return json({ error: 'locked', message: `비밀번호를 5번 틀려서 잠겼어요. ${Math.ceil(chk.seconds / 60)}분 뒤에 다시 해주세요.` });
    if (chk.error) return json({ error: 'invalid', message: `비밀번호가 맞지 않아요. (${chk.left}번 더 틀리면 15분 잠김)` });
    // 사진 먼저 지우고(실패하면 중단해서 다시 시도 가능), 그다음 기록(연쇄 삭제)과 로그인 계정.
    for (;;) {
      const { data: files, error: le } = await admin.storage.from('photos').list(prof.id, { limit: 100 });
      if (le) return json({ error: 'server', message: '사진을 지우지 못했어요. 잠시 뒤 다시 해주세요.' }, 500);
      if (!files?.length) break;
      const { error: re } = await admin.storage.from('photos').remove(files.map((f) => `${prof.id}/${f.name}`));
      if (re) return json({ error: 'server', message: '사진을 지우지 못했어요. 잠시 뒤 다시 해주세요.' }, 500);
    }
    const { error: pe } = await admin.from('profiles').delete().eq('id', prof.id);
    if (pe) return json({ error: 'server', message: '탈퇴 처리를 하지 못했어요.' }, 500);
    await admin.from('login_guard').delete().eq('phone', acc.phone);
    if (acc.login_email) await admin.from('auth_allow').delete().eq('email', acc.login_email);
    const { error: ue } = await admin.auth.admin.deleteUser(who.user.id);
    if (ue) return json({ error: 'server', message: '기록은 지웠지만 로그인 계정 정리에 실패했어요. 담당 트레이너에게 알려 주세요.' }, 500);
    return json({ ok: true });
  }

  const phone = phoneOf(body.phone);
  if (!/^01\d{8,9}$/.test(phone)) return json({ error: 'invalid', message: '휴대폰 번호를 확인해 주세요.' });

  if (body.action === 'login') {
    const pw = String(body.password ?? '');
    if (!pw || pw.length > 72) return json({ error: 'invalid', message: '번호 또는 비밀번호가 맞지 않아요.' });
    const { data, error } = await admin.rpc('svc_login', { p_phone: phone, p_password: pw });
    if (error) return json({ error: 'server' }, 500);
    if (data.error === 'locked') return json({ error: 'locked', message: `로그인을 5번 틀려서 잠겼어요. ${Math.ceil(data.seconds / 60)}분 뒤에 다시 해주세요.` });
    if (data.error) return json({ error: 'invalid', message: `번호 또는 비밀번호가 맞지 않아요. (${data.left}번 더 틀리면 15분 잠김)` });
    return json({ email: data.email });
  }

  if (body.action === 'activate') {
    const code = String(body.code ?? '').replace(/\D/g, '');
    const pw = String(body.password ?? '');
    if (code.length !== 6) return json({ error: 'invalid', message: '가입 코드 6자리를 넣어주세요.' });
    const bad = pwProblem(pw, phone);
    if (bad) return json({ error: 'weak', message: bad });
    const { data, error } = await admin.rpc('svc_check_code', { p_phone: phone, p_code: code });
    if (error) return json({ error: 'server' }, 500);
    if (data.error === 'expired') return json({ error: 'expired', message: '가입 코드가 만료됐어요(24시간). 담당 트레이너에게 새 코드를 받아주세요.' });
    if (data.error === 'burned') return json({ error: 'burned', message: '코드를 5번 틀려서 무효가 됐어요. 담당 트레이너에게 새 코드를 받아주세요.' });
    if (data.error) return json({ error: 'invalid', message: `번호 또는 가입 코드가 맞지 않아요.${data.left ? ` (${data.left}번 남음)` : ''}` });

    let userId = data.user_id as string | null;
    let email = data.login_email as string | null;
    if (userId) {
      const { error: e } = await admin.auth.admin.updateUserById(userId, { password: pw });
      if (e) return json({ error: 'server', message: '비밀번호를 바꾸지 못했어요.' }, 500);
    } else {
      email = `u-${crypto.randomUUID()}@grovgym.invalid`;
      await admin.rpc('svc_allow_email', { p_email: email });
      const { data: u, error: e } = await admin.auth.admin.createUser({ email, password: pw, email_confirm: true, app_metadata: { profile_id: data.profile_id } });
      if (e || !u.user) return json({ error: 'server', message: '계정을 만들지 못했어요.' }, 500);
      userId = u.user.id;
    }
    const { error: fe } = await admin.rpc('svc_finish_activation', { p_profile: data.profile_id, p_user: userId, p_email: email });
    if (fe) return json({ error: 'server' }, 500);
    return json({ email });
  }
  return json({ error: 'bad_request' }, 400);
});
