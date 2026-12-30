/* 파이어베이스 연결. 아래 값은 공개되어도 되는 접속 정보이며, 실제 보호는 로그인과 보안 규칙(firestore.rules)이 한다. */
const FB = (() => {
  const CFG = { apiKey: 'AIzaSyDn13QcMl-Kuh3K1P8bWvIjuiWRPJrJldI', projectId: 'goyangmap-9db5f' };
  const IDP = 'https://identitytoolkit.googleapis.com/v1/accounts:';
  const ROOT = 'projects/' + CFG.projectId + '/databases/(default)/documents';
  const DB = 'https://firestore.googleapis.com/v1/';
  const enc = encodeURIComponent;

  // e.net: 서버에 닿지 못함(인터넷 끊김·서버 장애), e.code: 서버가 알려 준 거절 이유
  async function req(url, opt) {
    let res, body = null;
    try { res = await fetch(url, opt) } catch (e) { throw Object.assign(new Error('서버에 연결할 수 없습니다. 인터넷을 확인하세요.'), { net: true }) }
    try { body = await res.json() } catch (e) {}
    if (res.ok) return body;
    const er = (body && (Array.isArray(body) ? body[0].error : body.error)) || {};
    const code = String(res.status === 400 && er.message ? er.message : er.status || er.message || res.status).split(' ')[0];
    const net = res.status >= 500 || (res.status === 429 && !/TOO_MANY/.test(code));
    throw Object.assign(new Error(net ? '서버가 잠시 응답하지 않습니다. 잠시 뒤 다시 시도하세요.' : code), { status: res.status, code, net });
  }
  const post = (url, body, idt) => req(url, { method: 'POST', body: JSON.stringify(body), headers: Object.assign({ 'Content-Type': 'application/json' }, idt ? { Authorization: 'Bearer ' + idt } : {}) });

  // ---------- 로그인 ----------
  const idToEmail = id => id.includes('@') ? id : id + '@' + CFG.projectId + '.firebaseapp.com';   // 화면에는 아이디만 쓰고, 안에서만 메일 형식으로 바꾼다
  const session = r => ({ uid: r.localId, idt: r.idToken, rt: r.refreshToken, exp: Date.now() + (Number(r.expiresIn) - 60) * 1000 });
  const signIn = async (id, password) => session(await post(IDP + 'signInWithPassword?key=' + CFG.apiKey, { email: idToEmail(id), password, returnSecureToken: true }));
  const signUp = async (id, password) => (await post(IDP + 'signUp?key=' + CFG.apiKey, { email: idToEmail(id), password, returnSecureToken: true })).localId;
  async function setPassword(ses, password) {
    const r = await post(IDP + 'update?key=' + CFG.apiKey, { idToken: await token(ses), password, returnSecureToken: true });
    Object.assign(ses, { idt: r.idToken, rt: r.refreshToken, exp: Date.now() + (Number(r.expiresIn || 3600) - 60) * 1000 });
  }
  // 1시간짜리 확인증이 끝나 가면 새로 받는다. 계정이 정지·삭제됐으면 e.dead
  let refreshing = null;
  async function token(ses) {
    if (ses.exp > Date.now()) return ses.idt;
    refreshing = refreshing || (async () => {
      try {
        const r = await req('https://securetoken.googleapis.com/v1/token?key=' + CFG.apiKey, { method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'grant_type=refresh_token&refresh_token=' + enc(ses.rt) });
        Object.assign(ses, { idt: r.id_token, rt: r.refresh_token, exp: Date.now() + (Number(r.expires_in) - 60) * 1000 });
        if (ses.save) ses.save();
      } catch (e) { if (!e.net) e.dead = true; throw e }
      finally { refreshing = null }
    })();
    await refreshing;
    return ses.idt;
  }

  // ---------- 자료 형식 변환 ----------
  const pack = v => v === null || v === undefined ? { nullValue: null } : typeof v === 'string' ? { stringValue: v } : typeof v === 'boolean' ? { booleanValue: v }
    : typeof v === 'number' ? (Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v }) : v instanceof Date ? { timestampValue: v.toISOString() } : { mapValue: { fields: packAll(v) } };
  const packAll = o => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, pack(v)]));
  const unpack = v => 'stringValue' in v ? v.stringValue : 'booleanValue' in v ? v.booleanValue : 'integerValue' in v ? Number(v.integerValue) : 'doubleValue' in v ? v.doubleValue
    : 'timestampValue' in v ? new Date(v.timestampValue) : 'mapValue' in v ? unpackAll(v.mapValue.fields || {}) : null;
  const unpackAll = f => Object.fromEntries(Object.entries(f || {}).map(([k, v]) => [k, unpack(v)]));
  const doc = d => Object.assign(unpackAll(d.fields), { _id: decodeURIComponent(d.name.split('/').pop()) });

  // ---------- 읽기·쓰기 ----------
  const auth = async ses => ({ headers: { Authorization: 'Bearer ' + await token(ses) } });
  async function get(ses, col, id) {              // 없으면 null
    try { return doc(await req(DB + ROOT + '/' + col + '/' + enc(id), await auth(ses))) }
    catch (e) { if (e.status === 404) return null; throw e }
  }
  async function list(ses, col) {
    const out = []; let page = '';
    do {
      const r = await req(DB + ROOT + '/' + col + '?pageSize=300' + (page ? '&pageToken=' + enc(page) : ''), await auth(ses));
      (r.documents || []).forEach(d => out.push(doc(d))); page = r.nextPageToken;
    } while (page);
    return out;
  }
  // 날짜 범위로 찾기 (통계)
  async function range(ses, col, field, from, to) {
    const f = (op, v) => ({ fieldFilter: { field: { fieldPath: field }, op, value: { stringValue: v } } });
    const r = await post(DB + ROOT + ':runQuery', { structuredQuery: { from: [{ collectionId: col }],
      where: { compositeFilter: { op: 'AND', filters: [f('GREATER_THAN_OR_EQUAL', from), f('LESS_THAN_OR_EQUAL', to)] } } } }, await token(ses));
    return r.filter(x => x.document).map(x => doc(x.document));
  }
  // 여러 건을 한 묶음으로 저장. [{ set:[col,id,data], only:[필드] } | { del:[col,id] }]
  async function commit(ses, ops) {
    const nm = a => ROOT + '/' + a[0] + '/' + a[1];
    await post(DB + ROOT + ':commit', { writes: ops.map(o => o.del ? { delete: nm(o.del) }
      : Object.assign({ update: { name: nm(o.set), fields: packAll(o.set[2]) } }, o.only ? { updateMask: { fieldPaths: o.only }, currentDocument: { exists: true } } : {})) }, await token(ses));
  }
  return { signIn, signUp, setPassword, idToEmail, get, list, range, commit };
})();

/* 아이디·비밀번호 규칙 (앱과 관리자 화면이 함께 쓴다) */
const ID_RE = /^(?=.{2,30}$)[a-z0-9]+([._-][a-z0-9]+)*$/;
function weakPw(pw, id, old) {
  pw = String(pw);
  if (pw.length < 8 || pw.length > 64) return '비밀번호를 8자 이상으로 정해 주세요.';
  if (!/[A-Za-z]/.test(pw) || !/[0-9]/.test(pw)) return '비밀번호에 영문과 숫자를 모두 넣어 주세요.';
  if (pw.toLowerCase().includes(String(id).toLowerCase())) return '아이디가 들어간 비밀번호는 쓸 수 없습니다.';
  if (old && pw === String(old)) return '임시 비밀번호와 다르게 정해 주세요.';
  return '';
}
