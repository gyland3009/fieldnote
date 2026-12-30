/* 로그인·권한 확인. 보호 자료의 키는 메모리에만 두고 저장하지 않는다. */
const TOKEN_HOURS = 8;   // 로그인 유지 시간

const AUTH = (() => {
  let done;
  const ready = new Promise(r => done = r);
  const get = k => { try { return localStorage.getItem(k) || '' } catch (e) { return '' } };
  const set = (k, v) => { try { v ? localStorage.setItem(k, v) : localStorage.removeItem(k) } catch (e) {} };
  let token = get('fn_token');
  const OFFLINE_MAX = 4 * 3600e3;            // 보호 업무를 연 채로 서버 확인 없이 쓸 수 있는 시간(4시간)
  const RECHECK = 3600e3;                    // 보호 업무를 열어 두면 1시간마다 승인을 다시 확인
  let lastOk = 0;                            // 마지막으로 서버가 승인을 확인해 준 시각
  let beforeLeave = async () => true;        // 화면을 닫기 전에 저장을 마치는 함수(index.html에서 등록). 모두 저장되면 true

  const expired = () => {
    try { return !(JSON.parse(atob(token.split('.')[0].replace(/-/g, '+').replace(/_/g, '/'))).exp > Date.now()) }
    catch (e) { return true }
  };
  // 파이어베이스 로그인 정보(확인증 갱신용). 아이디별 앱 토큰(fn_token)과 함께 만들고 함께 지운다.
  let fb = null;
  try { fb = JSON.parse(get('fn_fb')) } catch (e) {}
  const keep = ses => { fb = ses; ses.save = () => { if (fb === ses) set('fn_fb', JSON.stringify(ses)) }; ses.save() };
  if (fb && fb.rt) keep(fb); else token = '';
  const drop = () => { token = ''; fb = null; set('fn_token', ''); set('fn_fb', '') };

  // 명단 확인: 등록되어 있고 사용 중인 담당자인가
  async function account(ses) {
    const u = await FB.get(ses, 'users', ses.uid);
    if (!u) throw new Error('담당자로 등록되지 않은 아이디입니다. 관리자에게 문의하세요.');
    if (u.active !== true) throw new Error('사용이 중지된 아이디입니다. 관리자에게 문의하세요.');
    return u;
  }
  const actions = {
    async login({ id, password, newPassword }) {
      id = id.toLowerCase();
      let ses;
      try { ses = await FB.signIn(id, password) }
      catch (e) {
        if (e.net) throw e;
        throw new Error(/TOO_MANY/.test(e.code) ? '여러 번 틀려 잠시 잠겼습니다. 잠시 후 다시 시도하세요.' : /USER_DISABLED/.test(e.code) ? '사용이 중지된 아이디입니다. 관리자에게 문의하세요.' : '아이디 또는 비밀번호가 맞지 않습니다.');
      }
      const u = await account(ses);
      if (u.mustChange) {                       // 임시 비밀번호: 새 비밀번호를 정해야 들어갈 수 있다
        const bad = newPassword ? weakPw(newPassword, u.id, password) : '새 비밀번호를 정해 주세요.';
        if (bad) return { ok: false, change: true, error: bad };
        await FB.setPassword(ses, newPassword);
        await FB.commit(ses, [{ set: ['users', ses.uid, { mustChange: false }], only: ['mustChange'] }]);
      }
      keep(ses);
      const body = btoa(JSON.stringify({ id: u.id, exp: Date.now() + TOKEN_HOURS * 3600e3 })).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      return { ok: true, token: body + '.fb' };
    },
    async check() { await account(fb); return { ok: true } },
    async key({ name }) {
      const u = await account(fb), until = (u.perms || {})[name];
      let k = null;
      try { k = await FB.get(fb, 'keys', name) }
      catch (e) {
        if (e.net || e.status !== 403) throw e;
        throw new Error("'" + name + "' 자료의 " + (until ? '승인 기간이 끝났습니다.' : '열람 승인이 없습니다.') + ' 관리자에게 문의하세요.');
      }
      if (!k) throw new Error("'" + name + "' 자료의 키가 등록되지 않았습니다. 관리자에게 문의하세요.");
      // 폰에 저장할 때 쓰는 키: 자료별 비밀값(local)과 아이디로 만든다. 자료 키를 바꿔도 달라지지 않는다.
      const h = await crypto.subtle.importKey('raw', b64(k.local), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      const lk = new Uint8Array(await crypto.subtle.sign('HMAC', h, new TextEncoder().encode(u.id)));
      return { ok: true, key: k.key, localKey: btoa(String.fromCharCode(...lk)), until };
    }
  };
  // 서버에 닿지 못하면 예외, 서버가 거절하면 { ok:false, error }
  async function call(body) {
    if (body.action !== 'login' && !fb) return { ok: false, error: '다시 로그인하세요.' };
    try { return await actions[body.action](body) }
    catch (e) {
      if (e.net) throw e;
      return { ok: false, error: e.dead || e.status === 401 ? '다시 로그인하세요.' : e.status ? '서버가 요청을 거절했습니다. (' + e.code + ')' : e.message };
    }
  }
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const aes = s => crypto.subtle.importKey('raw', b64(s), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const dec = (key, iv, data) => crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, data);
  const idOf = t => {
    try { return String(JSON.parse(new TextDecoder().decode(b64(t.split('.')[0].replace(/-/g, '+').replace(/_/g, '/')))).id || '').trim().toLowerCase() }
    catch (e) { return '' }
  };
  const secureOpen = () => (typeof S !== 'undefined' && S.layer && S.layer.secure) || '';

  // 보호 자료를 열 때마다 서버에서 그 자료의 승인·만료일을 확인한다.
  const localKeys = {};
  async function keys(name) {
    const r = await call({ action: 'key', token, name });
    if (!r.ok) throw new Error(r.error);
    localKeys[name] = await aes(r.localKey);
    lastOk = Date.now();
    const left = r.until ? Math.ceil((r.until - Date.now()) / 864e5) : 99;
    if (left <= 7) setTimeout(() => { if (typeof toast === 'function') toast("'" + name + "' 승인이 " + left + '일 안에 끝납니다. 그 전에 내보내거나 관리자에게 연장을 요청하세요', 6000) }, 3000);
    return aes(r.key);
  }
  // .enc 형식: 'FNE1' + 자료명 길이(1바이트) + 자료명 + iv(12) + 암호문
  function unpack(buf) {
    const u = new Uint8Array(buf);
    if (new TextDecoder().decode(u.slice(0, 4)) !== 'FNE1') throw new Error('예전 방식의 파일입니다. 새 encrypt.html로 다시 만들어 주세요.');
    const n = 5 + u[4];
    return { name: new TextDecoder().decode(u.slice(5, n)), head: u.slice(0, n), iv: u.slice(n, n + 12), data: u.slice(n + 12) };
  }

  // prevId가 있으면 쓰던 중에 다시 로그인하는 것이다. 같은 사람이면 보던 화면을 그대로 이어서 쓴다.
  function showLogin(prevId) {
    if (document.getElementById('login')) return;
    const d = document.createElement('div');
    d.id = 'login';
    d.style.cssText = 'position:fixed;inset:0;z-index:100000;background:#f2f3ef;color:#111;display:flex;align-items:center;justify-content:center';
    const css = 'display:block;width:100%;box-sizing:border-box;margin:8px 0;padding:12px;font-size:16px';
    d.innerHTML = `<form style="width:260px"><h2>고양현장노트 로그인</h2>
      <input name="uid" placeholder="아이디" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required style="${css}">
      <input name="pw" type="password" placeholder="비밀번호" autocomplete="current-password" required style="${css}">
      <div hidden><p>처음 로그인입니다. 새 비밀번호를 정하세요.<br>(8자 이상, 영문+숫자)</p>
      <input name="pw1" type="password" placeholder="새 비밀번호" autocomplete="new-password" style="${css}">
      <input name="pw2" type="password" placeholder="새 비밀번호 확인" autocomplete="new-password" style="${css}"></div>
      <button style="${css}">로그인</button><p role="alert" style="color:#b00020"></p>
      <p style="margin:16px 0 0;text-align:center;font-size:14px;line-height:1.6;color:#555">로그인 문의: 토지정보과 공간정보팀 <a href="tel:031-8075-3009" style="color:#1a5fb4;font-weight:600;white-space:nowrap">☎ 031-8075-3009</a></p></form>`;
    document.body.appendChild(d);
    const form = d.querySelector('form'), msg = d.querySelector('[role=alert]'), change = form.querySelector('div');
    form.onsubmit = async e => {
      e.preventDefault();
      if (!change.hidden && form.pw1.value !== form.pw2.value) { msg.textContent = '새 비밀번호가 서로 다릅니다.'; return }
      msg.textContent = '확인 중…';
      try {
        const r = await call({ action: 'login', id: form.uid.value.trim(), password: form.pw.value,
          newPassword: change.hidden ? '' : form.pw1.value });
        if (r.change) change.hidden = false;
        if (!r.ok) throw new Error(r.error);
        token = r.token; set('fn_token', token);
        if (prevId && idOf(token) !== prevId) {          // 다른 사람이 로그인: 앞사람 화면을 치우고 새로 연다
          msg.textContent = '앞 사용자의 기록을 저장하는 중…';
          if (!await beforeLeave()) { drop(); throw new Error('앞 사용자의 기록을 저장하지 못했습니다. 앱을 닫지 말고 앞 사용자가 다시 로그인해 내보내 주세요.') }
          return location.reload();
        }
        d.remove(); done();
        if (prevId) verify();
      } catch (err) { msg.textContent = err.message }
    };
  }

  function logout() { drop(); location.reload() }

  // 로그인이 만료되면 새로고침하지 않고 그 위에 로그인 창만 띄운다(찍은 사진·입력 중인 메모를 잃지 않게).
  function relogin() {
    const prev = idOf(token);
    drop();
    showLogin(prev);
  }

  // 보호 자료의 승인이 끝났을 때: 화면을 가리고, 기록 저장을 마친 뒤에만 새로고침한다.
  let locking = false;
  function lock(reason) {
    if (locking) return; locking = true;
    const d = document.createElement('div');
    d.style.cssText = 'position:fixed;inset:0;z-index:99999;background:#f2f3ef;color:#111;display:flex;align-items:center;justify-content:center;padding:24px;text-align:center';
    d.innerHTML = '<div style="max-width:320px"><h2>보호 업무를 닫습니다</h2><p id="lkWhy"></p><p id="lkMsg"></p><button hidden style="padding:12px 20px;font-size:16px">다시 시도</button></div>';
    d.querySelector('#lkWhy').textContent = reason;
    document.body.appendChild(d);
    const msg = d.querySelector('#lkMsg'), btn = d.querySelector('button');
    const finish = async () => {
      btn.hidden = true; msg.textContent = '기록을 저장하는 중…';
      if (await beforeLeave(true)) return location.reload();
      msg.textContent = '저장하지 못한 기록이 있습니다. 앱을 닫지 마세요. 폰 저장 공간을 비우거나 관리자에게 승인 연장을 요청한 뒤 다시 시도하세요.';
      btn.hidden = false;
    };
    btn.onclick = async () => {
      btn.hidden = true; msg.textContent = '확인 중…';
      try { await keys(secureOpen()); d.remove(); locking = false; return } catch (e) {}
      finish();
    };
    finish();
  }

  let verifying = false;
  async function verify() {
    if (!token || verifying || locking || document.hidden) return;
    if (expired()) return relogin();
    verifying = true;
    const name = secureOpen(), t = token;
    try {
      const r = await call(name ? { action: 'key', token, name } : { action: 'check', token });
      if (t !== token || name !== secureOpen()) return;   // 확인하는 사이 업무나 계정이 바뀜
      if (r.ok) lastOk = Date.now();
      else name ? lock(r.error || '승인이 끝났습니다.') : relogin();
    } catch (e) {                                          // 통신 불가
      if (name && name === secureOpen() && Date.now() - lastOk > OFFLINE_MAX) lock('4시간 넘게 서버에서 승인을 확인하지 못했습니다. 인터넷에 연결한 뒤 다시 여세요.');
    } finally { verifying = false }
  }

  async function start() {
    if (token && !expired()) {
      try {
        const r = await call({ action: 'check', token });
        if (r.ok) return done();
      } catch (e) { return done() }          // 통신 불가: 유효시간 안에서는 일반 자료만 사용
      drop();
    }
    showLogin();
  }

  document.addEventListener('visibilitychange', verify);
  setInterval(() => { if (secureOpen() && Date.now() - lastOk > RECHECK) verify() }, 60e3);
  addEventListener('DOMContentLoaded', start);

  return {
    ready, logout,
    async stat(rows) {                       // 사용통계 저장. rows: [{ day, device, ver, counts }]
      const ses = fb; if (!ses) return false;
      for (let i = 0; i < rows.length; i += 10)
        await FB.commit(ses, rows.slice(i, i + 10).map(r => ({ set: ['stats', ses.uid + '_' + r.day + '_' + r.device, Object.assign({ uid: ses.uid, at: new Date() }, r)] })));
      return true;
    },
    onLeave(fn) { beforeLeave = fn },
    // 보호 업무의 사진·메모·속성 수정값을 폰에 저장하기 전에 암호화/복호화한다. aad: 저장 위치(다른 칸과 바꿔치기 방지)
    async encBytes(name, bytes, aad) {
      if (!localKeys[name]) throw new Error('보호 자료의 키가 없습니다.');
      const iv = crypto.getRandomValues(new Uint8Array(12));
      return { iv, data: await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(aad) }, localKeys[name], bytes) };
    },
    async decBytes(name, iv, data, aad) {
      if (!localKeys[name]) throw new Error('보호 자료의 키가 없습니다.');
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(aad) }, localKeys[name], data);
    },
    async decryptFile(buf) {                 // encrypt.html 로 만든 .enc 파일
      const f = unpack(buf), key = await keys(f.name);
      try {
        const data = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: f.iv, additionalData: f.head }, key, f.data);
        return { name: f.name, data };
      } catch (e) { throw new Error('파일을 열 수 없습니다. 암호화한 키가 서버의 키와 다릅니다.') }
    },
    async seal(layer) {                      // 폰에 저장하기 전에 암호화
      const name = layer.secure, iv = crypto.getRandomValues(new Uint8Array(12));
      const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, localKeys[name], new TextEncoder().encode(JSON.stringify(layer)));
      return { sealed: true, name, iv, data };
    },
    async open(rec) {
      if (!rec.name) throw new Error('예전 방식으로 불러온 업무입니다. 새 보호 파일을 다시 불러오세요.');
      try { await keys(rec.name) }
      catch (e) { throw new Error(e.message + ' 이 업무의 사진·메모는 폰에 그대로 있습니다. 승인이 연장되면 다시 열리니 업무를 삭제하지 마세요.') }
      return JSON.parse(new TextDecoder().decode(await dec(localKeys[rec.name], rec.iv, rec.data)));
    }
  };
})();
