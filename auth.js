/* 로그인·권한 확인. 보호 자료의 키는 메모리에만 두고 저장하지 않는다. */
const AUTH_URL = 'https://script.google.com/macros/s/AKfycbyAoJ_Gs9TjnjnCGatu9T3FG1A9BEJ-LK9lmvMSGRqi4rApjBup43qfEAFu7NwVU2V4/exec';   // ← 권한관리용 Apps Script 웹 앱(/exec) 주소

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
  const call = async body => {
    if (!AUTH_URL) throw new Error('서버 주소가 설정되지 않았습니다.');
    try { return await (await fetch(AUTH_URL, { method: 'POST', body: JSON.stringify(body) })).json() }
    catch (e) { throw new Error('서버에 연결할 수 없습니다. 인터넷을 확인하세요.') }
  };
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
          if (!await beforeLeave()) { token = ''; set('fn_token', ''); throw new Error('앞 사용자의 기록을 저장하지 못했습니다. 앱을 닫지 말고 앞 사용자가 다시 로그인해 내보내 주세요.') }
          return location.reload();
        }
        d.remove(); done();
        if (prevId) verify();
      } catch (err) { msg.textContent = err.message }
    };
  }

  function logout() { token = ''; set('fn_token', ''); location.reload() }

  // 로그인이 만료되면 새로고침하지 않고 그 위에 로그인 창만 띄운다(찍은 사진·입력 중인 메모를 잃지 않게).
  function relogin() {
    const prev = idOf(token);
    token = ''; set('fn_token', '');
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
      token = ''; set('fn_token', '');
    }
    showLogin();
  }

  document.addEventListener('visibilitychange', verify);
  setInterval(() => { if (secureOpen() && Date.now() - lastOk > RECHECK) verify() }, 60e3);
  addEventListener('DOMContentLoaded', start);

  return {
    ready, logout,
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
