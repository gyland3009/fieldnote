/* 사용통계: 로그인 아이디 기준의 기능별 사용 횟수만 전송한다. 좌표·사진·메모 내용은 보내지 않는다. */
const APP_VER = 'v69';

// 로그인 토큰에서 아이디를 읽는다. 기록은 아이디별로 따로 쌓는다.
function statToken(){try{return localStorage.getItem('fn_token')||''}catch(e){return ''}}
function statId(){
  try{const b=atob(statToken().split('.')[0].replace(/-/g,'+').replace(/_/g,'/'));
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(b,c=>c.charCodeAt(0)))).id||''}catch(e){return ''}}
function statLoad(){try{return JSON.parse(localStorage.getItem('fn_stat_'+statId()))||{}}catch(e){return {}}}
function statSave(s){try{localStorage.setItem('fn_stat_'+statId(),JSON.stringify(s))}catch(e){}}
function statDay(d){return d.toLocaleDateString('sv-SE')}
let statT=0;
function count(k,n=1){
  if(!statId())return;
  const s=statLoad(),day=statDay(new Date());
  s.days=s.days||{};s.days[day]=s.days[day]||{};
  s.days[day][k]=(s.days[day][k]||0)+n;
  statSave(s);
  clearTimeout(statT);statT=setTimeout(statSend,5000);   // 기록 후 5초 뒤 전송
}
function statAskDept(){   // 부서는 users 시트의 값을 쓰므로 묻지 않는다
  if(!statId())return;
  const s=statLoad();if(s.device)return;
  s.device=(Math.random().toString(36)+'000000').slice(2,8);statSave(s);
}
let statBusy=false;
async function statSend(){
  const s=statLoad(),id=statId();
  if(statBusy||!id||!s.device||!s.days||!navigator.onLine)return;
  const sent=s.sent||{},due=Object.keys(s.days).filter(d=>JSON.stringify(s.days[d])!==sent[d]).sort().slice(-60);   // 바뀐 날짜만 보낸다
  if(!due.length)return;
  statBusy=true;
  try{
    if(await AUTH.stat(due.map(day=>({day,device:s.device,ver:APP_VER,counts:s.days[day]})))&&statId()===id){   // 받은 것이 확인되면 60일 지난 기록만 정리
      const t=statLoad(),old=statDay(new Date(Date.now()-60*864e5));
      t.sent=t.sent||{};due.forEach(d=>t.sent[d]=JSON.stringify(s.days[d]));
      Object.keys(t.days||{}).forEach(d=>{if(d<old){delete t.days[d];delete t.sent[d]}});statSave(t)}
  }catch(e){}
  statBusy=false;
}
addEventListener('online',statSend);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)statSend()});
