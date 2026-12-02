import { useEffect, useState } from 'react';
import { adminHealth, adminMailAllow, adminMailAllowSave, adminMailSMTP, adminMailSMTPReset, adminMailSMTPSave, adminMailSMTPTest, adminMailStatus, type Health, type MailAllow, type MailSMTP, type MailStatus } from '@/lib/api';
import MailCompose from './MailCompose';
import { PageTitle, SectionTitle, Loading, Alert, Table, Th, Td } from './_ui';

function StatusDot({ ok }: { ok: boolean }) {
  return (
    <span className="inline-flex items-center gap-2">
      <span className={`inline-block h-2.5 w-2.5 rounded-full ${ok ? 'bg-emerald-500' : 'bg-red-500'}`} />
      {ok ? '정상' : '중단'}
    </span>
  );
}

// 메일 로고: 자동 메일 맨 위에 들어가는 회사 로고를 올리고, 메일 모양을 미리 본다.
function MailLogo() {
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [ver, setVer] = useState(0); // 미리보기 다시 불러오기
  const [show, setShow] = useState(false);
  const put = async (f: File | undefined) => {
    setMsg(''); setErr('');
    if (!f) return;
    if (f.size > 200 * 1024) { setErr('로고는 200KB 이하여야 합니다(메일마다 함께 나갑니다).'); return; }
    try {
      const r = await fetch('/api/mail/logo', { method: 'PUT', body: f, credentials: 'same-origin' });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error || `올리지 못했습니다(${r.status})`);
      setMsg('로고를 바꿨습니다. 다음 메일부터 적용됩니다.'); setVer((v) => v + 1); setShow(true);
    } catch (e) { setErr(String(e).replace(/^Error:\s*/, '')); }
  };
  const del = async () => {
    if (!confirm('메일 로고를 지울까요? 로고 없이 회사 이름만 나갑니다.')) return;
    setMsg(''); setErr('');
    const r = await fetch('/api/mail/logo', { method: 'DELETE', credentials: 'same-origin' });
    if (r.ok) { setMsg('로고를 지웠습니다.'); setVer((v) => v + 1); } else setErr(`지우지 못했습니다(${r.status})`);
  };
  return (
    <>
      <SectionTitle>메일 로고와 모양</SectionTitle>
      <div className="rounded-lg border bg-card p-4 text-sm">
        <p className="mb-3 text-muted-foreground">자동으로 나가는 메일(승인 요청, 고객 통지, 취약점 통보) 맨 위에 들어가는 회사 로고입니다. PNG·JPEG·GIF, 200KB 이하.</p>
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="mail-logo-file" className="inline-flex h-9 cursor-pointer items-center rounded-md bg-primary px-4 text-sm font-semibold text-primary-foreground">로고 올리기</label>
          <input id="mail-logo-file" type="file" accept="image/png,image/jpeg,image/gif" className="sr-only" onChange={(e) => { put(e.target.files?.[0]); e.target.value = ''; }} />
          <button type="button" onClick={del} className="h-9 rounded-md border px-3 hover:bg-secondary">로고 지우기</button>
          <button type="button" onClick={() => setShow(!show)} aria-expanded={show} className="h-9 rounded-md border px-3 hover:bg-secondary">{show ? '미리보기 닫기' : '메일 모양 미리보기'}</button>
        </div>
        {msg && <p className="mt-2 text-emerald-700" role="status">{msg}</p>}
        {err && <p className="mt-2 text-red-700" role="alert">{err}</p>}
        {show && <iframe key={ver} src={`/api/mail/layout-preview?v=${ver}`} title="메일 모양 미리보기(예시 내용)" sandbox="" className="mt-3 block h-[520px] w-full rounded-md border bg-white" />}
      </div>
    </>
  );
}

// 메일 서버 계정: TrustLink 가 메일을 보낼 때 로그인하는 계정. 저장하면 바로 적용된다.
function MailSMTPCard({ onSaved }: { onSaved: () => void }) {
  const [c, setC] = useState<MailSMTP | null>(null);
  const [f, setF] = useState({ host: '', port: '465', user: '', pass: '', from: '' });
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [test, setTest] = useState<{ ok: boolean; error?: string; hint?: string } | null>(null);
  const [busy, setBusy] = useState('');
  const clean = (e: unknown) => String(e).replace(/^(Api)?Error:\s*(\d{3}\s*)?/, '');
  const take = (x: MailSMTP) => { setC(x); setF({ host: x.host, port: x.port || '465', user: x.user, pass: '', from: x.from }); };
  useEffect(() => { adminMailSMTP().then(take).catch((e) => setErr(clean(e))); }, []);
  if (!c) return err ? <Alert tone="crit">메일 서버 계정을 읽지 못했습니다: {err}</Alert> : null;
  const dirty = f.host !== c.host || f.port !== (c.port || '465') || f.user !== c.user || f.from !== c.from || f.pass !== '';
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => { setF({ ...f, [k]: e.target.value }); setMsg(''); setTest(null); };
  const run = async (kind: 'save' | 'test' | 'reset') => {
    if (kind === 'reset' && !window.confirm('화면에서 저장한 메일 서버 계정을 지우고 서버 설정(.env)의 값으로 돌아갑니다. 계속할까요?')) return;
    setBusy(kind); setMsg(''); setErr(''); setTest(null);
    try {
      if (kind === 'test') setTest(await adminMailSMTPTest(f));
      else { take(kind === 'save' ? await adminMailSMTPSave(f) : await adminMailSMTPReset()); setMsg(kind === 'save' ? '저장했습니다. 지금부터 이 계정으로 보냅니다.' : '서버 설정의 값으로 돌아갔습니다.'); onSaved(); }
    } catch (e) { setErr(clean(e)); }
    setBusy('');
  };
  const inputCls = 'mt-1 h-9 w-full rounded-md border bg-background px-3 outline-none focus:border-primary';
  return (
    <>
      <SectionTitle>메일 서버 계정</SectionTitle>
      <div className="space-y-3 rounded-lg border bg-card p-4 text-sm">
        <p className="text-muted-foreground">TrustLink 가 메일을 보낼 때 로그인하는 계정입니다. 메일 비밀번호를 바꿨거나 다른 계정으로 보내려면 여기서 고칩니다. 저장하면 바로 적용되고, 누가 바꿨는지 감사 원장에 남습니다.</p>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block min-w-0">메일 서버 주소<input value={f.host} onChange={set('host')} placeholder="smtp.example.com" className={inputCls} /></label>
          <label className="block min-w-0">포트 <span className="text-muted-foreground">(465 또는 587)</span><input value={f.port} onChange={set('port')} inputMode="numeric" className={inputCls} /></label>
          <label className="block min-w-0">로그인 계정<input value={f.user} onChange={set('user')} autoComplete="off" placeholder="name@example.com" className={inputCls} /></label>
          <label className="block min-w-0">비밀번호 <span className="text-muted-foreground">{c.hasPass ? (c.passFromEnv ? '(서버 설정의 값 사용 중 — 바꿀 때만 입력)' : '(저장됨 — 바꿀 때만 입력)') : '(없음)'}</span>
            <input type="password" value={f.pass} onChange={set('pass')} autoComplete="new-password" placeholder={c.hasPass ? '••••••••' : ''} className={inputCls} /></label>
          <label className="block min-w-0 sm:col-span-2">보내는 주소 <span className="text-muted-foreground">(받는 사람에게 보이는 주소. 비우면 로그인 계정)</span><input value={f.from} onChange={set('from')} placeholder="trustlink@example.com" className={inputCls} /></label>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={() => run('test')} disabled={!!busy || !f.host} className="h-9 rounded-md border px-3 hover:bg-secondary disabled:opacity-50">{busy === 'test' ? '시험 중…' : '연결 시험'}</button>
          <button type="button" onClick={() => run('save')} disabled={!!busy || !dirty} className="h-9 rounded-md bg-primary px-4 font-semibold text-primary-foreground disabled:opacity-50">{busy === 'save' ? '저장 중…' : '저장'}</button>
          {dirty && <button type="button" onClick={() => { take(c); setTest(null); }} className="h-9 rounded-md border px-3 hover:bg-secondary">되돌리기</button>}
          {c.source === 'file' && <button type="button" onClick={() => run('reset')} disabled={!!busy} className="h-9 rounded-md border px-3 text-muted-foreground hover:bg-secondary">서버 설정으로 돌아가기</button>}
        </div>
        <p className="text-xs text-muted-foreground">연결 시험은 입력한 값으로 접속과 로그인만 해 보고 메일은 보내지 않습니다(저장도 하지 않습니다). 로그인 실패가 여러 번 쌓이면 메일 서비스가 계정의 외부 접속을 막을 수 있으니, 실패하면 값을 확인한 뒤 다시 시험하세요. {c.source === 'env' ? '아직 화면에서 저장한 적이 없어 서버 설정(.env)의 값입니다.' : c.updatedAt ? `마지막 저장: ${c.updatedBy || ''} · ${c.updatedAt.slice(0, 16).replace('T', ' ')} (UTC)` : ''}</p>
        {test && (test.ok ? <p className="text-emerald-700" role="status">연결 시험 성공 — 접속과 로그인이 됩니다. {dirty && '아직 저장하지 않았습니다.'}</p>
          : <div className="rounded-md border border-red-200 bg-red-50 p-2.5 text-red-700" role="alert"><div className="break-words font-semibold">연결 시험 실패: {test.error}</div>{test.hint && <div className="mt-1">{test.hint}</div>}</div>)}
        {msg && <p className="text-emerald-700" role="status">{msg}</p>}
        {err && <p className="text-red-700" role="alert">{err}</p>}
      </div>
    </>
  );
}

// 발송 허용 목록: 켜져 있으면 목록의 주소·도메인으로만 메일이 나간다. 끄면 등록된 모든 주소로 나간다.
function MailAllowCard({ onSaved }: { onSaved: () => void }) {
  const [c, setC] = useState<MailAllow | null>(null);
  const [on, setOn] = useState(false);
  const [list, setList] = useState<string[]>([]);
  const [add, setAdd] = useState('');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const take = (x: MailAllow) => { setC(x); setOn(x.enabled); setList(x.entries); };
  useEffect(() => { adminMailAllow().then(take).catch((e) => setErr(String(e).replace(/^(Api)?Error:\s*(\d{3}\s*)?/, ''))); }, []);
  if (!c) return err ? <Alert tone="crit">발송 허용 목록을 읽지 못했습니다: {err}</Alert> : null;
  const dirty = on !== c.enabled || list.join(',') !== c.entries.join(',');
  const addOne = () => {
    const parts = add.split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter(Boolean);
    if (!parts.length) return;
    setList([...new Set([...list, ...parts])].sort()); setAdd(''); setMsg(''); setErr('');
  };
  const save = async () => {
    if (!on && c.enabled && !window.confirm('허용 목록을 끄면 고객 담당자를 포함해 등록된 모든 주소로 메일이 나갑니다. 끌까요?')) return;
    setBusy(true); setMsg(''); setErr('');
    try { take(await adminMailAllowSave({ enabled: on, entries: list })); setMsg('저장했습니다. 지금부터 적용됩니다.'); onSaved(); }
    catch (e) { setErr(String(e).replace(/^(Api)?Error:\s*(\d{3}\s*)?/, '')); }
    setBusy(false);
  };
  return (
    <>
      <SectionTitle>발송 허용 목록</SectionTitle>
      <div className="space-y-3 rounded-lg border bg-card p-4 text-sm">
        <p className="text-muted-foreground">켜 두면 아래 목록에 있는 <b>주소</b>나 <b>도메인</b>으로만 메일이 나가고, 나머지 받는 사람은 보내지 않고 기록만 남깁니다. 실제 고객에게 잘못 나가는 것을 막는 장치입니다. 끄면 고객 담당자를 포함해 등록된 모든 주소로 나갑니다.</p>
        <label className="flex w-fit cursor-pointer items-center gap-2 font-semibold">
          <input type="checkbox" checked={on} onChange={(e) => { setOn(e.target.checked); setMsg(''); }} className="h-4 w-4" />
          허용 목록 사용 <span className={`rounded-full px-2 py-0.5 text-xs ${on ? 'bg-emerald-100 text-emerald-800' : 'bg-amber-100 text-amber-800'}`}>{on ? '켜짐 — 목록으로만 발송' : '꺼짐 — 제한 없음'}</span>
        </label>
        <div className={on ? '' : 'opacity-60'}>
          <div className="flex flex-wrap gap-1.5">
            {list.length === 0 && <span className="text-muted-foreground">항목이 없습니다.</span>}
            {list.map((e) => (
              <span key={e} className="inline-flex items-center gap-1 rounded-full border bg-muted px-2.5 py-1 text-xs">
                {e.startsWith('@') ? <b>{e}</b> : e}
                <button type="button" onClick={() => { setList(list.filter((x) => x !== e)); setMsg(''); }} aria-label={`${e} 빼기`} className="text-muted-foreground hover:text-foreground">×</button>
              </span>
            ))}
          </div>
          <form onSubmit={(e) => { e.preventDefault(); addOne(); }} className="mt-2 flex flex-wrap gap-2">
            <label htmlFor="mail-allow-add" className="sr-only">추가할 주소 또는 도메인</label>
            <input id="mail-allow-add" value={add} onChange={(e) => setAdd(e.target.value)} placeholder="@example.com 또는 name@example.com" className="h-9 min-w-0 flex-1 basis-56 rounded-md border bg-background px-3 outline-none focus:border-primary" />
            <button type="submit" className="h-9 rounded-md border px-3 hover:bg-secondary">추가</button>
          </form>
          <p className="mt-1 text-xs text-muted-foreground"><b>@도메인</b>은 그 도메인의 모든 주소를 허용합니다. <b>name+꼬리표@</b> 주소는 허용된 name@ 주소와 같은 것으로 봅니다. 여러 개는 쉼표나 공백으로 나눠 한 번에 넣을 수 있습니다.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={save} disabled={!dirty || busy} className="h-9 rounded-md bg-primary px-4 font-semibold text-primary-foreground disabled:opacity-50">{busy ? '저장 중…' : '저장'}</button>
          {dirty && <button type="button" onClick={() => take(c)} className="h-9 rounded-md border px-3 hover:bg-secondary">되돌리기</button>}
          <span className="text-xs text-muted-foreground">{c.source === 'env' ? '아직 화면에서 저장한 적이 없어 서버 설정(.env)에서 온 처음 값입니다.' : c.updatedAt ? `마지막 저장: ${c.updatedBy || ''} · ${c.updatedAt.slice(0, 16).replace('T', ' ')} (UTC)` : ''}</span>
        </div>
        {msg && <p className="text-emerald-700" role="status">{msg}</p>}
        {err && <p className="text-red-700" role="alert">{err}</p>}
      </div>
    </>
  );
}

// 통보 메일: 설정 상태 + 현황 메일 보내기(항목 체크·보고서 PDF 첨부·추천). 허용 목록이 있으면 그 주소로만 발송된다.
function MailCard() {
  const [m, setM] = useState<MailStatus | null>(null);
  const load = () => adminMailStatus().then(setM).catch(() => setM(null));
  useEffect(() => { load(); }, []);
  if (!m) return null;
  return (
    <>
      <SectionTitle>통보 메일</SectionTitle>
      <Table>
        <tbody>
          <tr><Td className="w-48">메일 서버</Td><Td>{m.configured ? `${m.host}:${m.port}` : '미설정 — 아래 "메일 서버 계정"에서 넣습니다'}</Td></tr>
          <tr><Td>보내는 주소</Td><Td>{m.from || '—'}</Td></tr>
          <tr><Td>발송 허용 목록</Td><Td>{m.allowlist.length ? `켜짐 — ${m.allowlist.length}개 항목으로만 발송` : '꺼짐 — 제한 없음'}</Td></tr>
        </tbody>
      </Table>
      <MailSMTPCard onSaved={load} />
      <MailAllowCard onSaved={load} />
      <MailLogo />
      {m.configured && (
        <>
          <SectionTitle>현황 메일 보내기</SectionTitle>
          <MailCompose allowlist={m.allowlist} />
        </>
      )}
    </>
  );
}

export default function System() {
  const [h, setH] = useState<Health | null>(null);
  const [err, setErr] = useState('');

  useEffect(() => {
    adminHealth().then(setH).catch((e) => setErr(String(e)));
  }, []);

  if (err) return (<><PageTitle>시스템 상태</PageTitle><Alert tone="crit">오류: {err}</Alert></>);
  if (!h) return (<><PageTitle>시스템 상태</PageTitle><Loading /></>);

  return (
    <>
      <PageTitle>시스템 상태</PageTitle>
      <Table>
        <thead>
          <tr><Th>구성요소</Th><Th>상태</Th></tr>
        </thead>
        <tbody>
          <tr><Td>zot (레지스트리)</Td><Td><StatusDot ok={h.zot} /></Td></tr>
          <tr><Td>Keycloak (인증)</Td><Td><StatusDot ok={h.keycloak} /></Td></tr>
          {h.dtrack !== undefined && <tr><Td>Dependency-Track (취약점 분석)</Td><Td><StatusDot ok={h.dtrack} />{!!h.dtSkipped && <span className="ml-2 text-xs text-amber-700">최근 집계에서 {h.dtSkipped}개 버전의 응답을 받지 못했습니다</span>}</Td></tr>}
          {h.mirror !== undefined && <tr><Td>취약점 DB 미러</Td><Td><StatusDot ok={h.mirror} /></Td></tr>}
          {h.pdf !== undefined && <tr><Td>PDF 변환</Td><Td><StatusDot ok={h.pdf} /></Td></tr>}
          {h.ai !== undefined && <tr><Td>AI 연결</Td><Td><StatusDot ok={h.ai} /><span className="ml-2 text-xs text-muted-foreground">{h.ai ? '설정됨 — 응답 속도는 AI 연결 화면' : '설정 안 됨'}</span></Td></tr>}
          {h.mail !== undefined && <tr><Td>메일 서버</Td><Td><StatusDot ok={h.mail} /><span className="ml-2 text-xs text-muted-foreground">{h.mail ? '설정됨' : '설정 안 됨'}</span></Td></tr>}
          {(h.disks || []).map((d) => (
            <tr key={d.path}><Td>디스크 <span className="text-xs text-muted-foreground">{d.path}</span></Td>
              <Td><StatusDot ok={d.usedPct < 80} /><span className={d.usedPct >= 90 ? 'ml-2 font-semibold text-red-700' : d.usedPct >= 80 ? 'ml-2 font-semibold text-amber-700' : 'ml-2'}>{d.usedPct}% 사용 · 여유 {d.freeGB}GB / {d.totalGB}GB</span>{d.usedPct >= 80 && <span className="ml-2 text-xs text-muted-foreground">가득 차면 저장과 감사 기록이 실패합니다</span>}</Td></tr>
          ))}
          {h.storeFails !== undefined && (
            <tr><Td>저장·감사 기록</Td>
              <Td><StatusDot ok={!h.storeFails && !h.sorFails} />{h.storeFails || h.sorFails
                ? <span className="ml-2 font-semibold text-red-700">서버를 켠 뒤 저장 실패 {h.storeFails}건 · 감사 기록 실패 {h.sorFails}건 <span className="font-normal text-muted-foreground">— 마지막: {h.lastFail} ({h.lastFailAt?.slice(0, 16).replace('T', ' ')} UTC)</span></span>
                : <span className="ml-2 text-xs text-muted-foreground">서버를 켠 뒤 실패 없음</span>}</Td></tr>
          )}
        </tbody>
      </Table>
      <MailCard />
    </>
  );
}
