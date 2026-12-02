import { useState } from 'react';
import { PlayCircle } from 'lucide-react';
import { RELEASES, type Release } from '@/content/news';
import { releaseStory } from '@/lib/scenes';
import { SceneDialog } from '@/components/SceneDialog';
import { cn } from '@/lib/utils';
import { DocTitle, Section } from './_shared';

declare const __APP_VERSION__: string;

// 문서 › 새 버전 소개 — content/news.ts 의 맨 앞 항목이 이번 버전이다. 새 버전을 내면 이 화면은 저절로 바뀐다.
const kindCls: Record<string, string> = { 신규: 'bg-violet-100 text-violet-800', 개선: 'bg-sky-100 text-sky-800', 수정: 'bg-amber-100 text-amber-800' };

function Items({ r, big }: { r: Release; big?: boolean }) {
  return (
    <ul className={cn('space-y-1.5', big ? 'text-sm' : 'text-xs text-slate-700')}>
      {r.items.map((it) => (
        <li key={it.text} className="flex items-start gap-2">
          <span className={cn('mt-0.5 shrink-0 rounded px-1.5 py-px text-[10px] font-semibold', kindCls[it.kind])}>{it.kind}</span>
          <span className="min-w-0">{it.text}</span>
        </li>
      ))}
    </ul>
  );
}

export default function News() {
  const [scene, setScene] = useState(false);
  const [all, setAll] = useState(false);
  const [now, ...past] = RELEASES;
  const shown = all ? past : past.slice(0, 5);
  return (
    <>
      <DocTitle title="새 버전 소개" lead={`지금 쓰고 있는 버전은 v${__APP_VERSION__} 입니다. 이번 버전에서 바뀐 것과 지난 버전의 기록을 봅니다.`} />

      <Section title={`v${now.version} — ${now.title}`}>
        <p className="text-xs text-muted-foreground">{now.date} 배포</p>
        <Items r={now} big />
        <button type="button" onClick={() => setScene(true)} className="inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm hover:bg-secondary">
          <PlayCircle size={15} className="text-violet-700" /> 장면으로 보기
        </button>
      </Section>

      <Section title="지난 버전">
        <ol className="space-y-3">
          {shown.map((r) => (
            <li key={r.version} className="rounded-md border bg-white px-3 py-2.5">
              <div className="mb-1.5 flex items-center gap-2 text-sm">
                <span className="rounded bg-slate-800 px-1.5 font-mono text-[11px] text-white">v{r.version}</span>
                <b className="min-w-0 flex-1">{r.title}</b>
                <span className="shrink-0 text-xs tabular-nums text-muted-foreground">{r.date}</span>
              </div>
              <Items r={r} />
            </li>
          ))}
        </ol>
        {past.length > 5 && (
          <button type="button" onClick={() => setAll(!all)} className="text-xs text-violet-700 hover:underline">
            {all ? '최근 것만 보기' : `더 지난 버전 ${past.length - 5}개 보기`}
          </button>
        )}
      </Section>

      <SceneDialog open={scene} onOpenChange={setScene} title={`v${now.version} 에서 바뀐 것`} stories={[releaseStory(now)]} />
    </>
  );
}
