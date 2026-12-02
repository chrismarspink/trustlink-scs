import { Component, type ReactNode } from 'react';

// 화면 하나를 그리다 오류가 나도 전체가 빈 화면이 되지 않게 한다. 메뉴는 그대로 두고 본문에 안내를 보인다.
// 다른 화면으로 옮기면(키가 바뀌면) 다시 그린다.
export class ErrorBoundary extends Component<{ children: ReactNode }, { err: string }> {
  state = { err: '' };
  static getDerivedStateFromError(e: unknown) { return { err: String((e as Error)?.message || e) }; }
  componentDidCatch(e: unknown) { console.error('화면 오류', e); }
  render() {
    if (!this.state.err) return this.props.children;
    return (
      <div role="alert" className="mx-auto mt-10 max-w-xl rounded-lg border border-amber-300 bg-amber-50 p-5 text-sm">
        <div className="text-base font-semibold">이 화면을 그리지 못했습니다</div>
        <p className="mt-1 text-muted-foreground">서버에서 받은 자료가 예상과 달라 화면을 만들다 멈췄습니다. 새로 고치면 대부분 해결됩니다. 계속되면 관리자에게 아래 내용을 알려 주세요.</p>
        <p className="mt-2 break-words rounded bg-background/70 px-2 py-1 font-mono text-xs">{this.state.err.slice(0, 200)}</p>
        <button type="button" onClick={() => window.location.reload()} className="mt-3 h-9 rounded-md bg-primary px-4 font-semibold text-primary-foreground">새로 고침</button>
      </div>
    );
  }
}
