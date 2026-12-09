import { Component, type ErrorInfo, type ReactNode } from 'react';

interface ErrorBoundaryProps {
  /** 面板名称：错误卡片标题用（如「PDF 溯源面板」） */
  label: string;
  children: ReactNode;
}

interface ErrorBoundaryState {
  error: Error | null;
}

/** Day 9：组件级错误边界。
 *
 * 任何子组件渲染 / JSON 解析异常都被限制在本面板内，
 * 绝不导致整页白屏；提供「恢复/重试」按钮重置边界状态重新挂载子树。
 */
export default class ErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // 仅输出到控制台便于排障，不向用户展示堆栈
    console.error('[ErrorBoundary:' + this.props.label + ']', error, info.componentStack);
  }

  private handleRecover = (): void => {
    this.setState({ error: null });
  };

  render(): ReactNode {
    if (this.state.error) {
      return (
        <div className="flex h-full items-center justify-center bg-white p-4">
          <div className="w-full max-w-sm rounded-lg border border-rose-200 bg-rose-50 p-4 text-center">
            <div className="text-sm font-bold text-rose-700">
              {this.props.label}渲染异常
            </div>
            <p className="mt-1 break-all text-[11px] leading-5 text-rose-600">
              {this.state.error.message || '未知渲染错误'}
            </p>
            <p className="mt-1 text-[11px] text-slate-500">
              其余面板不受影响，可点击下方按钮恢复本面板。
            </p>
            <button
              className="mt-3 rounded bg-rose-600 px-4 py-1.5 text-[12px] font-semibold text-white hover:bg-rose-500"
              onClick={this.handleRecover}
            >
              恢复/重试
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
