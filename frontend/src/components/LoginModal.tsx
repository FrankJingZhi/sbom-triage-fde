import { useState, type FormEvent } from 'react';
import { login } from '../lib/auth';

interface LoginModalProps {
  /** 任意接口 401 全局拦截触发：展示「登录已失效，请重新登录」 */
  expired: boolean;
}

/** 本地演示账号（与 backend/app/auth.py 内置账号一致）：
 *  快捷按钮仅填充输入框，仍必须走真实 POST /api/auth/login 由后端验签签发 JWT。 */
const DEMO_ACCOUNTS = [
  { label: '研发视角', username: 'dev_team_a', password: 'dev123456' },
  { label: '安全审计视角', username: 'sec_auditor', password: 'sec123456' },
] as const;

/** 登录门禁弹窗：未登录 / Token 失效时全屏覆盖，登录成功前工作台不可交互。 */
export default function LoginModal({ expired }: LoginModalProps) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canSubmit = username.trim() !== '' && password !== '' && !submitting;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;
    setSubmitting(true);
    setError(null);
    try {
      await login(username.trim(), password);
      // 成功后 App 门禁自动卸载本弹窗并挂载全新工作区
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className='fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4 backdrop-blur-sm'
      role='dialog'
      aria-modal='true'
      aria-label='登录'
    >
      <div className='w-full max-w-sm rounded-xl border border-slate-200 bg-white p-6 shadow-2xl'>
        <h2 className='text-base font-bold tracking-tight text-slate-900'>
          登录 · SBOM 合规研判工作台
        </h2>
        <p className='mt-1 text-[11px] text-slate-400'>
          身份与租户/密级权限由后端签发的 JWT 决定，前端不做任何本地放行。
        </p>

        {expired && (
          <div
            className='mt-3 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-[12px] font-semibold text-amber-800'
            role='alert'
          >
            登录已失效，请重新登录
          </div>
        )}

        <form className='mt-4 space-y-3' onSubmit={(e) => void handleSubmit(e)}>
          <div>
            <label
              className='mb-1 block text-[11px] font-semibold text-slate-600'
              htmlFor='login-username'
            >
              账号
            </label>
            <input
              id='login-username'
              className='w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-[13px] focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
              value={username}
              autoComplete='username'
              autoFocus
              disabled={submitting}
              placeholder='如 dev_team_a'
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>
          <div>
            <label
              className='mb-1 block text-[11px] font-semibold text-slate-600'
              htmlFor='login-password'
            >
              密码
            </label>
            <input
              id='login-password'
              type='password'
              className='w-full rounded border border-slate-300 px-2.5 py-1.5 text-[13px] focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
              value={password}
              autoComplete='current-password'
              disabled={submitting}
              placeholder='请输入密码'
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>

          {error && (
            <div
              className='rounded border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[12px] text-rose-700'
              role='alert'
            >
              登录失败：{error}
            </div>
          )}

          <button
            type='submit'
            className='w-full rounded bg-indigo-600 py-2 text-[13px] font-semibold text-white hover:bg-indigo-500 disabled:opacity-40'
            disabled={!canSubmit}
          >
            {submitting ? '登录中…' : '登录'}
          </button>
        </form>

        <div className='mt-4 border-t border-slate-100 pt-3'>
          <div className='mb-1.5 text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
            快捷填入演示账号（仅填充，仍需真实后端验签）
          </div>
          <div className='flex gap-2'>
            {DEMO_ACCOUNTS.map((account) => (
              <button
                key={account.username}
                type='button'
                className='flex-1 rounded border border-slate-300 bg-slate-50 px-2 py-1.5 text-[11px] font-semibold text-slate-600 hover:border-indigo-300 hover:bg-indigo-50 hover:text-indigo-700 disabled:opacity-40'
                disabled={submitting}
                title={account.username + ' / ' + account.password}
                onClick={() => {
                  setUsername(account.username);
                  setPassword(account.password);
                  setError(null);
                }}
              >
                {account.label}
                <span className='block font-mono text-[10px] font-normal text-slate-400'>
                  {account.username}
                </span>
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
