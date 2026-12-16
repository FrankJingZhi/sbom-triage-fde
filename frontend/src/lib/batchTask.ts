/** Day 17：活跃批量任务的 localStorage 持久化（刷新恢复的唯一事实源）。
 *  App 用它决定刷新后是否自动展开抽屉；BatchUploadPanel 用它恢复轮询。 */

export const ACTIVE_TASK_STORAGE_KEY = 'sbom_active_task_id';

export function readStoredTaskId(): string | null {
  try {
    const v = localStorage.getItem(ACTIVE_TASK_STORAGE_KEY);
    return v && v !== '' ? v : null;
  } catch {
    return null;
  }
}

export function storeTaskId(taskId: string | null): void {
  try {
    if (taskId) localStorage.setItem(ACTIVE_TASK_STORAGE_KEY, taskId);
    else localStorage.removeItem(ACTIVE_TASK_STORAGE_KEY);
  } catch {
    // Storage 不可用（隐私模式等）时静默降级：仅影响刷新恢复
  }
}
