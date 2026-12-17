/** Day 19：活跃批量任务的 localStorage 持久化（刷新恢复的唯一事实源）。
 *
 * 契约：
 * - key 按 tenantId 隔离：sbom_active_batch_task:${tenantId}，防止切换账号串单；
 * - value：{ taskId, tenantId, filename, savedAt }（savedAt 为本地保存时间 ISO）；
 * - App 用它决定刷新后是否自动展开抽屉；BatchUploadPanel 用它恢复轮询；
 * - 终态 / is_stale 清除 / 401/403/404 / 用户手动清除时移除对应租户记录。
 * - 兼容清理 Day 17 遗留的全局 key sbom_active_task_id（无租户隔离，一律移除）。 */

export const ACTIVE_BATCH_TASK_KEY_PREFIX = 'sbom_active_batch_task:';
const LEGACY_GLOBAL_KEY = 'sbom_active_task_id';

export interface ActiveBatchTask {
  taskId: string;
  tenantId: string;
  filename: string;
  savedAt: string;
}

export function activeBatchTaskKey(tenantId: string): string {
  return ACTIVE_BATCH_TASK_KEY_PREFIX + tenantId;
}

function isValidRecord(parsed: unknown, tenantId: string): parsed is ActiveBatchTask {
  if (!parsed || typeof parsed !== 'object') return false;
  const r = parsed as Record<string, unknown>;
  return (
    typeof r.taskId === 'string' && r.taskId !== '' &&
    typeof r.tenantId === 'string' && r.tenantId === tenantId &&
    typeof r.filename === 'string' &&
    typeof r.savedAt === 'string'
  );
}

/** 读取当前租户的活跃任务；非法/串单记录自动清理并返回 null。 */
export function readActiveBatchTask(tenantId: string): ActiveBatchTask | null {
  if (!tenantId) return null;
  try {
    const raw = localStorage.getItem(activeBatchTaskKey(tenantId));
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    if (!isValidRecord(parsed, tenantId)) {
      localStorage.removeItem(activeBatchTaskKey(tenantId));
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

/** POST /api/triage/upload 202 后立即持久化（按 tenantId 隔离）。 */
export function storeActiveBatchTask(task: ActiveBatchTask): void {
  try {
    localStorage.setItem(activeBatchTaskKey(task.tenantId), JSON.stringify(task));
  } catch {
    // Storage 不可用（隐私模式等）时静默降级：仅影响刷新恢复
  }
}

/** 清除指定租户的活跃任务记录（终态 / stale / 无效缓存 / 手动清除）。 */
export function clearActiveBatchTask(tenantId: string): void {
  if (!tenantId) return;
  try {
    localStorage.removeItem(activeBatchTaskKey(tenantId));
  } catch {
    // ignore
  }
}

/** 移除 Day 17 遗留的全局 key（无租户隔离，切换账号会串单）。 */
export function purgeLegacyGlobalTask(): void {
  try {
    localStorage.removeItem(LEGACY_GLOBAL_KEY);
  } catch {
    // ignore
  }
}
