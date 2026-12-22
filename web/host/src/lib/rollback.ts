import type { JailRollback, JailSnapshot, RollbackScope } from '@jailops/shared/api/types'

/** Data and all discard everything written since the snapshot, so they need the jail name typed. */
export function needsConfirm(scope: RollbackScope): boolean {
  return scope === 'data' || scope === 'all'
}

export function canSubmit(scope: RollbackScope, typed: string, jail: string, snapshot: string | undefined): boolean {
  if (needsConfirm(scope)) return !!snapshot && typed === jail
  return true
}

/** Bytes a rollback of this scope would throw away. Root rollbacks keep data. */
export function bytesAtStake(scope: RollbackScope, snap: JailSnapshot | undefined): number {
  return needsConfirm(scope) ? (snap?.status.written_bytes ?? 0) : 0
}

/** The body of the rollback. Scope root goes back to the snapshot of the latest upgrade, which the server finds: it
 * takes no snapshot name and refuses one. */
export function request(scope: RollbackScope, snapshot: string | undefined): JailRollback {
  return { scope, ...(snapshot && scope !== 'root' ? { snapshot } : {}), confirm_data_loss: needsConfirm(scope) }
}
