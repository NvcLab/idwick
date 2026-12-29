import type { ReactNode } from 'react'
import type { ProfileResponse } from '@/api/client'
import { UnifiedWorkspaceShell } from '@/components/layout/UnifiedWorkspaceShell'

interface AdminShellProps {
  profile: ProfileResponse
  children: ReactNode
}

export function AdminShell({ profile, children }: AdminShellProps) {
  return <UnifiedWorkspaceShell profile={profile}>{children}</UnifiedWorkspaceShell>
}
