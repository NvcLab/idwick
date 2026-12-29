import type { ReactNode } from 'react'
import type { ProfileResponse } from '@/api/client'
import { UnifiedWorkspaceShell } from '@/components/layout/UnifiedWorkspaceShell'

export type ProfileSectionId =
  | 'general'
  | 'security'
  | 'connections'
  | 'sessions'
  | 'activity'
  | 'privacy'

export function getActiveProfileSection(pathname: string): ProfileSectionId {
  if (pathname.startsWith('/profile/security')) return 'security'
  if (pathname.startsWith('/profile/connections')) return 'connections'
  if (pathname.startsWith('/profile/sessions')) return 'sessions'
  if (pathname.startsWith('/profile/activity')) return 'activity'
  if (pathname.startsWith('/profile/privacy')) return 'privacy'
  return 'general'
}

interface ProfileShellProps {
  profile: ProfileResponse
  sectionCounts?: Partial<Record<ProfileSectionId, number>>
  children: ReactNode
}

export function ProfileShell({ profile, sectionCounts, children }: ProfileShellProps) {
  return (
    <UnifiedWorkspaceShell profile={profile} sectionCounts={sectionCounts}>
      {children}
    </UnifiedWorkspaceShell>
  )
}
