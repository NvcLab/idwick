import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, Plus, ShieldAlert, UserCheck, X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import { toast } from 'sonner'
import { api, normalizeApiError, type NormalizedApiError } from '@/api/client'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'
import { PROFILE_QUERY_KEY } from '@/hooks/useProfile'
import { useBranding } from '@/lib/branding-context'

interface UserRolesAndImpersonationSectionProps {
  userId: string
  onError: (err: NormalizedApiError | null) => void
  onImpersonationStarted: () => void
}

export function UserRolesAndImpersonationSection({
  userId,
  onError,
  onImpersonationStarted,
}: UserRolesAndImpersonationSectionProps) {
  const { t } = useTranslation()
  const { config } = useBranding()
  const queryClient = useQueryClient()
  const navigate = useNavigate()

  const [selectedClientId, setSelectedClientId] = useState('')
  const [roleName, setRoleName] = useState('')

  const [impReason, setImpReason] = useState('')
  const [impDuration, setImpDuration] = useState('15')
  const [supportCode, setSupportCode] = useState('')
  const [pendingReq, setPendingReq] = useState<{
    requestId: string
    verificationCode: string
  } | null>(null)

  const impMode = config?.impersonation_mode ?? 'disabled'

  const clientsQuery = useQuery({
    queryKey: ['admin-clients'],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/clients')
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.clients
    },
  })

  const rolesQuery = useQuery({
    queryKey: ['admin-user-roles', userId],
    queryFn: async () => {
      const res = await api.GET('/api/v1/admin/users/{id}/roles', {
        params: { path: { id: userId } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data.roles
    },
  })

  const reqStatusQuery = useQuery({
    queryKey: ['admin-impersonation-req', pendingReq?.requestId],
    enabled: Boolean(pendingReq) && impMode === 'admin_request',
    refetchInterval: 3000,
    queryFn: async () => {
      if (!pendingReq) return null
      const res = await api.GET('/api/v1/admin/impersonation/requests/{request_id}', {
        params: { path: { request_id: pendingReq.requestId } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
  })

  const grantRoleMutation = useMutation({
    mutationFn: async () => {
      const res = await api.POST('/api/v1/admin/users/{id}/roles', {
        params: { path: { id: userId } },
        body: { client_id: selectedClientId, role: roleName.trim() },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: () => {
      onError(null)
      setRoleName('')
      toast.success(t('admin.users.clientRoleGranted'))
      void queryClient.invalidateQueries({ queryKey: ['admin-user-roles', userId] })
    },
    onError: (err) => onError(normalizeApiError(err)),
  })

  const revokeRoleMutation = useMutation({
    mutationFn: async ({ clientId, role }: { clientId: string; role: string }) => {
      const res = await api.DELETE('/api/v1/admin/users/{id}/roles/{client_id}/{role}', {
        params: { path: { id: userId, client_id: clientId, role } },
      })
      if (res.error) {
        throw normalizeApiError(res.error, res.response.status)
      }
    },
    onSuccess: () => {
      onError(null)
      toast.success(t('admin.users.clientRoleRevoked'))
      void queryClient.invalidateQueries({ queryKey: ['admin-user-roles', userId] })
    },
    onError: (err) => onError(normalizeApiError(err)),
  })

  const finishImpersonationStart = async () => {
    onError(null)
    setPendingReq(null)
    await queryClient.invalidateQueries({ queryKey: PROFILE_QUERY_KEY })
    toast.success(t('impersonation.admin.startedToast'))
    onImpersonationStarted()
    void navigate('/profile', { replace: true })
  }

  const createRequestMutation = useMutation({
    mutationFn: async () => {
      const res = await api.POST('/api/v1/admin/impersonation/requests', {
        body: {
          target_user_id: userId,
          reason: impReason.trim(),
          duration_minutes: Number(impDuration),
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      onError(null)
      setPendingReq({
        requestId: data.request_id,
        verificationCode: data.verification_code,
      })
      toast.success(t('impersonation.admin.requestCreatedToast'))
    },
    onError: (err) => onError(normalizeApiError(err)),
  })

  const startApprovedMutation = useMutation({
    mutationFn: async (requestId: string) => {
      const res = await api.POST('/api/v1/admin/impersonation/requests/{request_id}/start', {
        params: { path: { request_id: requestId } },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: finishImpersonationStart,
    onError: (err) => onError(normalizeApiError(err)),
  })

  const redeemCodeMutation = useMutation({
    mutationFn: async () => {
      const res = await api.POST('/api/v1/admin/impersonation/redeem-code', {
        body: { code: supportCode.trim(), reason: impReason.trim() },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: finishImpersonationStart,
    onError: (err) => onError(normalizeApiError(err)),
  })

  const directStartMutation = useMutation({
    mutationFn: async () => {
      const res = await api.POST('/api/v1/admin/impersonation/start', {
        body: {
          target_user_id: userId,
          reason: impReason.trim(),
          duration_minutes: Number(impDuration),
        },
      })
      if (res.error || !res.data) {
        throw normalizeApiError(res.error, res.response.status)
      }
      return res.data
    },
    onSuccess: finishImpersonationStart,
    onError: (err) => onError(normalizeApiError(err)),
  })

  const clients = clientsQuery.data ?? []
  const roles = rolesQuery.data ?? []

  return (
    <div className="flex flex-col gap-5">
      <Separator />

      {/* Per-client RBAC roles */}
      <div className="flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            {t('admin.users.clientRolesTitle')}
          </h3>
          <Badge variant="outline" className="text-[11px]">
            {roles.length}
          </Badge>
        </div>

        {roles.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {roles.map((r) => (
              <Badge
                key={`${r.client_id}:${r.role}`}
                variant="secondary"
                className="gap-1.5 pr-1 font-mono text-xs"
              >
                <span>
                  {r.client_id}:{r.role}
                </span>
                <button
                  type="button"
                  aria-label={t('admin.users.revokeClientRole')}
                  disabled={revokeRoleMutation.isPending}
                  onClick={() =>
                    revokeRoleMutation.mutate({ clientId: r.client_id, role: r.role })
                  }
                  className="rounded-sm p-0.5 hover:bg-destructive/15 hover:text-destructive"
                >
                  <X className="size-3" />
                </button>
              </Badge>
            ))}
          </div>
        ) : (
          <p className="text-xs text-muted-foreground">{t('admin.users.noClientRoles')}</p>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-[1fr_1fr_auto] gap-2">
          <Select value={selectedClientId} onValueChange={(v) => setSelectedClientId(v ?? '')}>
            <SelectTrigger className="h-8 text-xs">
              <SelectValue placeholder={t('admin.users.selectClientPlaceholder')} />
            </SelectTrigger>
            <SelectContent>
              {clients.map((c) => (
                <SelectItem key={c.client_id} value={c.client_id}>
                  {c.name || c.client_id}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Input
            value={roleName}
            onChange={(e) => setRoleName(e.target.value)}
            placeholder={t('admin.users.roleNamePlaceholder')}
            className="h-8 text-xs font-mono"
          />
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={grantRoleMutation.isPending || !selectedClientId || !roleName.trim()}
            onClick={() => grantRoleMutation.mutate()}
            className="h-8 gap-1"
          >
            <Plus className="size-3.5" />
            {t('admin.users.grantRoleButton')}
          </Button>
        </div>
      </div>

      {/* Audited Admin Impersonation */}
      {impMode !== 'disabled' ? (
        <>
          <Separator />
          <div className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <ShieldAlert className="size-3.5 text-amber-600 dark:text-amber-400" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                {t('impersonation.admin.title')}
              </h3>
              <Badge variant="outline" className="text-[10px] font-mono">
                {impMode}
              </Badge>
            </div>

            {pendingReq && impMode === 'admin_request' ? (
              <div className="flex flex-col gap-3 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <p className="text-xs text-muted-foreground">
                      {t('impersonation.admin.shareCodeHint')}
                    </p>
                    <p className="mt-1 font-mono text-xl font-bold tracking-widest">
                      {pendingReq.verificationCode}
                    </p>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      void navigator.clipboard.writeText(pendingReq.verificationCode)
                      toast.success(t('common.copied'))
                    }}
                    className="gap-1.5"
                  >
                    <Copy className="size-3.5" aria-hidden="true" />
                    {t('common.copy')}
                  </Button>
                </div>
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="text-muted-foreground">
                    {t('impersonation.admin.statusLabel')}:{' '}
                    <strong className="uppercase">
                      {reqStatusQuery.data?.status ?? 'pending'}
                    </strong>
                  </span>
                  {reqStatusQuery.data?.status === 'approved' ? (
                    <Button
                      type="button"
                      size="sm"
                      disabled={startApprovedMutation.isPending}
                      onClick={() => startApprovedMutation.mutate(pendingReq.requestId)}
                      className="gap-1.5"
                    >
                      <UserCheck className="size-3.5" />
                      {t('impersonation.admin.startSessionButton')}
                    </Button>
                  ) : null}
                </div>
              </div>
            ) : (
              <div className="flex flex-col gap-2.5">
                {impMode === 'user_code' ? (
                  <div className="flex flex-col gap-1">
                    <Label className="text-xs">{t('impersonation.admin.supportCodeLabel')}</Label>
                    <Input
                      value={supportCode}
                      onChange={(e) => setSupportCode(e.target.value)}
                      placeholder="XXXXX-XXXXX"
                      className="h-8 text-xs font-mono uppercase"
                    />
                  </div>
                ) : (
                  <div className="flex flex-col gap-1">
                    <Label className="text-xs">{t('impersonation.durationLabel')}</Label>
                    <Select value={impDuration} onValueChange={(v) => setImpDuration(v ?? '15')}>
                      <SelectTrigger className="h-8 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {['15', '30', '45', '60'].map((m) => (
                          <SelectItem key={m} value={m}>
                            {t('impersonation.durationMinutes', { count: Number(m) })}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                )}

                <div className="flex flex-col gap-1">
                  <Label className="text-xs">{t('impersonation.admin.reasonLabel')}</Label>
                  <Input
                    value={impReason}
                    onChange={(e) => setImpReason(e.target.value)}
                    placeholder={t('impersonation.admin.reasonPlaceholder')}
                    className="h-8 text-xs"
                  />
                </div>

                {impMode === 'admin_request' ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={createRequestMutation.isPending || !impReason.trim()}
                    onClick={() => createRequestMutation.mutate()}
                  >
                    {t('impersonation.admin.requestConsentButton')}
                  </Button>
                ) : impMode === 'user_code' ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={
                      redeemCodeMutation.isPending || !supportCode.trim() || !impReason.trim()
                    }
                    onClick={() => redeemCodeMutation.mutate()}
                  >
                    {t('impersonation.admin.redeemCodeButton')}
                  </Button>
                ) : (
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive"
                    disabled={directStartMutation.isPending || !impReason.trim()}
                    onClick={() => directStartMutation.mutate()}
                  >
                    {t('impersonation.admin.startDirectButton')}
                  </Button>
                )}
              </div>
            )}
          </div>
        </>
      ) : null}
    </div>
  )
}
