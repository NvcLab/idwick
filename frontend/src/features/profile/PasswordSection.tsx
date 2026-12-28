import { useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { KeyRound, Loader2, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import {
  isStepUpRequiredError,
  normalizeApiError,
  type NormalizedApiError,
  type ProfileResponse,
} from '@/api/client'
import { deletePassword, setOrChangePassword } from '@/api/generated'
import { ProblemAlert } from '@/components/ProblemAlert'
import { StepUpDialog } from '@/components/security/StepUpDialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { PROFILE_QUERY_KEY } from '@/hooks/useProfile'

interface PasswordSectionProps {
  profile: ProfileResponse
}

export function PasswordSection({ profile }: PasswordSectionProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [removePassword, setRemovePassword] = useState('')
  const [showRemoveForm, setShowRemoveForm] = useState(false)
  const [error, setError] = useState<NormalizedApiError | null>(null)
  const [stepUpPrompt, setStepUpPrompt] = useState<{
    action: 'save' | 'delete'
    requiredAcr?: string | null
    maxAgeSecs?: number | null
  } | null>(null)

  const saveMutation = useMutation({
    mutationFn: async () => {
      const res = await setOrChangePassword({
        current_password: profile.has_password ? currentPassword : undefined,
        new_password: newPassword,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setError(null)
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      toast.success(
        profile.has_password
          ? t('profile.password.changedSuccess')
          : t('profile.password.setSuccess'),
      )
      void queryClient.invalidateQueries({ queryKey: PROFILE_QUERY_KEY })
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      if (isStepUpRequiredError(normalized)) {
        setStepUpPrompt({
          action: 'save',
          requiredAcr: normalized.requiredAcr,
          maxAgeSecs: normalized.maxAgeSecs,
        })
        return
      }
      setError(normalized)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: async () => {
      const res = await deletePassword({
        current_password: removePassword,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setError(null)
      setRemovePassword('')
      setShowRemoveForm(false)
      toast.success(t('profile.password.removedSuccess'))
      void queryClient.invalidateQueries({ queryKey: PROFILE_QUERY_KEY })
    },
    onError: (err) => {
      const normalized = normalizeApiError(err)
      if (isStepUpRequiredError(normalized)) {
        setStepUpPrompt({
          action: 'delete',
          requiredAcr: normalized.requiredAcr,
          maxAgeSecs: normalized.maxAgeSecs,
        })
        return
      }
      setError(normalized)
    },
  })

  const handleSave = (e: FormEvent) => {
    e.preventDefault()
    if (newPassword !== confirmPassword) {
      setError({
        status: 400,
        code: 'validation_error',
        title: t('profile.password.title'),
        detail: t('login.password.passwordsMismatch'),
      })
      return
    }
    setError(null)
    saveMutation.mutate()
  }

  const handleRemove = (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    deleteMutation.mutate()
  }

  return (
    <section className="rounded-xl border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 sm:px-6 py-4">
        <div className="flex flex-col gap-0.5">
          <div className="flex items-center gap-2">
            <h2 className="text-base font-semibold">{t('profile.password.title')}</h2>
            <Badge variant={profile.has_password ? 'default' : 'secondary'}>
              {profile.has_password
                ? t('profile.password.statusSet')
                : t('profile.password.statusNotSet')}
            </Badge>
          </div>
          <p className="text-xs text-muted-foreground">{t('profile.password.subtitle')}</p>
        </div>
      </div>

      <div className="flex flex-col gap-4 px-4 sm:px-6 py-5">
        <ProblemAlert error={error} />

        {!profile.has_password && !profile.email ? (
          <p className="text-sm text-muted-foreground">{t('profile.password.emailRequiredNote')}</p>
        ) : (
          <form onSubmit={handleSave} className="flex flex-col gap-3 max-w-md">
            {profile.has_password ? (
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="profile-current-pw">
                  {t('profile.password.currentPasswordLabel')}
                </Label>
                <Input
                  id="profile-current-pw"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                />
              </div>
            ) : null}

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="profile-new-pw">{t('login.password.newPasswordLabel')}</Label>
              <Input
                id="profile-new-pw"
                type="password"
                autoComplete="new-password"
                required
                minLength={12}
                maxLength={128}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">{t('login.password.lengthHint')}</p>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="profile-confirm-pw">{t('login.password.confirmPasswordLabel')}</Label>
              <Input
                id="profile-confirm-pw"
                type="password"
                autoComplete="new-password"
                required
                minLength={12}
                maxLength={128}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <Button type="submit" disabled={saveMutation.isPending}>
                {saveMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                ) : (
                  <KeyRound className="size-4" aria-hidden="true" />
                )}
                {profile.has_password
                  ? t('profile.password.changeButton')
                  : t('profile.password.setButton')}
              </Button>

              {profile.has_password ? (
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setShowRemoveForm((prev) => !prev)}
                >
                  <Trash2 className="size-4" aria-hidden="true" />
                  {t('profile.password.removeButton')}
                </Button>
              ) : null}
            </div>
          </form>
        )}

        {profile.has_password && showRemoveForm ? (
          <form
            onSubmit={handleRemove}
            className="flex flex-col gap-3 max-w-md rounded-lg border border-destructive/30 bg-destructive/5 p-4"
          >
            <p className="text-xs text-muted-foreground">{t('profile.password.removeWarning')}</p>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="profile-remove-pw">
                {t('profile.password.currentPasswordLabel')}
              </Label>
              <Input
                id="profile-remove-pw"
                type="password"
                autoComplete="current-password"
                required
                value={removePassword}
                onChange={(e) => setRemovePassword(e.target.value)}
              />
            </div>
            <div className="flex items-center gap-2">
              <Button type="submit" variant="destructive" size="sm" disabled={deleteMutation.isPending}>
                {deleteMutation.isPending ? (
                  <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                ) : null}
                {t('profile.password.confirmRemoveButton')}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setShowRemoveForm(false)}
              >
                {t('common.cancel')}
              </Button>
            </div>
          </form>
        ) : null}
      </div>

      <StepUpDialog
        open={Boolean(stepUpPrompt)}
        requiredAcr={stepUpPrompt?.requiredAcr}
        maxAgeSecs={stepUpPrompt?.maxAgeSecs}
        returnTo="/profile/security"
        onOpenChange={(open) => {
          if (!open) setStepUpPrompt(null)
        }}
        onSuccess={() => {
          const action = stepUpPrompt?.action
          setStepUpPrompt(null)
          if (action === 'save') {
            saveMutation.mutate()
          } else if (action === 'delete') {
            deleteMutation.mutate()
          }
        }}
      />
    </section>
  )
}
