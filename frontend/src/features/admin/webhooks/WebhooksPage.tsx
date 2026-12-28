import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  Copy,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  Send,
  Trash2,
  Webhook,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from '@/components/ui/toast'
import {
  normalizeApiError,
  type AdminOutboxEventDto,
  type AdminWebhookEndpointDto,
  type NormalizedApiError,
} from '@/api/client'
import {
  createWebhook,
  deleteWebhook,
  listOutboxEvents,
  listWebhooks,
  retryOutboxEvent,
  rotateWebhookSecret,
  testWebhook,
  updateWebhook,
} from '@/api/generated'
import { ConfirmDialog } from '@/components/feedback/ConfirmDialog'
import { EmptyState } from '@/components/feedback/EmptyState'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { formatDateTime } from '@/lib/format'

const DEFAULT_SUPPORTED_EVENTS = [
  'user.created',
  'user.updated',
  'user.deleted',
  'login.succeeded',
  'session.revoked',
  'mfa.changed',
  'client.updated',
  'role.changed',
]

function statusBadgeVariant(
  status: string,
): 'default' | 'secondary' | 'destructive' | 'outline' {
  switch (status) {
    case 'delivered':
      return 'default'
    case 'dead_letter':
      return 'destructive'
    case 'processing':
      return 'outline'
    default:
      return 'secondary'
  }
}

export function WebhooksPage() {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const locale = i18n.resolvedLanguage

  const [pageError, setPageError] = useState<NormalizedApiError | null>(null)
  const [formOpen, setFormOpen] = useState(false)
  const [editing, setEditing] = useState<AdminWebhookEndpointDto | null>(null)
  const [urlInput, setUrlInput] = useState('')
  const [selectedEvents, setSelectedEvents] = useState<string[]>(['session.revoked'])
  const [enabledInput, setEnabledInput] = useState(true)
  const [formError, setFormError] = useState<NormalizedApiError | null>(null)

  const [revealedSecret, setRevealedSecret] = useState<string | null>(null)
  const [copiedSecret, setCopiedSecret] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<AdminWebhookEndpointDto | null>(null)
  const [rotateTarget, setRotateTarget] = useState<AdminWebhookEndpointDto | null>(null)
  const [outboxStatusFilter, setOutboxStatusFilter] = useState<string>('all')

  const webhooksQuery = useQuery({
    queryKey: ['admin-webhooks'],
    queryFn: async ({ signal }) => {
      const res = await listWebhooks({ signal })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const outboxQuery = useQuery({
    queryKey: ['admin-outbox', outboxStatusFilter],
    queryFn: async ({ signal }) => {
      const res = await listOutboxEvents(
        {
          status: outboxStatusFilter === 'all' ? undefined : outboxStatusFilter,
          limit: 50,
          offset: 0,
        },
        { signal },
      )
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
  })

  const supportedEvents = webhooksQuery.data?.supported_events ?? DEFAULT_SUPPORTED_EVENTS

  const createMutation = useMutation({
    mutationFn: async () => {
      const res = await createWebhook({
        url: urlInput.trim(),
        events: selectedEvents,
        enabled: enabledInput,
      })
      if (res.status !== 201) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setFormOpen(false)
      setFormError(null)
      setRevealedSecret(data.signing_secret)
      setCopiedSecret(false)
      toast.success(t('admin.webhooks.createdToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-webhooks'] })
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const updateMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await updateWebhook(id, {
        url: urlInput.trim(),
        events: selectedEvents,
        enabled: enabledInput,
      })
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      setFormOpen(false)
      setEditing(null)
      setFormError(null)
      toast.success(t('admin.webhooks.updatedToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-webhooks'] })
    },
    onError: (err) => setFormError(normalizeApiError(err)),
  })

  const rotateMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await rotateWebhookSecret(id)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: (data) => {
      setRotateTarget(null)
      setRevealedSecret(data.signing_secret)
      setCopiedSecret(false)
      toast.success(t('admin.webhooks.rotatedToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-webhooks'] })
    },
    onError: (err) => {
      setRotateTarget(null)
      setPageError(normalizeApiError(err))
    },
  })

  const testMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await testWebhook(id)
      if (res.status !== 202) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      toast.success(t('admin.webhooks.testEnqueuedToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-outbox'] })
    },
    onError: (err) => setPageError(normalizeApiError(err)),
  })

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await deleteWebhook(id)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
    },
    onSuccess: () => {
      setDeleteTarget(null)
      toast.success(t('admin.webhooks.deletedToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-webhooks'] })
    },
    onError: (err) => {
      setDeleteTarget(null)
      setPageError(normalizeApiError(err))
    },
  })

  const retryOutboxMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await retryOutboxEvent(id)
      if (res.status !== 200) {
        throw normalizeApiError(res.data, res.status)
      }
      return res.data
    },
    onSuccess: () => {
      toast.success(t('admin.webhooks.outboxRetriedToast'))
      void queryClient.invalidateQueries({ queryKey: ['admin-outbox'] })
    },
    onError: (err) => setPageError(normalizeApiError(err)),
  })

  const openCreate = () => {
    setEditing(null)
    setUrlInput('')
    setSelectedEvents(['session.revoked'])
    setEnabledInput(true)
    setFormError(null)
    setFormOpen(true)
  }

  const openEdit = (ep: AdminWebhookEndpointDto) => {
    setEditing(ep)
    setUrlInput(ep.url)
    setSelectedEvents([...ep.events])
    setEnabledInput(ep.enabled)
    setFormError(null)
    setFormOpen(true)
  }

  const toggleEvent = (eventName: string) => {
    setSelectedEvents((prev) =>
      prev.includes(eventName)
        ? prev.filter((item) => item !== eventName)
        : [...prev, eventName],
    )
  }

  const handleCopySecret = async () => {
    if (!revealedSecret) return
    try {
      await navigator.clipboard.writeText(revealedSecret)
      setCopiedSecret(true)
      toast.success(t('common.copied'))
    } catch {
      toast.error(t('common.copyFailed'))
    }
  }

  const webhooks = webhooksQuery.data?.webhooks ?? []
  const outboxEvents: AdminOutboxEventDto[] = outboxQuery.data?.events ?? []
  const outboxCounts = outboxQuery.data?.counts

  return (
    <FadeIn className="flex flex-col gap-6">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t('admin.webhooks.title')}</h1>
          <p className="text-sm text-muted-foreground">{t('admin.webhooks.subtitle')}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              void webhooksQuery.refetch()
              void outboxQuery.refetch()
            }}
          >
            <RefreshCw className="mr-2 h-4 w-4" />
            {t('common.refresh')}
          </Button>
          <Button size="sm" onClick={openCreate}>
            <Plus className="mr-2 h-4 w-4" />
            {t('admin.webhooks.createButton')}
          </Button>
        </div>
      </div>

      {pageError && <ProblemAlert error={pageError} />}

      <Tabs defaultValue="endpoints" className="w-full">
        <TabsList>
          <TabsTrigger value="endpoints">{t('admin.webhooks.tabEndpoints')}</TabsTrigger>
          <TabsTrigger value="outbox">
            {t('admin.webhooks.tabOutbox')}
            {outboxCounts && outboxCounts.dead_letter > 0 && (
              <Badge variant="destructive" className="ml-2">
                {outboxCounts.dead_letter}
              </Badge>
            )}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="endpoints" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle>{t('admin.webhooks.endpointsCardTitle')}</CardTitle>
              <CardDescription>{t('admin.webhooks.endpointsCardSubtitle')}</CardDescription>
            </CardHeader>
            <CardContent>
              {webhooks.length === 0 ? (
                <EmptyState
                  icon={<Webhook className="h-6 w-6" />}
                  title={t('admin.webhooks.emptyTitle')}
                  description={t('admin.webhooks.emptyDescription')}
                  action={
                    <Button size="sm" onClick={openCreate}>
                      <Plus className="mr-2 h-4 w-4" />
                      {t('admin.webhooks.createButton')}
                    </Button>
                  }
                />
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('admin.webhooks.colUrl')}</TableHead>
                        <TableHead>{t('admin.webhooks.colEvents')}</TableHead>
                        <TableHead>{t('admin.webhooks.colStatus')}</TableHead>
                        <TableHead>{t('admin.webhooks.colUpdated')}</TableHead>
                        <TableHead className="text-right">{t('common.actions')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {webhooks.map((ep) => (
                        <TableRow key={ep.id}>
                          <TableCell className="font-mono text-xs break-all max-w-xs">
                            {ep.url}
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-wrap gap-1">
                              {ep.events.map((ev) => (
                                <Badge key={ev} variant="secondary" className="font-mono text-xs">
                                  {ev}
                                </Badge>
                              ))}
                            </div>
                          </TableCell>
                          <TableCell>
                            <Badge variant={ep.enabled ? 'default' : 'outline'}>
                              {ep.enabled ? t('common.enabled') : t('common.disabled')}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                            {formatDateTime(ep.updated_at, locale)}
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex justify-end gap-1">
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                title={t('admin.webhooks.testButton')}
                                aria-label={t('admin.webhooks.testButton')}
                                disabled={!ep.enabled || testMutation.isPending}
                                onClick={() => testMutation.mutate(ep.id)}
                              >
                                <Send className="h-4 w-4" aria-hidden="true" />
                              </Button>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                title={t('admin.webhooks.rotateSecretButton')}
                                aria-label={t('admin.webhooks.rotateSecretButton')}
                                onClick={() => setRotateTarget(ep)}
                              >
                                <KeyRound className="h-4 w-4" aria-hidden="true" />
                              </Button>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                title={t('common.edit')}
                                aria-label={t('common.edit')}
                                onClick={() => openEdit(ep)}
                              >
                                <Pencil className="h-4 w-4" aria-hidden="true" />
                              </Button>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                title={t('common.delete')}
                                aria-label={t('common.delete')}
                                onClick={() => setDeleteTarget(ep)}
                              >
                                <Trash2 className="h-4 w-4 text-destructive" aria-hidden="true" />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="outbox" className="mt-4 flex flex-col gap-4">
          {outboxCounts && (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <Card>
                <CardContent className="pt-4">
                  <p className="text-xs text-muted-foreground">{t('admin.webhooks.statusPending')}</p>
                  <p className="text-2xl font-semibold tabular-nums">{outboxCounts.pending}</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-4">
                  <p className="text-xs text-muted-foreground">{t('admin.webhooks.statusProcessing')}</p>
                  <p className="text-2xl font-semibold tabular-nums">{outboxCounts.processing}</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-4">
                  <p className="text-xs text-muted-foreground">{t('admin.webhooks.statusDelivered')}</p>
                  <p className="text-2xl font-semibold tabular-nums">{outboxCounts.delivered}</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-4">
                  <p className="text-xs text-muted-foreground">{t('admin.webhooks.statusDeadLetter')}</p>
                  <p className="text-2xl font-semibold tabular-nums text-destructive">
                    {outboxCounts.dead_letter}
                  </p>
                </CardContent>
              </Card>
            </div>
          )}

          <Card>
            <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle>{t('admin.webhooks.outboxCardTitle')}</CardTitle>
                <CardDescription>{t('admin.webhooks.outboxCardSubtitle')}</CardDescription>
              </div>
              <Select
                value={outboxStatusFilter}
                onValueChange={(val) => setOutboxStatusFilter(val ?? 'all')}
              >
                <SelectTrigger className="w-44">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t('admin.webhooks.filterAll')}</SelectItem>
                  <SelectItem value="pending">{t('admin.webhooks.statusPending')}</SelectItem>
                  <SelectItem value="processing">{t('admin.webhooks.statusProcessing')}</SelectItem>
                  <SelectItem value="delivered">{t('admin.webhooks.statusDelivered')}</SelectItem>
                  <SelectItem value="dead_letter">{t('admin.webhooks.statusDeadLetter')}</SelectItem>
                </SelectContent>
              </Select>
            </CardHeader>
            <CardContent>
              {outboxEvents.length === 0 ? (
                <p className="py-8 text-center text-sm text-muted-foreground">
                  {t('admin.webhooks.outboxEmpty')}
                </p>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('admin.webhooks.colTopic')}</TableHead>
                        <TableHead>{t('admin.webhooks.colStatus')}</TableHead>
                        <TableHead>{t('admin.webhooks.colAttempts')}</TableHead>
                        <TableHead>{t('admin.webhooks.colLastError')}</TableHead>
                        <TableHead>{t('admin.webhooks.colCreated')}</TableHead>
                        <TableHead className="text-right">{t('common.actions')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {outboxEvents.map((ev) => (
                        <TableRow key={ev.id}>
                          <TableCell className="font-mono text-xs">{ev.topic}</TableCell>
                          <TableCell>
                            <Badge variant={statusBadgeVariant(ev.status)}>{ev.status}</Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs tabular-nums">
                            {ev.attempts} / {ev.max_attempts}
                          </TableCell>
                          <TableCell className="max-w-xs truncate text-xs text-muted-foreground">
                            {ev.last_error ?? '—'}
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                            {formatDateTime(ev.created_at, locale)}
                          </TableCell>
                          <TableCell className="text-right">
                            {ev.status !== 'delivered' && (
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                disabled={retryOutboxMutation.isPending}
                                onClick={() => retryOutboxMutation.mutate(ev.id)}
                              >
                                <RotateCcw className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                                {t('admin.webhooks.retryButton')}
                              </Button>
                            )}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Create / Edit Webhook Dialog */}
      <Dialog open={formOpen} onOpenChange={setFormOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {editing ? t('admin.webhooks.editTitle') : t('admin.webhooks.createTitle')}
            </DialogTitle>
            <DialogDescription>{t('admin.webhooks.formDescription')}</DialogDescription>
          </DialogHeader>

          {formError && <ProblemAlert error={formError} />}

          <div className="flex flex-col gap-4 py-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="webhook_url">{t('admin.webhooks.colUrl')}</Label>
              <Input
                id="webhook_url"
                type="url"
                className="font-mono text-xs"
                placeholder="https://hooks.example.com/idwick"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
              />
            </div>

            <div className="flex flex-col gap-2">
              <Label>{t('admin.webhooks.colEvents')}</Label>
              <div className="grid grid-cols-2 gap-2">
                {supportedEvents.map((ev) => (
                  <label
                    key={ev}
                    className="flex cursor-pointer items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs font-mono hover:bg-muted/50"
                  >
                    <input
                      type="checkbox"
                      className="h-3.5 w-3.5 accent-primary"
                      checked={selectedEvents.includes(ev)}
                      onChange={() => toggleEvent(ev)}
                    />
                    <span>{ev}</span>
                  </label>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between rounded-md border p-3">
              <div>
                <Label htmlFor="webhook_enabled">{t('admin.webhooks.enabledLabel')}</Label>
                <p className="text-xs text-muted-foreground">{t('admin.webhooks.enabledHint')}</p>
              </div>
              <Switch
                id="webhook_enabled"
                checked={enabledInput}
                onCheckedChange={setEnabledInput}
              />
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setFormOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              disabled={
                !urlInput.trim() ||
                selectedEvents.length === 0 ||
                createMutation.isPending ||
                updateMutation.isPending
              }
              onClick={() => {
                if (editing) {
                  updateMutation.mutate(editing.id)
                } else {
                  createMutation.mutate()
                }
              }}
            >
              {t('common.save')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* One-time Signing Secret Reveal Dialog */}
      <Dialog
        open={revealedSecret !== null}
        onOpenChange={(open) => {
          if (!open) setRevealedSecret(null)
        }}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{t('admin.webhooks.secretDialogTitle')}</DialogTitle>
            <DialogDescription>{t('admin.webhooks.secretDialogDescription')}</DialogDescription>
          </DialogHeader>
          <div className="flex items-center gap-2 rounded-md border bg-muted/50 p-3">
            <code className="flex-1 break-all font-mono text-xs">{revealedSecret}</code>
            <Button
              type="button"
              variant="outline"
              size="icon"
              aria-label={copiedSecret ? t('common.copied') : t('common.copy')}
              title={copiedSecret ? t('common.copied') : t('common.copy')}
              onClick={() => void handleCopySecret()}
            >
              {copiedSecret ? (
                <Check className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Copy className="h-4 w-4" aria-hidden="true" />
              )}
            </Button>
          </div>
          <DialogFooter>
            <Button onClick={() => setRevealedSecret(null)}>{t('common.done')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={rotateTarget !== null}
        title={t('admin.webhooks.rotateConfirmTitle')}
        description={t('admin.webhooks.rotateConfirmDescription')}
        confirmLabel={t('admin.webhooks.rotateSecretButton')}
        cancelLabel={t('common.cancel')}
        isPending={rotateMutation.isPending}
        onOpenChange={(open) => {
          if (!open) setRotateTarget(null)
        }}
        onConfirm={() => {
          if (rotateTarget) rotateMutation.mutate(rotateTarget.id)
        }}
      />

      <ConfirmDialog
        open={deleteTarget !== null}
        title={t('admin.webhooks.deleteConfirmTitle')}
        description={t('admin.webhooks.deleteConfirmDescription')}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        variant="destructive"
        isPending={deleteMutation.isPending}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null)
        }}
        onConfirm={() => {
          if (deleteTarget) deleteMutation.mutate(deleteTarget.id)
        }}
      />
    </FadeIn>
  )
}
