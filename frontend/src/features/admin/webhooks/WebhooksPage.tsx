import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ChevronDown,
  KeyRound,
  MoreHorizontal,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  Send,
  ShieldCheck,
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
import { PageHeader } from '@/components/layout/PagePrimitives'
import { FadeIn } from '@/components/motion/MotionPrimitives'
import { ProblemAlert } from '@/components/ProblemAlert'
import { SecretRevealField } from '@/components/security/SecretRevealField'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { FieldHelp } from '@/components/ui/field-help'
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
import {
  WEBHOOK_EVENT_DESC_KEYS,
  groupWebhookEvents,
} from '@/features/admin/webhooks/webhook-utils'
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
  const groupedEvents = useMemo(() => groupWebhookEvents(supportedEvents), [supportedEvents])
  const [hmacHintOpen, setHmacHintOpen] = useState(false)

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

  const webhooks = webhooksQuery.data?.webhooks ?? []
  const outboxEvents: AdminOutboxEventDto[] = outboxQuery.data?.events ?? []
  const outboxCounts = outboxQuery.data?.counts

  return (
    <FadeIn className="flex flex-col gap-5 min-w-0">
      <PageHeader
        title={t('admin.webhooks.title')}
        subtitle={t('admin.webhooks.subtitle')}
        actions={
          <>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                void webhooksQuery.refetch()
                void outboxQuery.refetch()
              }}
              disabled={webhooksQuery.isFetching || outboxQuery.isFetching}
            >
              <RefreshCw
                className={`size-3.5 ${
                  webhooksQuery.isFetching || outboxQuery.isFetching ? 'animate-spin' : ''
                }`}
                aria-hidden="true"
              />
              {t('common.refresh')}
            </Button>
            <Button type="button" size="sm" onClick={openCreate}>
              <Plus className="size-4" aria-hidden="true" />
              {t('admin.webhooks.createButton')}
            </Button>
          </>
        }
      />

      {pageError && <ProblemAlert error={pageError} />}

      <Tabs defaultValue="endpoints" className="w-full">
        <TabsList>
          <TabsTrigger value="endpoints">{t('admin.webhooks.tabEndpoints')}</TabsTrigger>
          <TabsTrigger value="outbox">
            {t('admin.webhooks.tabOutbox')}
            {outboxCounts && outboxCounts.dead_letter > 0 && (
              <Badge variant="destructive" className="ms-2 tabular-nums">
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
                      <Plus className="me-2 h-4 w-4" />
                      {t('admin.webhooks.createButton')}
                    </Button>
                  }
                />
              ) : (
                <>
                  <div className="hidden md:block overflow-x-auto">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('admin.webhooks.colUrl')}</TableHead>
                          <TableHead>{t('admin.webhooks.colEvents')}</TableHead>
                          <TableHead>{t('admin.webhooks.colStatus')}</TableHead>
                          <TableHead>{t('admin.webhooks.colUpdated')}</TableHead>
                          <TableHead className="text-end">
                            <span className="sr-only">{t('common.actions')}</span>
                          </TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {webhooks.map((ep) => (
                          <TableRow key={ep.id}>
                            <TableCell
                              dir="ltr"
                              translate="no"
                              className="font-mono text-xs break-all max-w-xs"
                            >
                              {ep.url}
                            </TableCell>
                            <TableCell>
                              <div className="flex flex-wrap gap-1">
                                {ep.events.map((ev) => (
                                  <Badge
                                    key={ev}
                                    variant="secondary"
                                    dir="ltr"
                                    translate="no"
                                    className="font-mono text-xs"
                                  >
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
                            <TableCell className="text-xs text-muted-foreground whitespace-nowrap tabular-nums">
                              {formatDateTime(ep.updated_at, locale)}
                            </TableCell>
                            <TableCell className="text-end">
                              <div className="flex justify-end">
                                <DropdownMenu>
                                  <DropdownMenuTrigger
                                    render={
                                      <Button
                                        type="button"
                                        variant="ghost"
                                        size="icon-sm"
                                        aria-label={t('common.actions')}
                                      />
                                    }
                                  >
                                    <MoreHorizontal className="size-4" aria-hidden="true" />
                                  </DropdownMenuTrigger>
                                  <DropdownMenuContent align="end">
                                    <DropdownMenuItem
                                      disabled={!ep.enabled || testMutation.isPending}
                                      onClick={() => testMutation.mutate(ep.id)}
                                    >
                                      <Send className="size-4" aria-hidden="true" />
                                      {t('admin.webhooks.testButton')}
                                    </DropdownMenuItem>
                                    <DropdownMenuItem onClick={() => setRotateTarget(ep)}>
                                      <KeyRound className="size-4" aria-hidden="true" />
                                      {t('admin.webhooks.rotateSecretButton')}
                                    </DropdownMenuItem>
                                    <DropdownMenuItem onClick={() => openEdit(ep)}>
                                      <Pencil className="size-4" aria-hidden="true" />
                                      {t('common.edit')}
                                    </DropdownMenuItem>
                                    <DropdownMenuSeparator />
                                    <DropdownMenuItem
                                      variant="destructive"
                                      onClick={() => setDeleteTarget(ep)}
                                    >
                                      <Trash2 className="size-4" aria-hidden="true" />
                                      {t('common.delete')}
                                    </DropdownMenuItem>
                                  </DropdownMenuContent>
                                </DropdownMenu>
                              </div>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>

                  <div className="flex flex-col gap-3 md:hidden">
                    {webhooks.map((ep) => (
                      <div
                        key={ep.id}
                        className="flex flex-col gap-2.5 rounded-xl border bg-background/50 p-3.5 min-w-0"
                      >
                        <div className="flex items-start justify-between gap-2 min-w-0">
                          <code
                            dir="ltr"
                            translate="no"
                            className="font-mono text-xs break-all min-w-0 flex-1"
                          >
                            {ep.url}
                          </code>
                          <DropdownMenu>
                            <DropdownMenuTrigger
                              render={
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="icon-sm"
                                  aria-label={t('common.actions')}
                                  className="shrink-0"
                                />
                              }
                            >
                              <MoreHorizontal className="size-4" aria-hidden="true" />
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem
                                disabled={!ep.enabled || testMutation.isPending}
                                onClick={() => testMutation.mutate(ep.id)}
                              >
                                <Send className="size-4" aria-hidden="true" />
                                {t('admin.webhooks.testButton')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => setRotateTarget(ep)}>
                                <KeyRound className="size-4" aria-hidden="true" />
                                {t('admin.webhooks.rotateSecretButton')}
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => openEdit(ep)}>
                                <Pencil className="size-4" aria-hidden="true" />
                                {t('common.edit')}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem
                                variant="destructive"
                                onClick={() => setDeleteTarget(ep)}
                              >
                                <Trash2 className="size-4" aria-hidden="true" />
                                {t('common.delete')}
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </div>

                        <div className="flex flex-wrap gap-1">
                          {ep.events.map((ev) => (
                            <Badge
                              key={ev}
                              variant="secondary"
                              dir="ltr"
                              translate="no"
                              className="font-mono text-[10px]"
                            >
                              {ev}
                            </Badge>
                          ))}
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-border/60">
                          <Badge variant={ep.enabled ? 'default' : 'outline'} className="text-[11px]">
                            {ep.enabled ? t('common.enabled') : t('common.disabled')}
                          </Badge>
                          <span className="text-[11px] text-muted-foreground tabular-nums">
                            {formatDateTime(ep.updated_at, locale)}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </>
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
                  <div className="flex items-center gap-1.5">
                    <p className="text-xs text-muted-foreground">
                      {t('admin.webhooks.statusDeadLetter')}
                    </p>
                    <FieldHelp
                      label={t('admin.webhooks.deadLetterHelpLabel')}
                      content={t('admin.webhooks.deadLetterHelp')}
                    />
                  </div>
                  <p className="text-2xl font-semibold tabular-nums text-destructive">
                    {outboxCounts.dead_letter}
                  </p>
                </CardContent>
              </Card>
            </div>
          )}

          <Card>
            <CardHeader className="grid grid-cols-1 sm:flex sm:flex-wrap items-stretch sm:items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <CardTitle>{t('admin.webhooks.outboxCardTitle')}</CardTitle>
                  <FieldHelp
                    label={t('admin.webhooks.outboxHelpLabel')}
                    content={t('admin.webhooks.outboxHelp')}
                  />
                </div>
                <CardDescription>{t('admin.webhooks.outboxCardSubtitle')}</CardDescription>
              </div>
              <Select
                value={outboxStatusFilter}
                onValueChange={(val) => setOutboxStatusFilter(val ?? 'all')}
              >
                <SelectTrigger className="w-full sm:w-44" aria-label={t('admin.webhooks.colStatus')}>
                  <SelectValue>
                    {outboxStatusFilter === 'all'
                      ? t('admin.webhooks.filterAll')
                      : outboxStatusFilter === 'pending'
                        ? t('admin.webhooks.statusPending')
                        : outboxStatusFilter === 'processing'
                          ? t('admin.webhooks.statusProcessing')
                          : outboxStatusFilter === 'delivered'
                            ? t('admin.webhooks.statusDelivered')
                            : t('admin.webhooks.statusDeadLetter')}
                  </SelectValue>
                </SelectTrigger>
                <SelectContent align="end" alignItemWithTrigger={false}>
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
                        <TableHead className="text-end">{t('common.actions')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {outboxEvents.map((ev) => (
                        <TableRow key={ev.id}>
                          <TableCell dir="ltr" translate="no" className="font-mono text-xs">
                            {ev.topic}
                          </TableCell>
                          <TableCell>
                            <Badge variant={statusBadgeVariant(ev.status)}>{ev.status}</Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs tabular-nums">
                            {ev.attempts} / {ev.max_attempts}
                          </TableCell>
                          <TableCell className="max-w-xs truncate text-xs text-muted-foreground">
                            {ev.last_error ?? '—'}
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground whitespace-nowrap tabular-nums">
                            {formatDateTime(ev.created_at, locale)}
                          </TableCell>
                          <TableCell className="text-end">
                            {ev.status !== 'delivered' && (
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                disabled={retryOutboxMutation.isPending}
                                onClick={() => retryOutboxMutation.mutate(ev.id)}
                              >
                                <RotateCcw className="me-1.5 h-3.5 w-3.5" aria-hidden="true" />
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
        <DialogContent className="sm:max-w-lg max-h-[90dvh] overflow-y-auto overscroll-contain">
          <DialogHeader>
            <DialogTitle>
              {editing ? t('admin.webhooks.editTitle') : t('admin.webhooks.createTitle')}
            </DialogTitle>
            <DialogDescription>{t('admin.webhooks.formDescription')}</DialogDescription>
          </DialogHeader>

          {formError && <ProblemAlert error={formError} />}

          <div className="flex flex-col gap-4 py-2 min-w-0">
            <div className="flex flex-col gap-1.5 min-w-0">
              <Label htmlFor="webhook_url">{t('admin.webhooks.colUrl')}</Label>
              <Input
                id="webhook_url"
                type="url"
                dir="ltr"
                translate="no"
                className="font-mono text-xs"
                placeholder="https://hooks.example.com/idwick"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
              />
            </div>

            <div className="flex flex-col gap-3 min-w-0">
              <Label>{t('admin.webhooks.colEvents')}</Label>
              <div className="flex flex-col gap-3">
                {groupedEvents.map((group) => (
                  <div key={group.id} className="flex flex-col gap-1.5">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                      {t(group.labelKey)}
                    </p>
                    <div className="grid grid-cols-1 gap-1.5">
                      {group.events.map((ev) => {
                        const checked = selectedEvents.includes(ev)
                        const descKey = WEBHOOK_EVENT_DESC_KEYS[ev]
                        return (
                          <label
                            key={ev}
                            className="flex cursor-pointer items-start gap-2.5 rounded-md border px-3 py-2 text-xs transition-colors hover:bg-muted/50"
                          >
                            <Checkbox
                              checked={checked}
                              onCheckedChange={() => toggleEvent(ev)}
                              className="mt-0.5"
                            />
                            <div className="flex flex-col gap-0.5 min-w-0">
                              <span
                                dir="ltr"
                                translate="no"
                                className="font-mono text-xs font-medium text-foreground"
                              >
                                {ev}
                              </span>
                              {descKey ? (
                                <span className="text-[11px] text-muted-foreground leading-snug">
                                  {t(descKey)}
                                </span>
                              ) : null}
                            </div>
                          </label>
                        )
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-md border border-border/80 bg-muted/25">
              <button
                type="button"
                aria-expanded={hmacHintOpen}
                onClick={() => setHmacHintOpen((prev) => !prev)}
                className="flex w-full items-center justify-between gap-2 px-3 py-2 text-start text-xs font-medium text-foreground hover:bg-muted/40 transition-colors cursor-pointer"
              >
                <span className="inline-flex items-center gap-1.5">
                  <ShieldCheck className="size-3.5 text-primary shrink-0" aria-hidden="true" />
                  <span>{t('admin.webhooks.hmacHintTitle')}</span>
                </span>
                <ChevronDown
                  className={`size-3.5 text-muted-foreground transition-transform ${
                    hmacHintOpen ? 'rotate-180' : ''
                  }`}
                  aria-hidden="true"
                />
              </button>
              {hmacHintOpen ? (
                <div className="border-t border-border/60 px-3 py-2.5 text-xs text-muted-foreground space-y-1.5">
                  <p>{t('admin.webhooks.hmacHintBody')}</p>
                  <code
                    dir="ltr"
                    translate="no"
                    className="block rounded bg-muted px-2 py-1.5 font-mono text-[11px] text-foreground break-all"
                  >
                    X-Idwick-Signature: t=&lt;unix_ts&gt;,v1=HMAC_SHA256(secret, &quot;&lt;ts&gt;.&lt;raw_body&gt;&quot;)
                  </code>
                </div>
              ) : null}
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
        <DialogContent className="sm:max-w-lg max-h-[90dvh] overflow-y-auto overscroll-contain">
          <DialogHeader>
            <div className="flex items-center gap-1.5">
              <DialogTitle>{t('admin.webhooks.secretDialogTitle')}</DialogTitle>
              <FieldHelp
                label={t('admin.webhooks.hmacSecretHelpLabel')}
                content={t('admin.webhooks.hmacHintBody')}
              />
            </div>
            <DialogDescription>{t('admin.webhooks.secretDialogDescription')}</DialogDescription>
          </DialogHeader>
          {revealedSecret ? (
            <SecretRevealField
              value={revealedSecret}
              copyKey="webhook-signing-secret"
            />
          ) : null}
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
