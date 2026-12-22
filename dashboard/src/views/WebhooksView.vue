<script setup lang="ts">
import { Pencil, Plus, Search, Send, Trash2, Webhook as WebhookIcon } from "@lucide/vue";
import { computed, onMounted, ref, useId, watch } from "vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import HighlightText from "@/components/ui/HighlightText.vue";
import TablePagination from "@/components/ui/TablePagination.vue";
import UiButton from "@/components/ui/UiButton.vue";
import { useDialog } from "@/composables/useDialog";
import { useQuerySeed } from "@/composables/useQuerySeed";
import {
  createWebhook,
  deleteWebhook,
  listWebhookDeliveries,
  listWebhooks,
  patchWebhook,
  type Webhook,
  type WebhookDelivery,
  type WebhookKind,
} from "@/lib/api";
const loading = ref(true);
const error = ref("");

const webhooks = ref<Webhook[]>([]);
const webhookFilter = ref("");
// Seeded from `?q=` (the global search jump); the list is small enough that
// the filter runs client-side.
useQuerySeed(webhookFilter);
const filteredWebhooks = computed(() => {
  const needle = webhookFilter.value.trim().toLowerCase();
  if (!needle) return webhooks.value;
  return webhooks.value.filter((w) =>
    [w.url, w.kind].some((v) => v.toLowerCase().includes(needle)),
  );
});
const showCreate = ref(false);
const creating = ref(false);
const formUrl = ref("");
const formKind = ref<WebhookKind>("feishu");
const formSecret = ref("");
const formHealthAlerts = ref(false);
const formErr = ref("");

const deliveries = ref<WebhookDelivery[]>([]);
const deliveriesFor = ref<Webhook | null>(null);
const deliveriesLoading = ref(false);
const deliveriesError = ref("");
/** Total rows the webhook has; drives the page count. */
const deliveriesTotal = ref(0);
/** 1-based page, `v-model` for the shared pager. */
const deliveriesPageNo = ref(1);
const deliveriesPageSize = ref(20);
/** Which failed row's explanation is expanded, by delivery id. */
const expandedFailure = ref<string | null>(null);
const deletingId = ref<string | null>(null);

/*
 * Edit state: which webhook the dialog is open for, plus the draft fields.
 * The secret field starts empty every time — the API answers `secret_set`
 * instead of echoing the secret, so an empty field means "leave it alone"
 * and the checkbox below it is what removes one.
 */
const editing = ref<Webhook | null>(null);
const editSaving = ref(false);
const editUrl = ref("");
const editKind = ref<WebhookKind>("generic");
const editSecret = ref("");
const editClearSecret = ref(false);
const editEnabled = ref(true);
const editHealthAlerts = ref(false);
const editEvents = ref("");
const editErr = ref("");

/*
 * The two dialogs share the dashboard dialog behaviour: scroll lock, focus
 * in/out, Tab containment. Escape mirrors each backdrop's guard, so an
 * in-flight save cannot be dismissed mid-request.
 */
const webhookPanel = ref<HTMLElement | null>(null);
const editPanel = ref<HTMLElement | null>(null);
const deliveriesPanel = ref<HTMLElement | null>(null);
const a11yWebhook = useDialog(webhookPanel, showCreate);
const a11yEdit = useDialog(editPanel, computed(() => editing.value !== null));
const a11yDeliveries = useDialog(deliveriesPanel, computed(() => deliveriesFor.value !== null));
const iv = useId();

async function refresh() {
  webhooks.value = await listWebhooks();
}

onMounted(async () => {
  try {
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Failed to load webhooks";
  } finally {
    loading.value = false;
  }
});

function openCreate() {
  formUrl.value = "";
  formKind.value = "feishu";
  formSecret.value = "";
  formHealthAlerts.value = false;
  formErr.value = "";
  showCreate.value = true;
}

async function onCreate() {
  formErr.value = "";
  if (!/^https?:\/\//.test(formUrl.value.trim())) {
    formErr.value = "URL must start with http:// or https://";
    return;
  }
  creating.value = true;
  try {
    await createWebhook({
      url: formUrl.value.trim(),
      kind: formKind.value,
      secret: formSecret.value.trim() || undefined,
      health_alerts: formHealthAlerts.value,
    });
    showCreate.value = false;
    await refresh();
  } catch (e) {
    formErr.value = e instanceof Error ? e.message : "Create failed";
  } finally {
    creating.value = false;
  }
}

function openEdit(w: Webhook) {
  editing.value = w;
  editUrl.value = w.url;
  editKind.value = w.kind;
  editSecret.value = "";
  editClearSecret.value = false;
  editEnabled.value = w.enabled;
  editHealthAlerts.value = w.health_alerts;
  editEvents.value = w.events.join("\n");
  editErr.value = "";
}

async function onEditSave() {
  if (!editing.value) return;
  editErr.value = "";
  if (!/^https?:\/\//.test(editUrl.value.trim())) {
    editErr.value = "URL must start with http:// or https://";
    return;
  }
  const events = editEvents.value
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
  editSaving.value = true;
  try {
    const patch: Parameters<typeof patchWebhook>[1] = {
      url: editUrl.value.trim(),
      kind: editKind.value,
      enabled: editEnabled.value,
      events,
      health_alerts: editHealthAlerts.value,
    };
    if (editClearSecret.value) {
      patch.clear_secret = true;
    } else if (editSecret.value.trim()) {
      patch.secret = editSecret.value.trim();
    }
    await patchWebhook(editing.value.id, patch);
    editing.value = null;
    await refresh();
  } catch (e) {
    editErr.value = e instanceof Error ? e.message : "Save failed";
  } finally {
    editSaving.value = false;
  }
}

async function onDelete(id: string) {
  deletingId.value = id;
  try {
    await deleteWebhook(id);
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Delete failed";
  } finally {
    deletingId.value = null;
  }
}

async function viewDeliveries(w: Webhook) {
  deliveriesFor.value = w;
  deliveriesPageNo.value = 1;
  deliveriesTotal.value = 0;
  expandedFailure.value = null;
  await loadDeliveries();
}

/**
 * Fetches the page the shared pager is on.
 *
 * The page number and width are sent as `offset` / `limit`; the response's
 * `offset` is not written back into the pager — the server clamps a stale
 * offset to the last page, and the two only disagree after the retention sweep
 * shrank the table, where trusting the echoed offset would move the highlighted
 * page button under the reader.
 */
async function loadDeliveries() {
  if (!deliveriesFor.value) return;
  deliveriesError.value = "";
  deliveriesLoading.value = true;
  try {
    const page = await listWebhookDeliveries(
      deliveriesFor.value.id,
      deliveriesPageSize.value,
      (deliveriesPageNo.value - 1) * deliveriesPageSize.value,
    );
    // `?? []` / `?? 0` are not defensive noise: a server older than this page
    // answers a bare array (`items` undefined), and reading `.length` off that
    // throws inside the render, blanking the whole dialog instead of showing
    // an error. A stale binary during an upgrade is the ordinary way to meet
    // that shape.
    deliveries.value = page.items ?? [];
    deliveriesTotal.value = page.total ?? 0;
  } catch (e) {
    deliveriesError.value = e instanceof Error ? e.message : "Failed to load deliveries";
    deliveries.value = [];
    deliveriesTotal.value = 0;
  } finally {
    deliveriesLoading.value = false;
  }
}

const deliveriesPageCount = computed(() =>
  Math.max(1, Math.ceil(deliveriesTotal.value / deliveriesPageSize.value) || 1),
);
const deliveriesRange = computed(() => {
  const total = deliveriesTotal.value;
  if (total === 0) return "0 of 0";
  const from = (deliveriesPageNo.value - 1) * deliveriesPageSize.value + 1;
  const to = Math.min(deliveriesPageNo.value * deliveriesPageSize.value, total);
  return `${from}–${to} of ${total}`;
});

watch([deliveriesPageNo, deliveriesPageSize], () => {
  void loadDeliveries();
});

function closeDeliveries() {
  deliveriesFor.value = null;
  expandedFailure.value = null;
  deliveries.value = [];
  deliveriesTotal.value = 0;
  deliveriesPageNo.value = 1;
}

/** A row is expandable when the failure has an explanation to show. */
function failureDetail(d: WebhookDelivery): string | null {
  if (d.success) return null;
  const parts = [d.error, d.response_body].filter((v): v is string => Boolean(v && v.trim()));
  return parts.length ? parts.join("\n\n") : null;
}

function kindLabel(k: WebhookKind) {
  return k === "feishu" ? "Feishu" : "Generic";
}

function eventsLabel(w: Webhook) {
  return w.events.length === 0 ? "All events" : `${w.events.length} subscribed`;
}
</script>

<template>
  <div class="space-y-6">
    <PageHeader
      description="Push every audit event to an external endpoint. Admin only."
    />

    <p v-if="error" class="field-error">{{ error }}</p>
    <div v-if="loading" class="py-12 text-center text-sm text-muted-foreground">Loading…</div>

    <template v-else>
      <!-- Webhooks -->
      <section class="surface-card p-6">
        <div class="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 class="flex items-center gap-2 text-sm font-semibold tracking-tight">
              <WebhookIcon class="h-4 w-4 text-muted-foreground" />
              Webhooks
            </h2>
            <p class="mt-1 text-xs text-muted-foreground">
              Push audit events to an external endpoint. Choose Feishu for a custom-bot
              target with card rendering + signature verification.
            </p>
          </div>
          <div class="flex shrink-0 items-center gap-2">
            <label class="relative block w-full max-w-xs">
              <Search class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <input
                v-model="webhookFilter"
                type="search"
                placeholder="Search URL, kind…"
                class="field-input h-8 w-full pl-9 text-xs"
              />
            </label>
            <UiButton size="sm" @click="openCreate">
              <Plus class="h-3.5 w-3.5" />
              New webhook
            </UiButton>
          </div>
        </div>

        <div
          v-if="filteredWebhooks.length === 0"
          class="py-8 text-center text-sm text-muted-foreground"
        >
          <template v-if="webhookFilter.trim()">
            No webhooks match “{{ webhookFilter.trim() }}”
          </template>
          <template v-else>No webhooks yet.</template>
        </div>

        <ul v-else class="divide-y divide-border/40">
          <li
            v-for="w in filteredWebhooks"
            :key="w.id"
            class="flex items-center justify-between gap-3 py-3"
          >
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <span
                  class="chip"
                  :class="w.kind === 'feishu' ? 'chip-info' : 'bg-muted/40 text-muted-foreground'"
                >
                  {{ kindLabel(w.kind) }}
                </span>
                <span
                  v-if="!w.enabled"
                  class="chip chip-danger"
                >
                  Disabled
                </span>
                <span class="type-meta text-[11px]">{{ eventsLabel(w) }}</span>
              </div>
              <p class="mt-1 truncate font-mono text-xs">
                <HighlightText :text="w.url" :query="webhookFilter" />
              </p>
              <p class="type-meta mt-0.5 text-[11px]">
                Secret: {{ w.secret_set ? "Configured" : "None" }}
              </p>
            </div>
            <div class="flex shrink-0 items-center gap-2">
              <UiButton variant="ghost" size="sm" @click="viewDeliveries(w)">
                <Send class="h-3.5 w-3.5" />
                Deliveries
              </UiButton>
              <UiButton
                variant="ghost"
                size="icon"
                aria-label="Edit webhook"
                @click="openEdit(w)"
              >
                <Pencil class="h-4 w-4" />
              </UiButton>
              <UiButton
                variant="ghost"
                size="icon"
                :disabled="deletingId === w.id"
                @click="onDelete(w.id)"
              >
                <Trash2 class="h-4 w-4 text-destructive" />
              </UiButton>
            </div>
          </li>
        </ul>

        <!-- Deliveries dialog: the whole history in a proper table with paging,
             rather than an inset panel squeezed into the card. -->
        <Teleport to="body">
          <div
            v-if="deliveriesFor"
            class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4 sm:items-center"
          >
            <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="closeDeliveries" />
            <div
              ref="deliveriesPanel"
              role="dialog"
              aria-modal="true"
              aria-label="Webhook delivery history"
              tabindex="-1"
              class="relative z-10 my-auto w-full max-w-3xl max-h-[calc(100dvh-2rem)] overflow-y-auto overscroll-contain surface-card focus:outline-none"
              @keydown="a11yDeliveries.onKeydown"
              @keydown.esc="closeDeliveries"
            >
              <div class="flex items-start justify-between gap-3 p-6 pb-4">
                <div class="min-w-0">
                  <h2 class="text-base font-semibold">Delivery history</h2>
                  <p class="mt-1 truncate font-mono text-[11px] text-muted-foreground">
                    {{ deliveriesFor.url }}
                  </p>
                </div>
                <UiButton variant="ghost" size="sm" @click="closeDeliveries">Close</UiButton>
              </div>

              <p v-if="deliveriesError" class="field-error px-6 pb-2 text-[11px]">
                {{ deliveriesError }}
              </p>

              <div v-if="deliveriesLoading" class="px-6 py-12 text-center text-xs text-muted-foreground">
                Loading…
              </div>
              <div
                v-else-if="deliveries.length === 0"
                class="px-6 py-12 text-center text-sm text-muted-foreground"
              >
                No deliveries yet.
              </div>
              <template v-else>
                <table class="data-table">
                  <thead class="text-left text-muted-foreground">
                    <tr>
                      <th class="px-6">Time</th>
                      <th>Action</th>
                      <th>Attempt</th>
                      <th>Status</th>
                      <th class="text-right">Duration</th>
                      <th class="w-6" />
                    </tr>
                  </thead>
                  <tbody>
                    <template v-for="d in deliveries" :key="d.id">
                      <tr
                        class="hover:bg-muted/40"
                        :class="failureDetail(d) ? 'clickable' : ''"
                        @click="failureDetail(d) && (expandedFailure = expandedFailure === d.id ? null : d.id)"
                      >
                        <td class="whitespace-nowrap px-6 tabular-nums text-muted-foreground">
                          {{ new Date(d.created_at).toLocaleString() }}
                        </td>
                        <td class="px-2">
                          <!-- Health alerts have no audit event; the row names
                               the alert instead of an action/actor pair. -->
                          <template v-if="d.event_id === null">
                            <span class="font-mono text-foreground">health alert</span>
                          </template>
                          <template v-else>
                            <span class="font-mono text-foreground">{{ d.action ?? "—" }}</span>
                            <span v-if="d.actor_email" class="ml-1.5 text-muted-foreground">
                              · {{ d.actor_email }}
                            </span>
                          </template>
                        </td>
                        <td class="px-2 tabular-nums text-muted-foreground">{{ d.attempt }}</td>
                        <td class="px-2">
                          <span
                            class="chip"
                            :class="d.success ? 'chip-success' : 'chip-danger'"
                          >
                            {{ d.status_code ?? (d.error ? "err" : "—") }}
                            {{ d.success ? "ok" : "failed" }}
                          </span>
                        </td>
                        <td class="px-2 text-right tabular-nums text-muted-foreground">
                          {{ d.duration_ms == null ? "—" : `${d.duration_ms} ms` }}
                        </td>
                        <td class="px-2 text-center text-muted-foreground">
                          {{ failureDetail(d) ? (expandedFailure === d.id ? "▾" : "▸") : "" }}
                        </td>
                      </tr>
                      <tr v-if="failureDetail(d) && expandedFailure === d.id">
                        <td colspan="6" class="px-6">
                          <!-- The receiver's own explanation: transport errors and the
                               (truncated) non-2xx body, kept apart so neither is
                               mistaken for the other. -->
                          <pre class="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-xl bg-muted/40 px-3 py-2 font-mono text-[11px] leading-4 text-muted-foreground">{{ failureDetail(d) }}</pre>
                          <p
                            v-if="d.event_id !== null"
                            class="mt-1 font-mono text-[11px] text-muted-foreground/70"
                          >
                            event {{ d.event_id }}
                          </p>
                        </td>
                      </tr>
                    </template>
                  </tbody>
                </table>

                <!-- Paging: the shared pager, same as every other list page. -->
                <TablePagination
                  v-model:page="deliveriesPageNo"
                  v-model:page-size="deliveriesPageSize"
                  :total="deliveriesTotal"
                  :page-count="deliveriesPageCount"
                  :range-label="deliveriesRange"
                />
              </template>
            </div>
          </div>
        </Teleport>
      </section>

    </template>

    <!-- Create webhook modal -->
    <Teleport to="body">
      <div
        v-if="showCreate"
        class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4 sm:items-center"
      >
        <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="!creating && (showCreate = false)" />
        <div
          ref="webhookPanel"
          role="dialog"
          aria-modal="true"
          aria-label="New webhook"
          tabindex="-1"
          class="relative z-10 my-auto w-full max-w-md max-h-[calc(100dvh-2rem)] overflow-y-auto overscroll-contain surface-card p-6 focus:outline-none"
          @keydown="a11yWebhook.onKeydown"
          @keydown.esc="!creating && (showCreate = false)"
        >
          <h2 class="mb-4 text-base font-semibold">New webhook</h2>
          <form class="space-y-3.5" @submit.prevent="onCreate">
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-kind`">Type</label>
              <select :id="`${iv}-kind`" v-model="formKind" class="field-input">
                <option value="feishu">Feishu custom bot</option>
                <option value="generic">Generic (raw JSON + HMAC header)</option>
              </select>
            </div>
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-url`">Webhook URL</label>
              <input :id="`${iv}-url`" v-model="formUrl" class="field-input" placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/…" required />
              <p v-if="formKind === 'feishu'" class="type-meta mt-1 text-[11px]">
                Paste the full Feishu custom-bot webhook URL.
              </p>
            </div>
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-secret`">Signature secret (optional)</label>
              <input :id="`${iv}-secret`" v-model="formSecret" class="field-input" placeholder="Only needed if the Feishu bot has signature verification enabled" />
              <p class="type-meta mt-1 text-[11px]">
                For Feishu, only needed if the bot has signature verification enabled.
              </p>
            </div>
            <div>
              <label class="flex items-center gap-2 text-xs text-muted-foreground" :for="`${iv}-health`">
                <input :id="`${iv}-health`" v-model="formHealthAlerts" type="checkbox" />
                Health alerts — sync stale / conflicts / outbox backlog (Alertmanager format)
              </label>
            </div>
            <p v-if="formErr" class="field-error">{{ formErr }}</p>
            <div class="flex justify-end gap-2 pt-1">
              <UiButton type="button" variant="ghost" size="sm" :disabled="creating" @click="showCreate = false">
                Cancel
              </UiButton>
              <UiButton type="submit" size="sm" :disabled="creating">
                {{ creating ? "Creating…" : "Create" }}
              </UiButton>
            </div>
          </form>
        </div>
      </div>
    </Teleport>

    <!-- Edit webhook modal -->
    <Teleport to="body">
      <div
        v-if="editing"
        class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4 sm:items-center"
      >
        <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="!editSaving && (editing = null)" />
        <div
          ref="editPanel"
          role="dialog"
          aria-modal="true"
          aria-label="Edit webhook"
          tabindex="-1"
          class="relative z-10 my-auto w-full max-w-md max-h-[calc(100dvh-2rem)] overflow-y-auto overscroll-contain surface-card p-6 focus:outline-none"
          @keydown="a11yEdit.onKeydown"
          @keydown.esc="!editSaving && (editing = null)"
        >
          <h2 class="mb-4 text-base font-semibold">Edit webhook</h2>
          <form class="space-y-3.5" @submit.prevent="onEditSave">
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-e-kind`">Type</label>
              <select :id="`${iv}-e-kind`" v-model="editKind" class="field-input">
                <option value="feishu">Feishu custom bot</option>
                <option value="generic">Generic (raw JSON + HMAC header)</option>
              </select>
            </div>
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-e-url`">Webhook URL</label>
              <input :id="`${iv}-e-url`" v-model="editUrl" class="field-input" required />
            </div>
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-e-secret`">
                Signature secret ({{ editing.secret_set ? "configured" : "none" }})
              </label>
              <input
                :id="`${iv}-e-secret`"
                v-model="editSecret"
                class="field-input"
                :placeholder="editing.secret_set ? 'Leave empty to keep the saved secret' : 'Add one to sign deliveries'"
                :disabled="editClearSecret"
              />
              <label class="mt-2 flex items-center gap-2 text-xs text-muted-foreground" :for="`${iv}-e-clear`">
                <input :id="`${iv}-e-clear`" v-model="editClearSecret" type="checkbox" />
                Remove the secret (deliveries go unsigned)
              </label>
            </div>
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-e-enabled`">Delivery</label>
              <label class="flex items-center gap-2 text-xs text-muted-foreground" :for="`${iv}-e-enabled`">
                <input :id="`${iv}-e-enabled`" v-model="editEnabled" type="checkbox" />
                Enabled — push audit events to this endpoint
              </label>
              <label
                class="mt-2 flex items-center gap-2 text-xs text-muted-foreground"
                :for="`${iv}-e-health`"
              >
                <input :id="`${iv}-e-health`" v-model="editHealthAlerts" type="checkbox" />
                Health alerts — sync stale / conflicts / outbox backlog (Alertmanager format)
              </label>
            </div>
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-e-events`">Subscribed events</label>
              <textarea
                :id="`${iv}-e-events`"
                v-model="editEvents"
                class="field-input min-h-20 font-mono text-xs"
                placeholder="auth.login&#10;user.disable"
              ></textarea>
              <p class="type-meta mt-1 text-[11px]">
                One audit action per line, e.g. <code>auth.login_failed</code>. Empty subscribes
                to every event.
              </p>
            </div>
            <p v-if="editErr" class="field-error">{{ editErr }}</p>
            <div class="flex justify-end gap-2 pt-1">
              <UiButton type="button" variant="ghost" size="sm" :disabled="editSaving" @click="editing = null">
                Cancel
              </UiButton>
              <UiButton type="submit" size="sm" :disabled="editSaving">
                {{ editSaving ? "Saving…" : "Save" }}
              </UiButton>
            </div>
          </form>
        </div>
      </div>
    </Teleport>

  </div>
</template>
