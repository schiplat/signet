<script setup lang="ts">
import { Check, Copy, Fingerprint, Globe, KeyRound, Plus, RefreshCw, Send, Trash2, Webhook as WebhookIcon, X } from "@lucide/vue";
import { onMounted, ref, useId } from "vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import UiButton from "@/components/ui/UiButton.vue";
import { useDialog } from "@/composables/useDialog";
import {
  createWebhook,
  deleteWebhook,
  fetchIntegrations,
  generateScimToken,
  listWebhookDeliveries,
  listWebhooks,
  revokeScimToken,
  type Integrations,
  type Webhook,
  type WebhookDelivery,
  type WebhookKind,
} from "@/lib/api";

const loading = ref(true);
const error = ref("");

const webhooks = ref<Webhook[]>([]);
const showCreate = ref(false);
const creating = ref(false);
const formUrl = ref("");
const formKind = ref<WebhookKind>("feishu");
const formSecret = ref("");
const formErr = ref("");

const deliveries = ref<WebhookDelivery[]>([]);
const deliveriesFor = ref<Webhook | null>(null);
const deliveriesLoading = ref(false);
const deletingId = ref<string | null>(null);

const integrations = ref<Integrations | null>(null);

const scimWorking = ref(false);
const scimErr = ref("");
const scimToken = ref("");
const showScimToken = ref(false);
const copied = ref(false);

/*
 * The two dialogs share the dashboard dialog behaviour: scroll lock, focus
 * in/out, Tab containment. Escape mirrors each backdrop's guard, so an
 * in-flight save cannot be dismissed mid-request.
 */
const webhookPanel = ref<HTMLElement | null>(null);
const scimPanel = ref<HTMLElement | null>(null);
const a11yWebhook = useDialog(webhookPanel, showCreate);
const a11yScim = useDialog(scimPanel, showScimToken);
const iv = useId();

async function refresh() {
  const [w, it] = await Promise.all([listWebhooks(), fetchIntegrations()]);
  webhooks.value = w;
  integrations.value = it;
}

onMounted(async () => {
  try {
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Failed to load integrations";
  } finally {
    loading.value = false;
  }
});

function openCreate() {
  formUrl.value = "";
  formKind.value = "feishu";
  formSecret.value = "";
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
    });
    showCreate.value = false;
    await refresh();
  } catch (e) {
    formErr.value = e instanceof Error ? e.message : "Create failed";
  } finally {
    creating.value = false;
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
  deliveries.value = [];
  deliveriesLoading.value = true;
  try {
    deliveries.value = await listWebhookDeliveries(w.id);
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Failed to load deliveries";
  } finally {
    deliveriesLoading.value = false;
  }
}

function kindLabel(k: WebhookKind) {
  return k === "feishu" ? "Feishu" : "Generic";
}

async function onGenerateScimToken() {
  scimErr.value = "";
  scimWorking.value = true;
  try {
    const { token } = await generateScimToken();
    scimToken.value = token;
    showScimToken.value = true;
    await refresh();
  } catch (e) {
    scimErr.value = e instanceof Error ? e.message : "Failed to generate token";
  } finally {
    scimWorking.value = false;
  }
}

async function onRevokeScimToken() {
  scimErr.value = "";
  scimWorking.value = true;
  try {
    await revokeScimToken();
    await refresh();
  } catch (e) {
    scimErr.value = e instanceof Error ? e.message : "Failed to revoke token";
  } finally {
    scimWorking.value = false;
  }
}

async function copyToken() {
  const text = scimToken.value;
  if (!text) return;
  const ok = await copyText(text);
  copied.value = ok;
  if (!ok) {
    scimErr.value = "Copy failed — select the token and copy it manually.";
  }
  window.setTimeout(() => {
    copied.value = false;
  }, 2000);
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to legacy path */
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}
</script>

<template>
  <div class="space-y-6">
    <PageHeader
      title="Integrations"
      description="Outbound webhooks and directory sync. Admin only."
    />

    <p v-if="error" class="field-error">{{ error }}</p>
    <div v-if="loading" class="py-12 text-center text-sm text-muted-foreground">Loading…</div>

    <template v-else>
      <!-- Webhooks -->
      <section class="surface-card p-6">
        <div class="mb-4 flex items-center justify-between gap-3">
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
          <UiButton size="sm" @click="openCreate">
            <Plus class="h-3.5 w-3.5" />
            New webhook
          </UiButton>
        </div>

        <div v-if="webhooks.length === 0" class="py-8 text-center text-sm text-muted-foreground">
          No webhooks yet.
        </div>

        <ul v-else class="divide-y divide-border/40">
          <li
            v-for="w in webhooks"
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
              </div>
              <p class="mt-1 truncate font-mono text-xs">{{ w.url }}</p>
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
                :disabled="deletingId === w.id"
                @click="onDelete(w.id)"
              >
                <Trash2 class="h-4 w-4 text-destructive" />
              </UiButton>
            </div>
          </li>
        </ul>

        <!-- Deliveries panel -->
        <div
          v-if="deliveriesFor"
          class="mt-4 surface-inset p-4"
        >
          <div class="mb-2 flex items-center justify-between">
            <p class="text-xs font-medium">Recent deliveries · {{ deliveriesFor.url }}</p>
            <UiButton variant="ghost" size="sm" @click="deliveriesFor = null">Close</UiButton>
          </div>
          <div v-if="deliveriesLoading" class="py-4 text-center text-xs text-muted-foreground">
            Loading…
          </div>
          <ul v-else-if="deliveries.length" class="space-y-1.5">
            <li
              v-for="d in deliveries"
              :key="d.id"
              class="flex items-center justify-between gap-3 text-xs"
            >
              <span class="font-mono text-muted-foreground">{{ d.event_id }}</span>
              <span
                class="chip"
                :class="d.success ? 'chip-success' : 'chip-danger'"
              >
                {{ d.status_code ?? "—" }} {{ d.success ? "ok" : "failed" }}
              </span>
              <span class="type-meta">{{ new Date(d.created_at).toLocaleString() }}</span>
            </li>
          </ul>
          <p v-else class="py-4 text-center text-xs text-muted-foreground">No deliveries yet.</p>
        </div>
      </section>

      <!-- SCIM -->
      <section class="surface-card p-6">
        <div class="mb-3 flex items-center justify-between gap-3">
          <div>
            <h2 class="flex items-center gap-2 text-sm font-semibold tracking-tight">
              <Globe class="h-4 w-4 text-muted-foreground" />
              SCIM v2 (directory sync)
            </h2>
            <p class="mt-1 text-xs text-muted-foreground">
              Provisioning API consumed by Okta / Entra ID / HR systems. The bearer token is
              stored hashed and shown only once when generated.
            </p>
          </div>
        </div>
        <dl class="space-y-2 text-sm">
          <div class="flex items-center gap-2">
            <dt class="w-32 shrink-0 text-xs text-muted-foreground">Status</dt>
            <dd>
              <span
                class="chip"
                :class="
                  integrations?.scim.enabled
                    ? 'chip-success'
                    : 'chip-danger'
                "
              >
                {{ integrations?.scim.enabled ? "Enabled" : "Not configured" }}
              </span>
            </dd>
          </div>
          <div class="flex items-center gap-2">
            <dt class="w-32 shrink-0 text-xs text-muted-foreground">Endpoint</dt>
            <dd class="font-mono text-xs">{{ integrations?.scim.base_url }}</dd>
          </div>
          <div class="flex items-center gap-2">
            <dt class="w-32 shrink-0 text-xs text-muted-foreground">Bearer token</dt>
            <dd class="text-xs">{{ integrations?.scim.token_configured ? "Configured" : "Missing" }}</dd>
          </div>
        </dl>

        <div class="mt-4 flex items-center gap-2">
          <UiButton
            size="sm"
            :disabled="scimWorking"
            @click="onGenerateScimToken"
          >
            <KeyRound v-if="!integrations?.scim.enabled" class="h-3.5 w-3.5" />
            <RefreshCw v-else class="h-3.5 w-3.5" />
            {{ integrations?.scim.enabled ? "Rotate token" : "Generate token" }}
          </UiButton>
          <UiButton
            v-if="integrations?.scim.enabled"
            variant="ghost"
            size="sm"
            :disabled="scimWorking"
            @click="onRevokeScimToken"
          >
            <Trash2 class="h-3.5 w-3.5 text-destructive" />
            Revoke
          </UiButton>
        </div>
        <p v-if="scimErr" class="field-error mt-2">{{ scimErr }}</p>
      </section>

      <!-- WebAuthn -->
      <section class="surface-card p-6">
        <div class="mb-3">
          <h2 class="flex items-center gap-2 text-sm font-semibold tracking-tight">
            <Fingerprint class="h-4 w-4 text-muted-foreground" />
            WebAuthn / Passkeys
          </h2>
          <p class="mt-1 text-xs text-muted-foreground">
            Relying-party identity used during passkey ceremonies. Set
            <code class="rounded-lg bg-muted/40 px-1">SIGNET_WEBAUTHN_RP_ID</code> /
            <code class="rounded-lg bg-muted/40 px-1">SIGNET_WEBAUTHN_RP_ORIGIN</code> for production.
          </p>
        </div>
        <dl class="space-y-2 text-sm">
          <div class="flex items-center gap-2">
            <dt class="w-32 shrink-0 text-xs text-muted-foreground">RP ID</dt>
            <dd class="font-mono text-xs">{{ integrations?.webauthn.rp_id }}</dd>
          </div>
          <div class="flex items-center gap-2">
            <dt class="w-32 shrink-0 text-xs text-muted-foreground">RP origin</dt>
            <dd class="font-mono text-xs">{{ integrations?.webauthn.rp_origin }}</dd>
          </div>
        </dl>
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

    <!-- SCIM token reveal modal -->
    <Teleport to="body">
      <div
        v-if="showScimToken"
        class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4 sm:items-center"
      >
        <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="showScimToken = false" />
        <div
          ref="scimPanel"
          role="dialog"
          aria-modal="true"
          aria-label="SCIM bearer token"
          tabindex="-1"
          class="relative z-10 my-auto w-full max-w-md max-h-[calc(100dvh-2rem)] overflow-y-auto overscroll-contain surface-card p-6 focus:outline-none"
          @keydown="a11yScim.onKeydown"
          @keydown.esc="showScimToken = false"
        >
          <div class="mb-3 flex items-center justify-between">
            <h2 class="text-base font-semibold">SCIM bearer token</h2>
            <button
              class="rounded-xl p-1.5 text-muted-foreground transition-colors hover:bg-muted/40 hover:text-foreground"
              aria-label="Close"
              @click="showScimToken = false"
            >
              <X class="h-4 w-4" />
            </button>
          </div>
          <p class="type-meta mb-3 text-xs">
            Copy it now — it is shown only once and cannot be retrieved again.
          </p>
          <div class="mb-4 flex items-center gap-2">
            <code class="flex-1 break-all surface-inset px-3 py-2 font-mono text-xs">{{ scimToken }}</code>
            <UiButton size="sm" variant="outline" :class="copied ? 'text-emerald-600' : ''" @click="copyToken">
              <Check v-if="copied" class="h-3.5 w-3.5" />
              <Copy v-else class="h-3.5 w-3.5" />
              {{ copied ? "Copied" : "Copy" }}
            </UiButton>
          </div>
          <div class="flex justify-end">
            <UiButton size="sm" @click="showScimToken = false">Done</UiButton>
          </div>
        </div>
      </div>
    </Teleport>

  </div>
</template>
