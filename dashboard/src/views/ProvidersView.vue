<script setup lang="ts">
import { Check, Copy, Link2, Plus, Trash2 } from "@lucide/vue";
import { onMounted, ref, useId } from "vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import { splitList } from "@/lib/directoryMapping";
import SsoProviderIcon from "@/components/ui/SsoProviderIcon.vue";
import UiButton from "@/components/ui/UiButton.vue";
import { useDialog } from "@/composables/useDialog";
import {
  createSsoProvider,
  deleteSsoProvider,
  fetchSsoCallbackUrl,
  fetchSsoProviders,
  setSsoProviderEnabled,
  updateSsoProvider,
  type SsoProvider,
  type SsoProviderType,
} from "@/lib/api";
import { confirm } from "@/lib/confirm";

/**
 * Upstream identity providers: the IdPs people sign in with (GitHub, Google,
 * Feishu, WeChat Open Platform, any OIDC issuer). Moved out of Integrations
 * into Identity, next to the other sign-in participants.
 */

const loading = ref(true);
const error = ref("");

// --- SSO providers ---
const ssoProviders = ref<SsoProvider[]>([]);
const ssoCallbackUrl = ref("");
const ssoShowModal = ref(false);
const ssoSaving = ref(false);
const ssoErr = ref("");
const ssoEditing = ref<string | null>(null); // provider code being edited, null = create
const ssoBusyCode = ref<string | null>(null);

/*
 * The create/edit dialog shares the dashboard dialog behaviour: scroll lock,
 * focus in/out, Tab containment. Escape mirrors the backdrop guard, so an
 * in-flight save cannot be dismissed mid-request.
 */
const ssoPanel = ref<HTMLElement | null>(null);
const a11ySso = useDialog(ssoPanel, ssoShowModal);
const iv = useId();

const ssoForm = ref({
  code: "",
  provider_type: "github" as SsoProviderType,
  display_name: "",
  client_id: "",
  client_secret: "",
  issuer_url: "",
  scopes: "",
  allowed_email_domains: "",
  jit_mode: "inherit" as "inherit" | "on" | "off",
  email_trust: "inherit" as "inherit" | "any" | "verified",
  enabled: true,
});

const SSO_TYPE_LABELS: Record<SsoProviderType, string> = {
  github: "GitHub",
  google: "Google",
  feishu: "Feishu",
  wechat: "WeChat Open Platform",
  oidc: "Generic OIDC",
};

function openSsoCreate() {
  ssoEditing.value = null;
  ssoForm.value = {
    code: "",
    provider_type: "github",
    display_name: "",
    client_id: "",
    client_secret: "",
    issuer_url: "",
    scopes: "",
    allowed_email_domains: "",
    jit_mode: "inherit",
    email_trust: "inherit",
    enabled: true,
  };
  ssoErr.value = "";
  ssoShowModal.value = true;
}

function openSsoEdit(p: SsoProvider) {
  ssoEditing.value = p.code;
  ssoForm.value = {
    code: p.code,
    provider_type: p.provider_type,
    display_name: p.display_name,
    client_id: p.client_id,
    client_secret: "",
    issuer_url: p.issuer_url ?? "",
    scopes: p.scopes ?? "",
    allowed_email_domains: p.allowed_email_domains.join(", "),
    jit_mode: p.jit_mode,
    email_trust: p.email_trust,
    enabled: p.enabled,
  };
  ssoErr.value = "";
  ssoShowModal.value = true;
}

async function onSsoSave() {
  ssoErr.value = "";
  const f = ssoForm.value;
  if (!/^[a-zA-Z0-9_-]+$/.test(f.code)) {
    ssoErr.value = "Code may only contain letters, digits, - and _";
    return;
  }
  if (f.provider_type === "oidc" && !f.issuer_url.trim()) {
    ssoErr.value = "Generic OIDC requires the issuer URL";
    return;
  }
  if (!ssoEditing.value && !f.client_secret.trim()) {
    ssoErr.value = "Client secret is required";
    return;
  }
  ssoSaving.value = true;
  const body = {
    code: f.code,
    provider_type: f.provider_type,
    display_name: f.display_name.trim() || SSO_TYPE_LABELS[f.provider_type],
    client_id: f.client_id.trim(),
    client_secret: f.client_secret.trim() || undefined,
    issuer_url: f.issuer_url.trim() || undefined,
    scopes: f.scopes.trim() || undefined,
    allowed_email_domains: splitList(f.allowed_email_domains),
    jit_mode: f.jit_mode,
    email_trust: f.email_trust,
    enabled: f.enabled,
  };
  try {
    if (ssoEditing.value) {
      await updateSsoProvider(ssoEditing.value, body);
    } else {
      await createSsoProvider(body);
    }
    ssoShowModal.value = false;
    await refresh();
  } catch (e) {
    ssoErr.value = e instanceof Error ? e.message : "Save failed";
  } finally {
    ssoSaving.value = false;
  }
}

async function onSsoToggle(p: SsoProvider) {
  ssoBusyCode.value = p.code;
  ssoErr.value = "";
  try {
    await setSsoProviderEnabled(p.code, !p.enabled);
    await refresh();
  } catch (e) {
    ssoErr.value = e instanceof Error ? e.message : "Update failed";
  } finally {
    ssoBusyCode.value = null;
  }
}

async function onSsoDelete(p: SsoProvider) {
  if (
    !(await confirm({
      title: "Delete provider?",
      message: `"${p.display_name}" will be removed and every account linked through it will be disconnected.`,
      confirmText: "Delete",
      danger: true,
    }))
  ) {
    return;
  }
  ssoBusyCode.value = p.code;
  ssoErr.value = "";
  try {
    await deleteSsoProvider(p.code);
    await refresh();
  } catch (e) {
    ssoErr.value = e instanceof Error ? e.message : "Delete failed";
  } finally {
    ssoBusyCode.value = null;
  }
}

async function refresh() {
  const providers = await fetchSsoProviders();
  ssoProviders.value = providers.providers;
  fetchSsoCallbackUrl()
    .then((r) => (ssoCallbackUrl.value = r.callback_url))
    .catch(() => (ssoCallbackUrl.value = ""));
}

onMounted(async () => {
  try {
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Failed to load providers";
  } finally {
    loading.value = false;
  }
});

const ssoCopiedCode = ref<string | null>(null);
const ssoPatternCopied = ref(false);

async function copySsoUrl(text: string, key: string) {
  const ok = await copyText(text);
  if (!ok) {
    ssoErr.value = "Copy failed — select the URL and copy it manually.";
    return;
  }
  if (key === "__pattern__") {
    ssoPatternCopied.value = true;
    window.setTimeout(() => {
      ssoPatternCopied.value = false;
    }, 2000);
  } else {
    ssoCopiedCode.value = key;
    window.setTimeout(() => {
      if (ssoCopiedCode.value === key) ssoCopiedCode.value = null;
    }, 2000);
  }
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
      title="Providers"
      description="Upstream identity providers people sign in with: GitHub, Google, Feishu, WeChat Open Platform or any OIDC issuer. Admin only."
    />

    <p v-if="error" class="field-error">{{ error }}</p>
    <div v-if="loading" class="py-12 text-center text-sm text-muted-foreground">Loading…</div>

    <template v-else>
      <section class="surface-card p-6">
        <div class="mb-4 flex items-center justify-between gap-3">
          <div>
            <h2 class="flex items-center gap-2 text-sm font-semibold tracking-tight">
              <Link2 class="h-4 w-4 text-muted-foreground" />
              Third-party sign-in
            </h2>
            <p class="mt-1 text-xs text-muted-foreground">
              Let users register and sign in with GitHub, Google, Feishu, WeChat or any OIDC
              issuer. Register the callback URL below with each provider.
            </p>
          </div>
          <UiButton size="sm" @click="openSsoCreate">
            <Plus class="h-3.5 w-3.5" />
            New provider
          </UiButton>
        </div>

        <div v-if="ssoCallbackUrl" class="mb-4 space-y-1.5 surface-inset px-3 py-2.5">
          <div class="flex items-center gap-2">
            <span class="shrink-0 text-[11px] font-medium text-muted-foreground">URL pattern</span>
            <code class="truncate font-mono text-[11px]">{{ ssoCallbackUrl }}</code>
            <UiButton
              type="button"
              variant="ghost"
              size="icon"
              class="ml-auto shrink-0"
              title="Copy pattern"
              @click="copySsoUrl(ssoCallbackUrl, '__pattern__')"
            >
              <Check v-if="ssoPatternCopied" class="h-3.5 w-3.5 text-emerald-600" />
              <Copy v-else class="h-3.5 w-3.5" />
            </UiButton>
          </div>
          <p class="text-[11px] leading-relaxed text-muted-foreground">
            All providers use the same path:
            <code class="rounded-lg bg-muted/40 px-1">/api/v1/auth/sso/&#123;code&#125;/callback</code>.
            Copy the exact URL under each provider below — do not invent a different format.
          </p>
        </div>

        <p v-if="ssoErr" class="field-error mb-3">{{ ssoErr }}</p>

        <div v-if="ssoProviders.length === 0" class="py-8 text-center text-sm text-muted-foreground">
          No sign-in providers configured yet.
        </div>

        <ul v-else class="divide-y divide-border/40">
          <li
            v-for="p in ssoProviders"
            :key="p.code"
            class="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between"
          >
            <div class="min-w-0 flex-1">
              <div class="flex flex-wrap items-center gap-2">
                <SsoProviderIcon :type="p.provider_type" class="h-5 w-5" />
                <span class="text-sm font-medium">{{ p.display_name }}</span>
                <span class="type-meta font-mono text-[10px]">{{ p.code }}</span>
                <span
                  v-if="!p.enabled"
                  class="chip chip-danger"
                >
                  Disabled
                </span>
              </div>
              <p class="type-meta mt-1 text-[11px]">
                {{ SSO_TYPE_LABELS[p.provider_type] }} · {{ p.bindings }}
                {{ p.bindings === 1 ? "linked account" : "linked accounts" }}
                <template v-if="p.provider_type === 'oidc' && p.issuer_url">
                  · {{ p.issuer_url }}
                </template>
              </p>
              <div class="mt-1.5 flex items-center gap-1.5">
                <code class="min-w-0 truncate font-mono text-[10px] text-muted-foreground">{{
                  p.callback_url
                }}</code>
                <UiButton
                  type="button"
                  variant="ghost"
                  size="icon"
                  class="h-6 w-6 shrink-0"
                  title="Copy callback URL"
                  @click="copySsoUrl(p.callback_url, p.code)"
                >
                  <Check
                    v-if="ssoCopiedCode === p.code"
                    class="h-3 w-3 text-emerald-600"
                  />
                  <Copy v-else class="h-3 w-3" />
                </UiButton>
              </div>
            </div>
            <div class="flex shrink-0 items-center gap-2">
              <UiButton variant="ghost" size="sm" :disabled="ssoBusyCode === p.code" @click="onSsoToggle(p)">
                {{ p.enabled ? "Disable" : "Enable" }}
              </UiButton>
              <UiButton variant="ghost" size="sm" @click="openSsoEdit(p)">Edit</UiButton>
              <UiButton
                variant="ghost"
                size="icon"
                :disabled="ssoBusyCode === p.code"
                @click="onSsoDelete(p)"
              >
                <Trash2 class="h-4 w-4 text-destructive" />
              </UiButton>
            </div>
          </li>
        </ul>
      </section>
    </template>

    <!-- SSO provider create/edit modal -->
    <Teleport to="body">
      <div
        v-if="ssoShowModal"
        class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4 sm:items-center"
      >
        <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="!ssoSaving && (ssoShowModal = false)" />
        <div
          ref="ssoPanel"
          role="dialog"
          aria-modal="true"
          :aria-label="ssoEditing ? 'Edit sign-in provider' : 'New sign-in provider'"
          tabindex="-1"
          class="relative z-10 my-auto w-full max-w-md max-h-[calc(100dvh-2rem)] overflow-y-auto overscroll-contain surface-card p-6 focus:outline-none"
          @keydown="a11ySso.onKeydown"
          @keydown.esc="!ssoSaving && (ssoShowModal = false)"
        >
          <h2 class="mb-4 text-base font-semibold">
            {{ ssoEditing ? "Edit sign-in provider" : "New sign-in provider" }}
          </h2>
          <form class="space-y-3.5" @submit.prevent="onSsoSave">
            <div class="grid grid-cols-2 gap-3">
              <div>
                <label class="type-label mb-1.5 block" :for="`${iv}-sso-type`">Type</label>
                <select :id="`${iv}-sso-type`" v-model="ssoForm.provider_type" class="field-input" :disabled="!!ssoEditing">
                  <option value="github">GitHub</option>
                  <option value="google">Google</option>
                  <option value="feishu">Feishu</option>
                  <option value="wechat">WeChat Open Platform</option>
                  <option value="oidc">Generic OIDC</option>
                </select>
                <p
                  v-if="ssoForm.provider_type === 'feishu'"
                  class="type-meta mt-1.5 text-[11px] text-amber-700"
                >
                  Feishu must return email for first-time link / login. Enable
                  contact:user.email:readonly (and contact:user.employee:readonly for
                  enterprise_email), publish the app, then retry.
                </p>
                <p
                  v-else-if="ssoForm.provider_type === 'wechat'"
                  class="type-meta mt-1.5 text-[11px]"
                >
                  WeChat Open Platform does not provide email; users link via pending
                  password bind or an already-signed-in session.
                </p>
              </div>
              <div>
                <label class="type-label mb-1.5 block" :for="`${iv}-sso-code`">Code (URL slug)</label>
                <input
                  :id="`${iv}-sso-code`"
                  v-model="ssoForm.code"
                  class="field-input"
                  placeholder="github"
                  pattern="[a-zA-Z0-9_-]+"
                  :disabled="!!ssoEditing"
                  required
                />
              </div>
            </div>
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-sso-display-name`">Display name</label>
              <input
                :id="`${iv}-sso-display-name`"
                v-model="ssoForm.display_name"
                class="field-input"
                :placeholder="SSO_TYPE_LABELS[ssoForm.provider_type]"
              />
            </div>
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-sso-client-id`">Client ID</label>
              <input :id="`${iv}-sso-client-id`" v-model="ssoForm.client_id" class="field-input" placeholder="App / client ID from the provider" required />
            </div>
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-sso-secret`">
                Client secret {{ ssoEditing ? "(leave blank to keep current)" : "" }}
              </label>
              <input
                :id="`${iv}-sso-secret`"
                v-model="ssoForm.client_secret"
                type="password"
                class="field-input"
                :placeholder="ssoEditing ? '••••••••••' : 'Client secret'"
                :required="!ssoEditing"
                autocomplete="new-password"
              />
            </div>
            <div v-if="ssoForm.provider_type === 'oidc'">
              <label class="type-label mb-1.5 block" :for="`${iv}-sso-issuer`">Issuer URL</label>
              <input
                :id="`${iv}-sso-issuer`"
                v-model="ssoForm.issuer_url"
                class="field-input"
                placeholder="https://sso.example.com/realms/main"
                required
              />
              <p class="type-meta mt-1 text-[11px]">
                Discovery is read from issuer + /.well-known/openid-configuration
              </p>
            </div>
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-sso-scopes`">Scopes (optional)</label>
              <input
                :id="`${iv}-sso-scopes`"
                v-model="ssoForm.scopes"
                class="field-input"
                placeholder="Leave blank for provider defaults"
              />
            </div>
            <div>
              <label class="type-label mb-1.5 block" :for="`${iv}-sso-domains`">Allowed email domains (optional)</label>
              <input
                :id="`${iv}-sso-domains`"
                v-model="ssoForm.allowed_email_domains"
                class="field-input font-mono text-[12px]"
                placeholder="corp.example"
              />
              <p class="type-meta mt-1 text-[11px]">
                Comma separated. Only these domains may sign in <em>through this provider</em>;
                subdomains are included. It narrows the global allowlist in Settings and can never
                widen it. Blank means this provider adds no restriction.
              </p>
            </div>
            <div class="grid grid-cols-2 gap-3">
              <div>
                <label class="type-label mb-1.5 block" :for="`${iv}-sso-jit`">Auto-create accounts (JIT)</label>
                <select :id="`${iv}-sso-jit`" v-model="ssoForm.jit_mode" class="field-input">
                  <option value="inherit">Follow global setting</option>
                  <option value="on">Always (override global off)</option>
                  <option value="off">Never (override global on)</option>
                </select>
                <p class="type-meta mt-1 text-[11px]">
                  First sign-in with a trusted email creates a local member. “Never” keeps
                  sign-in to linking existing accounts — typical for open platforms like
                  GitHub, while a corporate Feishu/Google tenant is safe to auto-create.
                </p>
              </div>
              <div>
                <label class="type-label mb-1.5 block" :for="`${iv}-sso-email-trust`">Email trust</label>
                <select :id="`${iv}-sso-email-trust`" v-model="ssoForm.email_trust" class="field-input">
                  <option value="inherit">Provider's own verified flag</option>
                  <option value="any">Any returned email counts as verified</option>
                  <option value="verified">Require the verified flag</option>
                </select>
                <p class="type-meta mt-1 text-[11px]">
                  GitHub, Google and standard OIDC report a verified flag — keep the default.
                  Feishu reports none: “any email” is only for a tenant you control. WeChat
                  has no email API at all, so this setting never applies to it.
                </p>
              </div>
            </div>
            <label class="flex items-center gap-2 text-sm">
              <input v-model="ssoForm.enabled" type="checkbox" class="rounded" />
              Enabled (visible on the login page)
            </label>
            <p v-if="ssoErr" class="field-error">{{ ssoErr }}</p>
            <div class="flex justify-end gap-2 pt-1">
              <UiButton type="button" variant="ghost" size="sm" :disabled="ssoSaving" @click="ssoShowModal = false">
                Cancel
              </UiButton>
              <UiButton type="submit" size="sm" :disabled="ssoSaving">
                {{ ssoSaving ? "Saving…" : ssoEditing ? "Save changes" : "Create provider" }}
              </UiButton>
            </div>
          </form>
        </div>
      </div>
    </Teleport>
  </div>
</template>
