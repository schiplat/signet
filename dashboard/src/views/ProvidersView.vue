<script setup lang="ts">
import { Check, Copy, Pencil, Plus, Power, RefreshCw, Search, Trash2 } from "@lucide/vue";
import { computed, onMounted, ref, useId } from "vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import HighlightText from "@/components/ui/HighlightText.vue";
import RowActionsMenu, { type RowActionItem } from "@/components/ui/RowActionsMenu.vue";
import TablePagination from "@/components/ui/TablePagination.vue";
import { splitList } from "@/lib/directoryMapping";
import SsoProviderIcon from "@/components/ui/SsoProviderIcon.vue";
import UiButton from "@/components/ui/UiButton.vue";
import { useDialog } from "@/composables/useDialog";
import { useClientPagination } from "@/composables/useClientPagination";
import { useQuerySeed } from "@/composables/useQuerySeed";
import {
  checkSsoDiscovery,
  createSsoProvider,
  deleteSsoProvider,
  fetchSsoCallbackUrl,
  fetchSsoProviders,
  setSsoProviderEnabled,
  testSsoProvider,
  updateSsoProvider,
  type SsoProvider,
  type SsoProviderType,
} from "@/lib/api";
import { confirm } from "@/lib/confirm";

/**
 * Upstream identity providers: the IdPs people sign in with (GitHub, Google,
 * Feishu, WeChat Open Platform, any OIDC issuer). The create/edit dialog is
 * organised the way the operator works: pick the type, paste the credentials
 * from that provider's console, copy the exact callback URL back into it,
 * then — for OIDC — verify the issuer answers discovery before saving.
 *
 * The list is a table, and the Check column is the one column that says
 * something the config does not: a row-level Test runs the credential leg of
 * the real sign-in through the same adapter the live flow uses (the org/app
 * token fetch, GitHub's applications probe, Google's refresh-grant probe,
 * WeChat's probe code; discovery for OIDC) and the answer with its age stays
 * on the row.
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
/** The row an inline credential check is running against. */
const testingCode = ref<string | null>(null);
/** The row whose failed-check detail is expanded under the table row. */
const expandedCheck = ref<string | null>(null);

/**
 * Enabled first, then by name: the rows are scanned, not compared, and a
 * disabled provider is the one an operator is usually hunting for — but the
 * healthy ones carry the page, so they lead.
 */
const sortedProviders = computed(() =>
  [...ssoProviders.value].sort((a, b) =>
    a.enabled === b.enabled
      ? a.display_name.localeCompare(b.display_name)
      : a.enabled
        ? -1
        : 1,
  ),
);

const providerFilter = ref("");
// Seeded from `?q=` (the global search jump); the list is small enough that
// the filter runs client-side over the whole table.
useQuerySeed(providerFilter);
const filteredProviders = computed(() => {
  const needle = providerFilter.value.trim().toLowerCase();
  if (!needle) return sortedProviders.value;
  return sortedProviders.value.filter((p) =>
    [p.display_name, p.code, p.provider_type].some((v) =>
      v.toLowerCase().includes(needle),
    ),
  );
});

const { page, pageSize, pageItems, total, pageCount, rangeLabel } = useClientPagination(
  filteredProviders,
  { initialPageSize: 10 },
);

/**
 * The check column: one dimension, one answer. The config's enabled state
 * lives in the provider cell (a Disabled chip by the name); this column is
 * only about whether the credentials passed their real first leg.
 */
function reachability(p: SsoProvider) {
  if (p.checked_at === null) {
    return { dot: "n", label: "Not checked", sub: "run Test to check now", err: "" };
  }
  const when = relativeTime(p.checked_at);
  if (p.check_ok) return { dot: "g", label: "Verified", sub: when, err: "" };
  return {
    dot: "r",
    label: "Failed",
    sub: when,
    err: p.check_error ?? "",
  };
}

function relativeTime(iso: string): string {
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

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

/*
 * Name and display name auto-follow the chosen type (Casdoor's pattern) until
 * the operator edits them — the identifier is a suggestion, not a concept to
 * understand before picking a provider.
 */
const codeEdited = ref(false);
const displayNameEdited = ref(false);

const SSO_TYPE_LABELS: Record<SsoProviderType, string> = {
  github: "GitHub",
  google: "Google",
  feishu: "Feishu",
  wechat: "WeChat Open Platform",
  dingtalk: "DingTalk",
  wecom: "WeCom",
  oidc: "Generic OIDC",
};

/** Where the credentials come from, per type: one line plus the console link. */
const SSO_TYPE_HELP: Record<SsoProviderType, { text: string; url?: string }> = {
  github: {
    text: "Create the app under GitHub → Settings → Developer settings → OAuth Apps; paste the callback URL below as its Authorization callback URL.",
    url: "https://github.com/settings/developers",
  },
  google: {
    text: "Create an OAuth client ID under Google Cloud Console → APIs & Services → Credentials (application type: Web application).",
    url: "https://console.cloud.google.com/apis/credentials",
  },
  feishu: {
    text: "Create a company self-built app on the Feishu Open Platform; enable contact:user.email:readonly (and contact:user.employee:readonly for enterprise_email) so it returns email, then publish.",
    url: "https://open.feishu.cn/app",
  },
  wechat: {
    text: "Register a website application on WeChat Open Platform. It provides no email, so accounts link via password bind.",
    url: "https://open.weixin.qq.com",
  },
  dingtalk: {
    text: "Create an app on the DingTalk open platform with the contact and sign-in scopes; the AppKey is the client ID and the AppSecret is the secret.",
    url: "https://open.dingtalk.com",
  },
  wecom: {
    text: "Create a self-built app in the WeCom admin console. The Corp ID is the client ID; the agent ID and app secret come from the same page.",
    url: "https://work.weixin.qq.com",
  },
  oidc: {
    text: "Point the issuer at the provider's OIDC discovery origin, then run the check below before saving.",
  },
};

function suggestCode(type: SsoProviderType): string {
  const taken = new Set(ssoProviders.value.map((p) => p.code));
  if (!taken.has(type)) return type;
  let n = 2;
  while (taken.has(`${type}-${n}`)) n += 1;
  return `${type}-${n}`;
}

function onTypeChange() {
  discoveryResult.value = null;
  if (ssoEditing.value) return; // type is immutable on an existing provider
  const type = ssoForm.value.provider_type;
  if (!codeEdited.value) ssoForm.value.code = suggestCode(type);
  if (!displayNameEdited.value) ssoForm.value.display_name = SSO_TYPE_LABELS[type];
}

// --- Discovery check (generic OIDC) ---
type DiscoveryResult = {
  ok: boolean;
  error?: string;
  issuer_reported?: string | null;
  authorization_endpoint?: string | null;
  token_endpoint?: string | null;
  userinfo_endpoint?: string | null;
  scopes_supported?: string[];
  warnings?: { field: string; error: string }[];
};
const discoveryLoading = ref(false);
const discoveryResult = ref<DiscoveryResult | null>(null);

async function onDiscoveryCheck() {
  const issuer = ssoForm.value.issuer_url.trim();
  if (!issuer) {
    ssoErr.value = "Enter the issuer URL first";
    return;
  }
  discoveryLoading.value = true;
  discoveryResult.value = null;
  try {
    discoveryResult.value = await checkSsoDiscovery(issuer);
  } catch (e) {
    discoveryResult.value = {
      ok: false,
      error: e instanceof Error ? e.message : "Check failed",
    };
  } finally {
    discoveryLoading.value = false;
  }
}

// The exact callback URL this dialog is about: create mode derives it live
// from the code being typed, edit mode knows the saved one.
const editingCallback = ref("");
const dialogCallbackUrl = computed(() =>
  ssoEditing.value
    ? editingCallback.value
    : ssoCallbackUrl.value.replace("{code}", ssoForm.value.code || "…"),
);

function openSsoCreate() {
  ssoEditing.value = null;
  ssoForm.value = {
    code: suggestCode("github"),
    provider_type: "github",
    display_name: SSO_TYPE_LABELS.github,
    client_id: "",
    client_secret: "",
    issuer_url: "",
    scopes: "",
    allowed_email_domains: "",
    jit_mode: "inherit",
    email_trust: "inherit",
    enabled: true,
  };
  codeEdited.value = false;
  displayNameEdited.value = false;
  editingCallback.value = "";
  discoveryResult.value = null;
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
  // An existing provider owns its name and callback; nothing auto-fills.
  codeEdited.value = true;
  displayNameEdited.value = true;
  editingCallback.value = p.callback_url;
  discoveryResult.value = null;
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

/**
 * Runs the row's credential check and folds the answer into the row.
 *
 * The response's `detail` is not discarded: it is what makes a "Verified"
 * trustworthy (`org access token issued — app key and secret accepted`) —
 * it rides on the dot's title. A failure expands under the row immediately —
 * the error names the call it made and carries the upstream's own words, and
 * burying that in a hover tooltip or a page-level banner would hide exactly
 * the part the admin needs. `checked_at` is set locally rather than
 * re-fetched, so the row updates without a round trip.
 */
async function onTest(p: SsoProvider) {
  if (testingCode.value) return;
  testingCode.value = p.code;
  ssoErr.value = "";
  try {
    const res = await testSsoProvider(p.code);
    const now = new Date().toISOString();
    p.checked_at = now;
    p.check_ok = res.ok;
    p.check_error = res.ok ? null : res.error;
    expandedCheck.value = res.ok ? null : p.code;
  } catch (e) {
    ssoErr.value = e instanceof Error ? e.message : "Test failed";
  } finally {
    testingCode.value = null;
  }
}

/** Expand or collapse the failed-check detail row under a provider row. */
function toggleCheckDetail(code: string) {
  expandedCheck.value = expandedCheck.value === code ? null : code;
}

/** The card's action menu: state toggle and edit, with Delete set apart. */
function providerActions(p: SsoProvider): RowActionItem[] {
  return [
    {
      key: "toggle",
      label: p.enabled ? "Disable" : "Enable",
      icon: Power,
      disabled: ssoBusyCode.value === p.code,
      title: p.enabled ? "Hide from the login page" : "Show on the login page",
    },
    { key: "edit", label: "Edit", icon: Pencil },
    { key: "delete", label: "Delete", icon: Trash2, danger: true, separator: true },
  ];
}

function onProviderAction(p: SsoProvider, key: string) {
  if (key === "toggle") void onSsoToggle(p);
  else if (key === "edit") openSsoEdit(p);
  else if (key === "delete") void onSsoDelete(p);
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

const ssoPatternCopied = ref(false);

/** The shared pattern split on its only variable part, so {provider} can be
 * highlighted — it is the one thing a reader has to notice. */
const ssoCallbackUrlParts = computed(() => {
  const marker = "{provider}";
  const url = ssoCallbackUrl.value;
  const i = url.indexOf(marker);
  if (i === -1) return null;
  return { head: url.slice(0, i), tail: url.slice(i + marker.length) };
});
const dialogCallbackCopied = ref(false);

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
  } else if (key === "__dialog__") {
    dialogCallbackCopied.value = true;
    window.setTimeout(() => {
      dialogCallbackCopied.value = false;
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
      description="Upstream identity sources people sign in with: GitHub, Google, Feishu, WeChat Open Platform or any OIDC issuer. Admin only."
    >
      <template #actions>
        <UiButton size="sm" @click="openSsoCreate">
          <Plus class="h-3.5 w-3.5" />
          New provider
        </UiButton>
      </template>
    </PageHeader>

    <p v-if="error" class="field-error">{{ error }}</p>
    <div v-if="loading" class="py-12 text-center text-sm text-muted-foreground">Loading…</div>

    <template v-else>
      <!-- Scope note: sign-in here, provisioning elsewhere. The two are easy to
           conflate — a platform like Feishu appears in both stories. -->
      <p class="text-[11px] text-muted-foreground">
        This page is about <span class="font-medium text-foreground">sign-in</span> only:
        letting an account authenticate through an upstream identity provider. Bringing people
        <em>in</em> from a directory is configured under
        <RouterLink
          to="/directory-sync"
          class="rounded-lg text-primary transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"
        >Directory sync</RouterLink>.
      </p>

      <div v-if="ssoCallbackUrl" class="space-y-1.5 surface-inset px-3 py-2.5">
        <div class="flex items-center gap-2">
          <span class="shrink-0 text-[11px] font-medium text-muted-foreground">URL pattern</span>
          <code class="truncate font-mono text-[11px]">
            <template v-if="ssoCallbackUrlParts">
              {{ ssoCallbackUrlParts.head }}<span class="rounded bg-muted px-1 font-semibold text-foreground">&#123;provider&#125;</span>{{ ssoCallbackUrlParts.tail }}
            </template>
            <template v-else>{{ ssoCallbackUrl }}</template>
          </code>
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
          All providers share one path — only
          <code class="rounded-lg bg-muted px-1 font-semibold text-foreground">&#123;provider&#125;</code>
          (the provider's code) changes. A provider's exact URL is in its edit
          dialog.
        </p>
      </div>

      <p v-if="ssoErr" class="field-error">{{ ssoErr }}</p>

      <!-- One table, per the list-page standard: no card padding, one 20px
           gutter across toolbar-less header/rows/footer. Check is the column
           the config cannot answer. -->
      <div class="surface-card">
        <div class="flex flex-wrap items-center justify-between gap-2 border-b border-border/40 px-5 py-3">
          <label class="relative block w-full max-w-xs">
            <Search class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <input
              v-model="providerFilter"
              type="search"
              placeholder="Search name, code, type…"
              class="field-input h-8 w-full pl-9 text-xs"
            />
          </label>
          <UiButton variant="ghost" size="icon" class="h-8 w-8" title="Refresh" @click="refresh">
            <RefreshCw class="h-3.5 w-3.5" />
          </UiButton>
        </div>
        <table class="data-table">
          <thead>
            <tr>
              <th
                class="w-[26%]"
              >
                Provider
              </th>
              <th
                class="w-[26%]"
              >
                Check
              </th>
              <th
                class="w-[22%]"
              >
                Type
              </th>
              <th
                class="w-[10%] text-center"
              >
                Accounts
              </th>
              <th
                class="w-[18%] text-right"
              >
                <span class="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody v-if="pageItems.length">
            <template v-for="p in pageItems" :key="p.code">
            <tr class="hover:bg-muted/40">
              <td>
                <div class="flex items-center gap-2.5">
                  <SsoProviderIcon :type="p.provider_type" class="h-[30px] w-[30px] shrink-0" />
                  <div class="min-w-0">
                    <p class="flex items-center gap-1.5 truncate text-sm font-medium">
                      <HighlightText :text="p.display_name" :query="providerFilter" />
                      <span v-if="!p.enabled" class="chip chip-danger">Disabled</span>
                    </p>
                    <p class="truncate font-mono text-[11px] text-muted-foreground">
                      <HighlightText :text="p.code" :query="providerFilter" />
                    </p>
                  </div>
                </div>
              </td>
              <td>
                <!-- Testing… occupies the column so a slow check never looks
                     like a "not checked" answer. -->
                <div v-if="testingCode === p.code" class="flex items-center gap-2.5">
                  <span class="h-2.5 w-2.5 shrink-0 rounded-full bg-muted-foreground/40" />
                  <div class="min-w-0">
                    <p class="text-sm font-medium text-muted-foreground">Testing…</p>
                  </div>
                </div>
                <div v-else class="flex items-center gap-2.5">
                  <span
                    v-if="reachability(p).dot === 'g'"
                    class="h-2.5 w-2.5 shrink-0 rounded-full bg-emerald-600 ring-4 ring-emerald-600/15"
                  />
                  <span
                    v-else-if="reachability(p).dot === 'r'"
                    class="h-2.5 w-2.5 shrink-0 rounded-full bg-destructive ring-4 ring-destructive/15"
                  />
                  <span v-else class="h-2.5 w-2.5 shrink-0 rounded-full bg-muted-foreground/40" />
                  <div class="min-w-0">
                    <p
                      v-if="reachability(p).dot === 'r' && p.check_error"
                      class="w-fit cursor-pointer truncate text-sm font-medium text-destructive hover:underline"
                      role="button"
                      tabindex="0"
                      :aria-expanded="expandedCheck === p.code"
                      @click="toggleCheckDetail(p.code)"
                      @keydown.enter.prevent="toggleCheckDetail(p.code)"
                    >
                      {{ reachability(p).label }}
                      <span class="font-normal">
                        {{ expandedCheck === p.code ? "· hide" : "· detail" }}
                      </span>
                    </p>
                    <p
                      v-else
                      class="truncate text-sm"
                      :class="
                        reachability(p).dot === 'g' ? 'font-medium' : 'text-muted-foreground'
                      "
                    >
                      {{ reachability(p).label }}
                    </p>
                    <p
                      v-if="reachability(p).sub"
                      class="truncate text-[11px]"
                      :class="reachability(p).err ? 'text-destructive' : 'text-muted-foreground'"
                    >
                      {{ reachability(p).sub }}
                    </p>
                  </div>
                </div>
              </td>
              <td>
                <p class="text-xs text-muted-foreground">{{ SSO_TYPE_LABELS[p.provider_type] }}</p>
                <p
                  v-if="p.provider_type === 'oidc' && p.issuer_url"
                  class="mt-0.5 truncate font-mono text-[11px] text-muted-foreground/80"
                  :title="p.issuer_url"
                >
                  {{ p.issuer_url }}
                </p>
              </td>
              <td class="text-center tabular-nums text-muted-foreground">
                {{ p.bindings }}
              </td>
              <td>
                <div class="flex items-center justify-end gap-2">
                  <UiButton
                    variant="ghost"
                    size="sm"
                    :disabled="testingCode === p.code || ssoBusyCode === p.code"
                    @click="onTest(p)"
                  >
                    <RefreshCw
                      class="h-3.5 w-3.5"
                      :class="testingCode === p.code && 'animate-spin'"
                    />
                    Test
                  </UiButton>
                  <RowActionsMenu
                    :items="providerActions(p)"
                    :label="`Actions for ${p.display_name}`"
                    @select="(key) => onProviderAction(p, key)"
                  />
                </div>
              </td>
            </tr>
            <!-- A failed check expands under its row: the error names the
                 call it made and carries the upstream's own words, and that
                 belongs next to the row, not in a page-level banner. -->
            <tr
              v-if="expandedCheck === p.code && p.check_error"
             
            >
              <td colspan="5">
                <div class="notice notice-danger break-words text-xs leading-relaxed">
                  {{ p.check_error }}
                </div>
              </td>
            </tr>
            </template>
          </tbody>
        </table>
        <div v-if="total === 0" class="px-5 py-12 text-center text-sm text-muted-foreground">
          <template v-if="providerFilter.trim()">
            No providers match “{{ providerFilter.trim() }}”
          </template>
          <template v-else>No sign-in providers configured yet.</template>
        </div>
        <TablePagination
          v-model:page="page"
          v-model:page-size="pageSize"
          :total="total"
          :page-count="pageCount"
          :range-label="rangeLabel"
        />
      </div>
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
          class="relative z-10 my-auto w-full max-w-lg max-h-[calc(100dvh-2rem)] overflow-y-auto overscroll-contain surface-card p-6 focus:outline-none"
          @keydown="a11ySso.onKeydown"
          @keydown.esc="!ssoSaving && (ssoShowModal = false)"
        >
          <div class="mb-4 flex items-center justify-between gap-3">
            <h2 class="text-base font-semibold">
              {{ ssoEditing ? "Edit sign-in provider" : "New sign-in provider" }}
            </h2>
            <label
              class="flex shrink-0 items-center gap-2 text-xs text-muted-foreground"
              :title="ssoForm.enabled ? 'Visible on the login page' : 'Hidden from the login page'"
            >
              <input v-model="ssoForm.enabled" type="checkbox" class="rounded" />
              Enabled
            </label>
          </div>
          <form class="space-y-4" @submit.prevent="onSsoSave">
            <!-- Type & name -->
            <div class="space-y-3">
              <p class="type-eyebrow">Type &amp; name</p>
              <div class="grid grid-cols-2 gap-3">
                <div>
                  <label class="type-label mb-1.5 block" :for="`${iv}-sso-type`">Type</label>
                  <select
                    :id="`${iv}-sso-type`"
                    v-model="ssoForm.provider_type"
                    class="field-input"
                    :disabled="!!ssoEditing"
                    @change="onTypeChange"
                  >
                    <option value="github">GitHub</option>
                    <option value="google">Google</option>
                    <option value="feishu">Feishu</option>
                    <option value="wechat">WeChat Open Platform</option>
                    <option value="dingtalk">DingTalk</option>
                    <option value="wecom">WeCom</option>
                    <option value="oidc">Generic OIDC</option>
                  </select>
                </div>
                <div>
                  <label class="type-label mb-1.5 block" :for="`${iv}-sso-display-name`">Display name</label>
                  <input
                    :id="`${iv}-sso-display-name`"
                    v-model="ssoForm.display_name"
                    class="field-input"
                    :placeholder="SSO_TYPE_LABELS[ssoForm.provider_type]"
                    @input="displayNameEdited = true"
                  />
                </div>
              </div>
              <div>
                <label class="type-label mb-1.5 block" :for="`${iv}-sso-code`">Code (URL slug)</label>
                <input
                  :id="`${iv}-sso-code`"
                  v-model="ssoForm.code"
                  class="field-input font-mono text-xs"
                  placeholder="github"
                  pattern="[a-zA-Z0-9_-]+"
                  :disabled="!!ssoEditing"
                  required
                  @input="codeEdited = true"
                />
                <p class="type-meta mt-1 text-[11px]">Part of the callback URL; fixed once created.</p>
              </div>
            </div>

            <!-- Credentials -->
            <div class="space-y-3 border-t border-border/40 pt-4">
              <p class="type-eyebrow">Credentials</p>
              <p class="text-[11px] leading-relaxed text-muted-foreground">
                {{ SSO_TYPE_HELP[ssoForm.provider_type].text }}
                <a
                  v-if="SSO_TYPE_HELP[ssoForm.provider_type].url"
                  :href="SSO_TYPE_HELP[ssoForm.provider_type].url"
                  target="_blank"
                  rel="noreferrer"
                  class="rounded-lg text-primary transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"
                >Open the provider's console<span aria-hidden="true"> ↗</span></a>
              </p>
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
            </div>

            <!-- Callback URL: the value to paste into the provider's console -->
            <div class="space-y-1.5 border-t border-border/40 pt-4">
              <p class="type-eyebrow">Callback URL</p>
              <div class="surface-inset flex items-center gap-2 px-3 py-2.5">
                <code class="min-w-0 flex-1 truncate font-mono text-[11px]">{{ dialogCallbackUrl }}</code>
                <UiButton
                  type="button"
                  variant="ghost"
                  size="icon"
                  class="h-6 w-6 shrink-0"
                  title="Copy callback URL"
                  @click="copySsoUrl(dialogCallbackUrl, '__dialog__')"
                >
                  <Check v-if="dialogCallbackCopied" class="h-3.5 w-3.5 text-emerald-600" />
                  <Copy v-else class="h-3.5 w-3.5" />
                </UiButton>
              </div>
              <p class="text-[11px] leading-relaxed text-muted-foreground">
                Register this exact URL with the provider's console.
              </p>
            </div>

            <!-- Generic OIDC: issuer + live discovery check + scopes -->
            <div v-if="ssoForm.provider_type === 'oidc'" class="space-y-3 border-t border-border/40 pt-4">
              <p class="type-eyebrow">OIDC discovery</p>
              <div>
                <label class="type-label mb-1.5 block" :for="`${iv}-sso-issuer`">Issuer URL</label>
                <div class="flex items-center gap-2">
                  <input
                    :id="`${iv}-sso-issuer`"
                    v-model="ssoForm.issuer_url"
                    class="field-input"
                    placeholder="https://sso.example.com/realms/main"
                    required
                    @input="discoveryResult = null"
                  />
                  <UiButton
                    type="button"
                    variant="secondary"
                    size="sm"
                    class="shrink-0"
                    :disabled="discoveryLoading || !ssoForm.issuer_url.trim()"
                    title="Fetch the discovery document now"
                    @click="onDiscoveryCheck"
                  >
                    <RefreshCw class="h-3.5 w-3.5" :class="discoveryLoading && 'animate-spin'" />
                    Check
                  </UiButton>
                </div>
                <p class="type-meta mt-1 text-[11px]">
                  Read from issuer + /.well-known/openid-configuration
                </p>
              </div>
              <div v-if="discoveryResult" class="space-y-1.5">
                <p v-if="discoveryResult.ok" class="notice notice-success text-xs">
                  Discovery answered.
                  <template v-if="discoveryResult.issuer_reported">
                    Issuer reported:
                    <code class="font-mono">{{ discoveryResult.issuer_reported }}</code>.
                  </template>
                </p>
                <p v-else class="notice notice-danger text-xs">
                  {{ discoveryResult.error || "The discovery document could not be read." }}
                </p>
                <p
                  v-for="w in discoveryResult.warnings ?? []"
                  :key="w.field"
                  class="notice notice-warning text-xs"
                >
                  {{ w.field }}: {{ w.error }}
                </p>
              </div>
              <div>
                <label class="type-label mb-1.5 block" :for="`${iv}-sso-scopes`">Scopes (optional)</label>
                <input
                  :id="`${iv}-sso-scopes`"
                  v-model="ssoForm.scopes"
                  class="field-input"
                  placeholder="Leave blank for openid email profile"
                />
              </div>
            </div>

            <!-- Sign-in policy -->
            <div class="space-y-3 border-t border-border/40 pt-4">
              <p class="type-eyebrow">Sign-in policy</p>
              <div>
                <label class="type-label mb-1.5 block" :for="`${iv}-sso-domains`">Allowed email domains (optional)</label>
                <input
                  :id="`${iv}-sso-domains`"
                  v-model="ssoForm.allowed_email_domains"
                  class="field-input font-mono text-xs"
                  placeholder="corp.example"
                />
                <p class="type-meta mt-1 text-[11px]">
                  Comma separated; subdomains included. Narrows the global allowlist in Settings —
                  never widens it. Blank adds no restriction.
                </p>
              </div>
              <div>
                <label class="type-label mb-1.5 block" :for="`${iv}-sso-jit`">Auto-create accounts (JIT)</label>
                <select :id="`${iv}-sso-jit`" v-model="ssoForm.jit_mode" class="field-input">
                  <option value="inherit">Follow global setting</option>
                  <option value="on">Always (override global off)</option>
                  <option value="off">Never (override global on)</option>
                </select>
                <p class="type-meta mt-1 text-[11px]">
                  A first sign-in with a trusted email creates a local member. “Never” only
                  links existing accounts.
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
                  Keep the default where the provider reports a verified flag (GitHub, Google,
                  OIDC). Feishu reports none; WeChat has no email API.
                </p>
              </div>
            </div>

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
