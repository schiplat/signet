<script setup lang="ts">
import { AppWindow, ChevronRight, Fingerprint, Globe, KeyRound, Laptop, LogIn, LogOut, ShieldCheck, ShieldAlert, Smartphone, UserRound } from "@lucide/vue";
import { computed, onMounted, ref, watch } from "vue";
import { storeToRefs } from "pinia";
import { useAuthStore } from "@/stores/auth";
import PageHeader from "@/components/ui/PageHeader.vue";
import TablePagination from "@/components/ui/TablePagination.vue";
import {
  fetchMyActivity,
  fetchMyAlertSettings,
  fetchMyNotifications,
  markNotificationsRead,
  updateMyAlertSettings,
  type ActivityItem,
  type AlertSettings,
  type AppNotification,
} from "@/lib/api";
import UiButton from "@/components/ui/UiButton.vue";

type Summary = {
  last_login: { ip: string | null; browser: string | null; os: string | null; at: string } | null;
  active_sessions: number;
  totp_enabled: boolean;
  passkey_count: number;
  consent_count: number;
};

const auth = useAuthStore();
const { user: authUser } = storeToRefs(auth);

// Two tabs, per the approved layout: security status (what is true now, and the
// switches I own) / notifications & activity (what happened). The feed tab carries an
// unread badge so a new alert is visible without switching.
const activeTab = ref<"status" | "feed">("status");

// The credential rows open the dialogs the avatar menu owns, via TopNav's
// listener - the dialogs stay in one place and every view can reach them.
function openSecurity(target: "password" | "passkeys" | "sessions" | "apps") {
  // Dispatched on `document`, where TopNav listens: an event dispatched on
  // `window` has a propagation path of Window alone, and document listeners
  // never see it - which is exactly why these rows did nothing.
  document.dispatchEvent(new CustomEvent("signet:open-security", { detail: target }));
}

const loading = ref(true);
const error = ref("");
const items = ref<ActivityItem[]>([]);
const summary = ref<Summary | null>(null);
const total = ref(0);
const page = ref(1);
const pageSize = ref(20);

const ACTION_META: Record<string, { label: string; icon: typeof LogIn; tone: "ok" | "warn" | "danger" | "muted" }> = {
  "auth.login": { label: "Signed in", icon: LogIn, tone: "ok" },
  "auth.login_failed": { label: "Failed sign-in", icon: ShieldAlert, tone: "danger" },
  "auth.new_device": { label: "Signed in from a new device", icon: Smartphone, tone: "warn" },
  "auth.password_change": { label: "Changed password", icon: KeyRound, tone: "muted" },
  "me.profile_update": { label: "Updated profile", icon: UserRound, tone: "muted" },
  "mfa.enroll": { label: "Enabled two-factor auth", icon: ShieldAlert, tone: "ok" },
  "mfa.verify": { label: "Completed MFA verification", icon: ShieldAlert, tone: "muted" },
  "mfa.recovery_use": { label: "Used a recovery code", icon: KeyRound, tone: "warn" },
  "mfa.recovery_regen": { label: "Regenerated recovery codes", icon: KeyRound, tone: "muted" },
  "mfa.rebind": { label: "Rebound authenticator", icon: Smartphone, tone: "muted" },
  "mfa.passkey_enroll": { label: "Added a passkey", icon: KeyRound, tone: "ok" },
  "mfa.passkey_remove": { label: "Removed a passkey", icon: KeyRound, tone: "muted" },
  "oauth.consent_revoke": { label: "Revoked app access", icon: LogOut, tone: "muted" },
  "oauth.device_decision": {
    label: "Decided a device sign-in request",
    icon: Smartphone,
    tone: "warn",
  },
  "settings.cookie_domain_update": { label: "Changed cookie domain", icon: Globe, tone: "muted" },
};

const TONE_CLASS: Record<string, string> = {
  ok: "bg-emerald-500/10 text-emerald-700",
  warn: "bg-amber-500/10 text-amber-700",
  danger: "bg-destructive/10 text-destructive",
  muted: "bg-muted/40 text-muted-foreground",
};

function metaFor(action: string) {
  return ACTION_META[action] ?? { label: action, icon: LogIn, tone: "muted" as const };
}

function formatRelative(iso: string) {
  try {
    const d = new Date(iso);
    const diff = Date.now() - d.getTime();
    if (diff < 60_000) return "just now";
    if (diff < 3_600_000) return `${Math.floor(diff / 60_000)}m ago`;
    if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)}h ago`;
    return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  } catch {
    return iso;
  }
}

const pageCount = computed(() => Math.max(1, Math.ceil(total.value / pageSize.value)));
const rangeLabel = computed(() => {
  if (total.value === 0) return "0 results";
  const start = (page.value - 1) * pageSize.value + 1;
  const end = Math.min(page.value * pageSize.value, total.value);
  return `${start}–${end} of ${total.value}`;
});

async function load() {
  loading.value = true;
  error.value = "";
  try {
    const res = await fetchMyActivity({ page: page.value, page_size: pageSize.value });
    items.value = res.items;
    summary.value = res.summary;
    total.value = res.total;
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Failed to load activity";
  } finally {
    loading.value = false;
  }
}

watch([page, pageSize], load);

// ── Account alerts ────────────────────────────────────────────────────────
//
// The person's own preferences: the account-side alerts are theirs to switch,
// the instance master switch is not (it is reported, and an administrator
// changes it under Settings -> Security alerts).

const alertSettings = ref<AlertSettings | null>(null);
const alertDraft = ref<Record<string, boolean>>({});
const alertSaving = ref(false);
const alertSaved = ref(false);
const alertError = ref("");
const showAdvancedAlerts = ref(false);

async function loadAlerts() {
  try {
    const res = await fetchMyAlertSettings();
    alertSettings.value = res;
    alertDraft.value = Object.fromEntries(res.alerts.map((a) => [a.key, a.enabled]));
  } catch {
    /* the section shows its own error on save; a read failure leaves it out */
  }
}

const prominentAlerts = computed(
  () => alertSettings.value?.alerts.filter((a) => a.prominent) ?? [],
);
const advancedAlerts = computed(
  () => alertSettings.value?.alerts.filter((a) => !a.prominent) ?? [],
);
const advancedOffCount = computed(
  () => advancedAlerts.value.filter((a) => !alertDraft.value[a.key]).length,
);
// Takeover signals the account cannot silence. They may span both the
// prominent and the advanced fold, so they are counted everywhere they render.
const mandatoryCount = computed(
  () => alertSettings.value?.alerts.filter((a) => a.mandatory).length ?? 0,
);
const offMandatoryCount = computed(
  () => alertSettings.value?.alerts.filter((a) => a.mandatory && !a.enabled).length ?? 0,
);
const alertsDirty = computed(() => {
  const current = alertSettings.value;
  if (!current) return false;
  return current.alerts.some((a) => (alertDraft.value[a.key] ?? a.enabled) !== a.enabled);
});

function setAlert(key: string, on: boolean) {
  alertDraft.value = { ...alertDraft.value, [key]: on };
}

async function onSaveAlerts() {
  alertError.value = "";
  alertSaved.value = false;
  alertSaving.value = true;
  try {
    const res = await updateMyAlertSettings({
      alerts: Object.entries(alertDraft.value).map(([key, enabled]) => ({ key, enabled })),
    });
    alertSettings.value = res;
    alertDraft.value = Object.fromEntries(res.alerts.map((a) => [a.key, a.enabled]));
    alertSaved.value = true;
  } catch (e) {
    alertError.value = e instanceof Error ? e.message : "Could not save the alert settings";
  } finally {
    alertSaving.value = false;
  }
}

// ── Notification history ─────────────────────────────────────────────────

const notifications = ref<AppNotification[]>([]);
const notifTotal = ref(0);
const notifUnread = ref(0);
const notifPage = ref(1);
const notifPageSize = ref(20);
const notifLoading = ref(false);

const notifPageCount = computed(() => Math.max(1, Math.ceil(notifTotal.value / notifPageSize.value)));
const notifRange = computed(() => {
  if (notifTotal.value === 0) return "0";
  const start = (notifPage.value - 1) * notifPageSize.value + 1;
  const end = Math.min(notifPage.value * notifPageSize.value, notifTotal.value);
  return `${start}–${end} of ${notifTotal.value}`;
});

async function loadNotifications() {
  notifLoading.value = true;
  try {
    const res = await fetchMyNotifications({ page: notifPage.value, page_size: notifPageSize.value });
    notifications.value = res.items;
    notifTotal.value = res.total;
    notifUnread.value = res.unread;
  } catch {
    /* the section shows what it has; a failed poll is retried on navigation */
  } finally {
    notifLoading.value = false;
  }
}

async function onMarkAllRead() {
  try {
    const res = await markNotificationsRead({ all: true });
    notifUnread.value = res.unread;
    notifications.value = notifications.value.map((n) => ({ ...n, read: true }));
  } catch {
    /* reload on next navigation */
  }
}

watch(notifPage, loadNotifications);

onMounted(load);
onMounted(loadAlerts);
onMounted(loadNotifications);
</script>

<template>
  <div class="space-y-6">
    <PageHeader
      title="My security"
      description="A personal view of your account security and recent activity."
    />

    <p v-if="error" class="field-error">{{ error }}</p>

    <!-- Underline tabs; the notifications tab carries an unread badge. -->
    <div class="border-b border-border/60" role="tablist" aria-label="My security sections">
      <div class="flex gap-6 px-1">
        <button
          id="tab-security-status"
          role="tab"
          type="button"
          :aria-selected="activeTab === 'status'"
          :aria-controls="`panel-security-status`"
          class="relative -mb-px flex items-center gap-2 border-b-2 pb-2.5 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"
          :class="activeTab === 'status'
            ? 'border-foreground text-foreground'
            : 'border-transparent text-muted-foreground hover:text-foreground'"
          @click="activeTab = 'status'"
        >
          Security status
        </button>
        <button
          id="tab-security-feed"
          role="tab"
          type="button"
          :aria-selected="activeTab === 'feed'"
          :aria-controls="`panel-security-feed`"
          class="relative -mb-px flex items-center gap-2 border-b-2 pb-2.5 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"
          :class="activeTab === 'feed'
            ? 'border-foreground text-foreground'
            : 'border-transparent text-muted-foreground hover:text-foreground'"
          @click="activeTab = 'feed'"
        >
          Notifications & activity
          <span
            v-if="notifUnread > 0"
            class="chip chip-danger tabular-nums"
            :title="`${notifUnread} unread notification(s)`"
          >
            {{ notifUnread > 99 ? "99+" : notifUnread }}
          </span>
        </button>
      </div>
    </div>

    <!-- ── Tab 1: Security status (what is true now + the switches I own) ── -->
    <div
      v-show="activeTab === 'status'"
      role="tabpanel"
      id="panel-security-status"
      aria-labelledby="tab-security-status"
      class="space-y-6"
    >
      <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div class="surface-card p-5">
          <div class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <p class="type-eyebrow">Last sign-in</p>
              <p class="mt-2 truncate text-lg font-semibold tracking-tight">
                <template v-if="loading">—</template>
                <template v-else-if="summary?.last_login">{{ formatRelative(summary.last_login.at) }}</template>
                <template v-else>Never</template>
              </p>
              <p class="type-meta mt-1.5 truncate">
                <template v-if="!loading && summary?.last_login">
                  {{ [summary.last_login.browser, summary.last_login.os].filter(Boolean).join(" · ") || "—" }}
                </template>
                <template v-else-if="!loading">No sign-ins yet</template>
              </p>
            </div>
            <span class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-muted/40 text-muted-foreground">
              <LogIn class="h-4 w-4" />
            </span>
          </div>
        </div>

        <div class="surface-card p-5">
          <div class="flex items-start justify-between gap-3">
            <div>
              <p class="type-eyebrow">Active sessions</p>
              <p class="mt-2 text-lg font-semibold tracking-tight">
                <template v-if="loading">—</template>
                <template v-else>{{ summary?.active_sessions ?? 0 }}</template>
              </p>
              <p class="type-meta mt-1.5">Devices currently signed in</p>
            </div>
            <span class="flex h-9 w-9 items-center justify-center rounded-lg bg-muted/40 text-muted-foreground">
              <Laptop class="h-4 w-4" />
            </span>
          </div>
        </div>

        <div class="surface-card p-5">
          <div class="flex items-start justify-between gap-3">
            <div>
              <p class="type-eyebrow">Two-factor auth</p>
              <p class="mt-2 text-lg font-semibold tracking-tight">
                <template v-if="loading">—</template>
                <template v-else-if="summary?.totp_enabled">Enabled</template>
                <template v-else>Not set up</template>
              </p>
              <p class="type-meta mt-1.5">{{ summary?.passkey_count ?? 0 }} passkey(s) enrolled</p>
            </div>
            <span
              class="flex h-9 w-9 items-center justify-center rounded-lg"
              :class="summary?.totp_enabled ? 'bg-emerald-500/10 text-emerald-700' : 'bg-muted/40 text-muted-foreground'"
            >
              <ShieldCheck class="h-4 w-4" />
            </span>
          </div>
        </div>

        <div class="surface-card p-5">
          <div class="flex items-start justify-between gap-3">
            <div>
              <p class="type-eyebrow">Connected apps</p>
              <p class="mt-2 text-lg font-semibold tracking-tight">
                <template v-if="loading">—</template>
                <template v-else>{{ summary?.consent_count ?? 0 }}</template>
              </p>
              <p class="type-meta mt-1.5">OAuth authorizations granted</p>
            </div>
            <span class="flex h-9 w-9 items-center justify-center rounded-lg bg-muted/40 text-muted-foreground">
              <AppWindow class="h-4 w-4" />
            </span>
          </div>
        </div>
      </div>

      <!-- Credentials & devices: each row opens its management dialog (shared with the top-bar account menu). -->
      <section class="surface-card overflow-hidden">
        <div class="border-b border-border/40 px-5 py-3">
          <h2 class="text-sm font-semibold tracking-tight">Credentials & devices</h2>
          <p class="type-meta mt-0.5 text-xs">Changes take effect immediately and are audited.</p>
        </div>
        <ul class="divide-y divide-border/40">
          <li>
            <button
              type="button"
              class="flex w-full items-center gap-3 px-5 py-3.5 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"
              @click="openSecurity('password')"
            >
              <span class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-muted/40 text-muted-foreground">
                <KeyRound class="h-4 w-4" />
              </span>
              <span class="min-w-0 flex-1">
                <span class="block text-sm font-medium">Login password</span>
                <span class="type-meta mt-0.5 block text-xs">Changing it signs out your other sessions</span>
              </span>
              <ChevronRight class="h-4 w-4 shrink-0 text-muted-foreground" />
            </button>
          </li>
          <li>
            <button
              type="button"
              class="flex w-full items-center gap-3 px-5 py-3.5 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"
              @click="openSecurity('passkeys')"
            >
              <span
                class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
                :class="summary?.passkey_count ? 'bg-emerald-500/10 text-emerald-700' : 'bg-muted/40 text-muted-foreground'"
              >
                <Fingerprint class="h-4 w-4" />
              </span>
              <span class="min-w-0 flex-1">
                <span class="block text-sm font-medium">Passkeys</span>
                <span class="type-meta mt-0.5 block text-xs">{{ summary?.passkey_count ?? 0 }} enrolled</span>
              </span>
              <ChevronRight class="h-4 w-4 shrink-0 text-muted-foreground" />
            </button>
          </li>
          <li>
            <button
              type="button"
              class="flex w-full items-center gap-3 px-5 py-3.5 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"
              @click="openSecurity('sessions')"
            >
              <span class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-muted/40 text-muted-foreground">
                <Laptop class="h-4 w-4" />
              </span>
              <span class="min-w-0 flex-1">
                <span class="block text-sm font-medium">Active sessions</span>
                <span class="type-meta mt-0.5 block text-xs">{{ summary?.active_sessions ?? 0 }} devices signed in</span>
              </span>
              <ChevronRight class="h-4 w-4 shrink-0 text-muted-foreground" />
            </button>
          </li>
          <li>
            <button
              type="button"
              class="flex w-full items-center gap-3 px-5 py-3.5 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"
              @click="openSecurity('apps')"
            >
              <span class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-muted/40 text-muted-foreground">
                <AppWindow class="h-4 w-4" />
              </span>
              <span class="min-w-0 flex-1">
                <span class="block text-sm font-medium">Authorized apps</span>
                <span class="type-meta mt-0.5 block text-xs">{{ summary?.consent_count ?? 0 }} granted</span>
              </span>
              <ChevronRight class="h-4 w-4 shrink-0 text-muted-foreground" />
            </button>
          </li>
        </ul>
      </section>

      <!-- Sign-in alerts: account-side preferences (advanced fold, count exposed). -->
      <section v-if="alertSettings" class="surface-card space-y-5 p-6">
        <div>
          <h2 class="text-sm font-semibold tracking-tight">Sign-in alerts</h2>
          <p class="mt-1 text-xs text-muted-foreground">
            Which account events send a message to {{ authUser?.email ?? "your address" }}.
            An administrator controls the instance-wide switch and the administrator alerts under
            Settings → Security alerts.
            <span v-if="mandatoryCount > 0" class="text-foreground">
              {{ mandatoryCount }} takeover-related alerts are always on<template
                v-if="offMandatoryCount > 0"
              >
                — {{ offMandatoryCount }} of them are still off from before and will resume.
              </template>
            </span>
          </p>
        </div>

        <p v-if="!alertSettings.smtp_configured" class="notice notice-warning text-xs">
          This instance has no email relay configured, so alerts are only written to the log.
        </p>
        <p v-else-if="!alertSettings.enabled" class="notice notice-warning text-xs">
          An administrator has switched all security alerts off for this instance; nothing below is
          being delivered.
        </p>

        <ul :class="['divide-y divide-border/40 rounded-xl border border-border', alertSettings.enabled ? '' : 'opacity-50']">
          <li v-for="a in prominentAlerts" :key="a.key" class="flex items-start gap-3 px-4 py-3">
            <input
              :id="`my-alert-${a.key}`"
              type="checkbox"
              class="mt-0.5 rounded"
              :checked="a.mandatory ? true : alertDraft[a.key]"
              :disabled="!alertSettings.enabled || a.mandatory"
              @change="setAlert(a.key, ($event.target as HTMLInputElement).checked)"
            />
            <label :for="`my-alert-${a.key}`" class="min-w-0">
              <span class="flex items-center gap-2 text-sm font-medium">
                {{ a.label }}
                <span
                  v-if="a.mandatory"
                  class="chip chip-info"
                  title="Takeover signals are always delivered; this switch cannot turn them off"
                >
                  Always on
                </span>
              </span>
              <span class="mt-0.5 block text-xs text-muted-foreground">{{ a.description }}</span>
            </label>
          </li>
        </ul>

        <div v-if="advancedAlerts.length" class="rounded-xl border border-border">
          <button
            type="button"
            class="flex w-full items-center justify-between gap-3 px-4 py-3 text-left"
            :aria-expanded="showAdvancedAlerts"
            @click="showAdvancedAlerts = !showAdvancedAlerts"
          >
            <span class="flex items-center gap-2 text-sm font-medium">
              <ChevronRight
                class="h-4 w-4 text-muted-foreground transition-transform"
                :class="showAdvancedAlerts ? 'rotate-90' : ''"
              />
              Advanced
              <span class="type-meta">· {{ advancedAlerts.length }}</span>
              <span v-if="advancedOffCount > 0" class="chip chip-warning">
                {{ advancedOffCount }} off
              </span>
            </span>
            <span class="type-meta">{{ showAdvancedAlerts ? "Hide" : "Show" }}</span>
          </button>
          <ul
            v-if="showAdvancedAlerts"
            :class="['divide-y divide-border/40 border-t border-border/40', alertSettings.enabled ? '' : 'opacity-50']"
          >
            <li v-for="a in advancedAlerts" :key="a.key" class="flex items-start gap-3 px-4 py-3">
              <input
                :id="`my-alert-${a.key}`"
                type="checkbox"
                class="mt-0.5 rounded"
                :checked="a.mandatory ? true : alertDraft[a.key]"
                :disabled="!alertSettings.enabled || a.mandatory"
                @change="setAlert(a.key, ($event.target as HTMLInputElement).checked)"
              />
              <label :for="`my-alert-${a.key}`" class="min-w-0">
                <span class="flex items-center gap-2 text-sm font-medium">
                  {{ a.label }}
                  <span
                    v-if="a.mandatory"
                    class="chip chip-info"
                    title="Takeover signals are always delivered; this switch cannot turn them off"
                  >
                    Always on
                  </span>
                </span>
                <span class="mt-0.5 block text-xs text-muted-foreground">{{ a.description }}</span>
              </label>
            </li>
          </ul>
        </div>

        <p v-if="alertError" class="field-error">{{ alertError }}</p>

        <div class="flex items-center gap-3">
          <UiButton size="sm" :disabled="alertSaving || !alertsDirty" @click="onSaveAlerts">
            {{ alertSaving ? "Saving…" : "Save" }}
          </UiButton>
          <span v-if="alertSaved" class="text-xs text-muted-foreground">Saved</span>
        </div>
      </section>
    </div>

    <!-- ── Tab 2: Notifications & activity (what happened) ── -->
    <div
      v-show="activeTab === 'feed'"
      role="tabpanel"
      id="panel-security-feed"
      aria-labelledby="tab-security-feed"
      class="space-y-6"
    >
      <section class="space-y-3">
        <div class="flex items-center justify-between gap-3">
          <div>
            <h2 class="text-sm font-semibold tracking-tight">Notification history</h2>
            <p class="type-meta mt-1">
              Every security alert delivered to your account, in-app and by email.
              {{ notifUnread > 0 ? `${notifUnread} unread.` : "" }}
            </p>
          </div>
          <UiButton
            v-if="notifUnread > 0"
            size="sm"
            variant="ghost"
            @click="onMarkAllRead"
          >
            Mark all read
          </UiButton>
        </div>

        <section class="surface-card overflow-hidden">
          <div v-if="notifLoading" class="py-8 text-center text-sm text-muted-foreground">
            Loading…
          </div>
          <ul v-else-if="notifications.length" class="divide-y divide-border/40">
            <li
              v-for="n in notifications"
              :key="n.id"
              class="flex items-start justify-between gap-4 px-5 py-3"
              :class="n.read ? 'opacity-60' : ''"
            >
              <div class="min-w-0">
                <p class="flex items-center gap-2 text-sm font-medium">
                  <span
                    v-if="!n.read"
                    class="h-2 w-2 shrink-0 rounded-full bg-primary"
                    title="Unread"
                  />
                  {{ n.subject }}
                </p>
                <p class="type-meta mt-0.5 line-clamp-2 text-xs">{{ n.body }}</p>
              </div>
              <time class="shrink-0 type-meta text-xs" :title="n.created_at">
                {{ new Date(n.created_at).toLocaleString() }}
              </time>
            </li>
          </ul>
          <div v-else class="py-8 text-center text-sm text-muted-foreground">
            No notifications yet. Security alerts you have enabled appear here.
          </div>

          <TablePagination
            v-if="notifTotal > 0"
            v-model:page="notifPage"
            v-model:page-size="notifPageSize"
            :total="notifTotal"
            :page-count="notifPageCount"
            :range-label="notifRange"
          />
        </section>
      </section>

      <section class="space-y-3">
        <div>
          <h2 class="text-sm font-semibold tracking-tight">Recent activity</h2>
          <p class="type-meta mt-1">Your sign-ins and account/security actions.</p>
        </div>

        <div
          v-if="loading"
          class="surface-card overflow-hidden py-12 text-center text-sm text-muted-foreground"
        >
          Loading…
        </div>

        <section v-else class="surface-card overflow-hidden">
          <ul v-if="items.length" class="divide-y divide-border/40">
            <li
              v-for="it in items"
              :key="it.id"
              class="flex items-start justify-between gap-4 px-5 py-3.5"
            >
              <div class="flex min-w-0 items-start gap-3">
                <span
                  class="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
                  :class="TONE_CLASS[metaFor(it.action).tone]"
                >
                  <component :is="metaFor(it.action).icon" class="h-4 w-4" />
                </span>
                <div class="min-w-0">
                  <p class="text-sm font-medium">{{ metaFor(it.action).label }}</p>
                  <p class="type-meta mt-0.5 text-xs">
                    <template v-if="it.browser || it.os">
                      {{ [it.browser, it.os].filter(Boolean).join(" · ") }}
                      <template v-if="it.ip"> · {{ it.ip }}</template>
                    </template>
                    <template v-else-if="it.ip">{{ it.ip }}</template>
                    <template v-else>—</template>
                  </p>
                </div>
              </div>
              <time class="shrink-0 type-meta text-xs" :title="it.created_at">
                {{ new Date(it.created_at).toLocaleString() }}
              </time>
            </li>
          </ul>

          <div v-else class="py-12 text-center text-sm text-muted-foreground">
            No activity yet.
          </div>

          <TablePagination
            v-if="total > 0"
            v-model:page="page"
            v-model:page-size="pageSize"
            :total="total"
            :page-count="pageCount"
            :range-label="rangeLabel"
          />
        </section>
      </section>
    </div>
  </div>
</template>
