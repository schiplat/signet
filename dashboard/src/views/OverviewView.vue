<script setup lang="ts">
import {
  AlertTriangle,
  AppWindow,
  ArrowRight,
  ArrowUpRight,
  Check,
  Boxes,
  Compass,
  DoorOpen,
  Flame,
  Globe,
  Laptop,
  Monitor,
  MonitorSmartphone,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Terminal,
  UserRoundCog,
  Users,
  X,
} from "@lucide/vue";
import type { Component } from "vue";
import type { DirectoryConflict } from "@/lib/api";
import { computed, onMounted, ref, watch } from "vue";
import { RouterLink } from "vue-router";
import DonutChart from "@/components/ui/DonutChart.vue";
import HBarRank from "@/components/ui/HBarRank.vue";
import LoginTrendChart from "@/components/ui/LoginTrendChart.vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import UiButton from "@/components/ui/UiButton.vue";
import { useDialog } from "@/composables/useDialog";
import { useBrandingStore } from "@/stores/branding";
import { confirm } from "@/lib/confirm";
import {
  fetchAdminStats,
  fetchSecurityDetail,
  fetchSecuritySummary,
  fetchServerSettings,
  fetchSmtpSettings,
  listClients,
  listDirectoryConflicts,
  type AdminStats,
  type AdminClient,
  type NameCount,
  type SecurityDetail,
  type SecurityDetailRow,
  type SecuritySummary,
  type ServerSettings,
  type SmtpSettings,
  fetchFailedLogins,
  disableUser,
  revokeUserSessions,
  sendPasswordReset,
  type FailedLoginAccount,
} from "@/lib/api";
import { useAuthStore } from "@/stores/auth";

const branding = useBrandingStore();
const loading = ref(true);
const error = ref("");
const stats = ref<AdminStats | null>(null);
const failedLogins = ref<FailedLoginAccount[]>([]);
const security = ref<SecuritySummary | null>(null);

// --- first-run setup guide ------------------------------------------------
//
// Shown to administrators until they dismiss it. Every step is derived from
// data that already exists (issuer source, SMTP configuration, registered
// clients), so the guide never asks for the same value twice and cannot drift
// from the real state. Dismissal is per user and per browser: a guide is a
// convenience, not a deployment setting.
const auth = useAuthStore();
const serverSettings = ref<ServerSettings | null>(null);
const smtp = ref<SmtpSettings | null>(null);
const guideLoaded = ref(false);
const guideDismissed = ref(false);

const guideStorageKey = computed(
  () => `signet.getStarted.dismissed.${auth.user?.id ?? "anonymous"}`,
);

type GuideStatus = "done" | "warning" | "todo";

interface GuideStep {
  key: string;
  title: string;
  detail: string;
  status: GuideStatus;
  /// Required for a usable deployment. The guide cannot be dismissed while one
  /// of these is not `done`; email delivery is deliberately optional (a local
  /// trial has no relay and still works).
  required: boolean;
  to?: string;
  cta?: string;
}

const checkedAt = ref<Date | null>(null);

/// `localhost` plain http is a legitimate local trial; anything else on http is
/// a credential-in-the-clear warning rather than a hard error.
function isLocalHost(host: string) {
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

/// Validates the *saved* issuer rather than merely its presence: a value that
/// parses, matches the origin the admin is actually using, and uses https off
/// localhost. The API already rejects a malformed origin; this catches the
/// operational mismatch (dashboard on one URL, clients sent to another).
function checkIssuer(): { status: GuideStatus; detail: string } {
  const saved = serverSettings.value;
  if (!saved) {
    return {
      status: "warning",
      detail: "Could not read the issuer settings — open Settings to check them.",
    };
  }
  let parsed: URL;
  try {
    parsed = new URL(saved.issuer);
  } catch {
    return { status: "warning", detail: "The saved issuer is not a valid URL." };
  }
  const origin = window.location.origin;
  const trimmed = saved.issuer.replace(/\/$/, "");
  // localhost is a working value for a local trial and a broken one for every
  // client that is not on this machine — say so instead of calling it done.
  if (isLocalHost(parsed.hostname)) {
    return {
      status: "warning",
      detail: `${saved.issuer} is only reachable from this machine. Replace it with the address clients will use (for example https://sso.example.com) before connecting real applications.`,
    };
  }
  if (saved.source === "default") {
    return trimmed === origin
      ? {
          status: "done",
          detail: `Using the built-in default ${saved.issuer}, which matches this dashboard.`,
        }
      : {
          status: "todo",
          detail: `Still on the built-in default ${saved.issuer}, but this dashboard is opened as ${origin}. Set the public URL clients will use.`,
        };
  }
  if (parsed.protocol === "http:" && !isLocalHost(parsed.hostname)) {
    return {
      status: "warning",
      detail: `${saved.issuer} is plain http — sign-in traffic and cookies would travel unencrypted. Use https outside local development.`,
    };
  }
  if (trimmed !== origin) {
    return {
      status: "warning",
      detail: `Saved as ${saved.issuer}, but this dashboard is opened as ${origin}. Clients are sent to the saved issuer — confirm DNS and the reverse proxy point both at this instance.`,
    };
  }
  return {
    status: "done",
    detail: `Clients discover this server at ${saved.issuer}.`,
  };
}

/// Checks the parts a password-reset actually needs: a relay plus a From
/// address. `configured` alone can be true while a field is still empty.
function checkSmtp(): { status: GuideStatus; detail: string } {
  const saved = smtp.value;
  if (!saved) {
    return {
      status: "warning",
      detail: "Could not read the SMTP settings — open Settings to check them.",
    };
  }
  if (!saved.configured) {
    return {
      status: "todo",
      detail:
        "No relay configured: password reset and email verification cannot be delivered. Optional for a local trial.",
    };
  }
  if (!saved.host || !saved.from) {
    return {
      status: "warning",
      detail: "Mail is marked configured, but the relay host or From address is missing — reset mail will fail.",
    };
  }
  return {
    status: "done",
    detail: `Mail is sent through ${saved.host} as ${saved.from}.`,
  };
}

/// `n > 0` is not enough: a disabled client refuses sign-in, and a redirect URI
/// that is not http(s) can never complete a flow.
function checkClients(): { status: GuideStatus; detail: string } {
  if (clients.value.length === 0) {
    return {
      status: "todo",
      detail: "Sign-in only becomes useful once a client is registered with a redirect URI.",
    };
  }
  const enabled = clients.value.filter((c) => c.enabled);
  if (enabled.length === 0) {
    return {
      status: "warning",
      detail: `${clients.value.length} application(s) registered, but all are disabled — sign-in will be refused.`,
    };
  }
  const broken = enabled.find(
    (c) =>
      c.redirect_uris.length === 0 ||
      c.redirect_uris.some((u) => !/^https?:\/\//i.test(u) || u.includes("#")),
  );
  if (broken) {
    return {
      status: "warning",
      detail: `"${broken.client_name || broken.client_id}" has a redirect URI that is missing, not http(s), or carries a fragment.`,
    };
  }
  return {
    status: "done",
    detail: `${enabled.length} enabled application${enabled.length === 1 ? "" : "s"} with valid redirect URIs.`,
  };
}

const guideSteps = computed<GuideStep[]>(() => {
  const issuer = checkIssuer();
  const mail = checkSmtp();
  const client = checkClients();
  return [
    {
      key: "admin",
      title: "Administrator account",
      detail: `Signed in as ${auth.user?.email ?? "an administrator"}.`,
      status: "done",
      required: true,
    },
    {
      key: "issuer",
      title: "Public issuer",
      detail: issuer.detail,
      status: issuer.status,
      required: true,
      to: "/settings",
      cta: "Review issuer",
    },
    {
      key: "email",
      title: "Email delivery",
      detail: mail.detail,
      status: mail.status,
      required: false,
      to: "/settings",
      cta: "Configure SMTP",
    },
    {
      key: "client",
      title: "First application",
      detail: client.detail,
      status: client.status,
      required: true,
      to: "/clients",
      cta: "Register a client",
    },
    {
      key: "second-admin",
      title: "Second administrator",
      // Advisory, deliberately: one admin is a working deployment, but it is
      // also a single point of recovery. /setup opens exactly once per
      // instance, so a second administrator is the way back if the first is
      // lost — the guide's one recommendation that costs nothing today.
      detail:
        (stats.value?.users_admin ?? 0) > 1
          ? `${stats.value?.users_admin} administrator accounts exist; any of them can recover the instance.`
          : "Only one administrator exists. A second one is the recovery path if this account is ever lost.",
      status: (stats.value?.users_admin ?? 0) > 1 ? "done" : "warning",
      required: false,
      to: "/directory",
      cta: "Open Directory",
    },
  ];
});

const failedItems = computed(() => {
  const top = failedLogins.value.slice(0, 6);
  const rest = failedLogins.value.slice(6).reduce((sum, a) => sum + a.attempts, 0);
  const items = top.map((a) => ({
    name: a.actor_email ?? "(unknown account)",
    count: a.attempts,
  }));
  if (rest > 0) items.push({ name: "other accounts", count: rest });
  return items;
});

async function freezeFailedAccount(account: FailedLoginAccount) {
  if (!account.actor_user_id || !account.actor_email) return;
  if (
    !(await confirm({
      title: "Freeze this account?",
      message: `"${account.actor_email}" will be signed out everywhere and cannot sign in until an administrator unfreezes it.`,
      confirmText: "Freeze",
      danger: true,
    }))
  ) {
    return;
  }
  await disableUser(account.actor_user_id);
  failedLogins.value = failedLogins.value.filter(
    (a) => a.actor_user_id !== account.actor_user_id,
  );
}

async function sendResetToFailedAccount(account: FailedLoginAccount) {
  if (!account.actor_user_id || !account.actor_email) return;
  if (
    !(await confirm({
      title: "Send password reset link?",
      message: `A one-time link that sets a new password for "${account.actor_email}" will be generated. It expires in 30 minutes.`,
      confirmText: "Send",
    }))
  ) {
    return;
  }
  const res = await sendPasswordReset(account.actor_user_id);
  if (res.link) {
    void confirm({
      title: "Copy this one-time link",
      message: `No SMTP relay is configured, so the link is shown here. Pass it to ${account.actor_email} over a channel you trust.\n\n${res.link}`,
      confirmText: "Done",
    });
  } else {
    void confirm({
      title: "Reset link sent",
      message: `A one-time link was emailed to ${account.actor_email}.`,
      confirmText: "Done",
    });
  }
}

async function revokeFailedAccountSessions(account: FailedLoginAccount) {
  if (!account.actor_user_id) return;
  await revokeUserSessions(account.actor_user_id);
  failedLogins.value = failedLogins.value.filter(
    (a) => a.actor_user_id !== account.actor_user_id,
  );
}

const guideDone = computed(() => guideSteps.value.filter((s) => s.status === "done").length);
const guideRequiredPending = computed(
  () => guideSteps.value.filter((s) => s.required && s.status !== "done").length,
);
const guideCanDismiss = computed(() => guideRequiredPending.value === 0);
const guideWarnings = computed(
  () => guideSteps.value.filter((s) => s.status === "warning").length,
);
const guideAllDone = computed(() => guideDone.value === guideSteps.value.length);
const showGuide = computed(
  () => auth.isAdmin && guideLoaded.value && !guideDismissed.value,
);
const checkedLabel = computed(() =>
  checkedAt.value
    ? `Checked ${checkedAt.value.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`
    : "",
);

function statusColor(status: GuideStatus) {
  return status === "done"
    ? "hsl(152 42% 42%)"
    : status === "warning"
      ? "hsl(38 92% 45%)"
      : "hsl(215 14% 82%)";
}

function statusLabel(status: GuideStatus) {
  return status === "done" ? "Done" : status === "warning" ? "Needs attention" : "To do";
}


function readGuideDismissed() {
  try {
    guideDismissed.value = localStorage.getItem(guideStorageKey.value) === "1";
  } catch {
    guideDismissed.value = false;
  }
}

function dismissGuide() {
  // Required work first: a guide that can be dismissed while sign-in is still
  // broken is a guide that will never be finished.
  if (!guideCanDismiss.value) return;
  guideDismissed.value = true;
  try {
    localStorage.setItem(guideStorageKey.value, "1");
  } catch {
    /* storage disabled: the guide simply returns next visit */
  }
}

function reopenGuide() {
  guideDismissed.value = false;
  try {
    localStorage.removeItem(guideStorageKey.value);
  } catch {
    /* ignore */
  }
}

async function loadGuide() {
  const [issuerRes, smtpRes] = await Promise.allSettled([
    fetchServerSettings(),
    fetchSmtpSettings(),
  ]);
  if (issuerRes.status === "fulfilled") serverSettings.value = issuerRes.value;
  if (smtpRes.status === "fulfilled") smtp.value = smtpRes.value;
  guideLoaded.value = true;
  checkedAt.value = new Date();
}

/// Re-reads everything the checks depend on, so "looks correct" is measured
/// against the server now rather than at page load.
async function recheckGuide() {
  guideLoaded.value = false;
  try {
    clients.value = await listClients();
  } catch {
    /* keep the previous list; the check reports what it has */
  }
  await loadGuide();
}

/** Chart range for the User logins trend (24h default, switched by KPI taps). */
const loginRange = ref<"24h" | "7d" | "30d">("24h");

// --- app (client) scope filter ---
const clients = ref<AdminClient[]>([]);
const clientFilter = ref(""); // "" = all apps; "(direct)" = unattributed sign-ins

const clientOptions = computed(() => [
  { value: "", label: "All apps" },
  { value: "(direct)", label: `${branding.name} (direct)` },
  ...clients.value.map((c) => ({
    value: c.client_id,
    label: c.client_id + (c.enabled ? "" : " (disabled)"),
  })),
]);

async function load() {
  loading.value = true;
  error.value = "";
  try {
    stats.value = await fetchAdminStats(clientFilter.value || undefined);

    failedLogins.value = (await fetchFailedLogins(24)).accounts;
    // The posture card is admin-facing but non-critical: a failure leaves the
    // previous summary (or nothing) instead of failing the whole page.
    try {
      security.value = await fetchSecuritySummary();
    } catch {
      /* keep the previous summary */
    }
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Failed to load overview";
  } finally {
    loading.value = false;
  }
}

// --- security posture --------------------------------------------------------
//
// Live counters next to the policy switches that explain them. What "calm"
// means is deliberately coarse: any rejected password or cooling-down lockout
// tints its tile amber; empty tiles read as the good state. The audit-chain
// figure is coverage only — `signet audit verify` is the verifier.
//
// Each tile opens the rows behind its number in a drill-down panel
// (`/admin/stats/security/detail?kind=`). The tiles are buttons, not links:
// the panel is a read-only view over live counters and closing it should
// return to the same page state.
const postureDetail = ref<SecurityDetail | null>(null);
const postureDetailKind = ref<SecurityDetail["kind"] | null>(null);
const postureDetailLoading = ref(false);
const postureDetailError = ref("");
const posturePanel = ref<HTMLElement | null>(null);
const postureA11y = useDialog(posturePanel, computed(() => postureDetailKind.value !== null));

async function openPostureDetail(kind: SecurityDetail["kind"]) {
  postureDetailKind.value = kind;
  postureDetail.value = null;
  postureDetailError.value = "";
  postureDetailLoading.value = true;
  try {
    postureDetail.value = await fetchSecurityDetail(kind);
  } catch (e) {
    postureDetailError.value = e instanceof Error ? e.message : "Failed to load detail";
  } finally {
    postureDetailLoading.value = false;
  }
}

function closePostureDetail() {
  postureDetailKind.value = null;
  postureDetail.value = null;
  postureDetailError.value = "";
}

/// The three column labels each kind's table carries: who the row is about,
/// what the counted value is, and when.
function postureDetailTitle(kind: SecurityDetail["kind"], col: "who" | "value" | "when") {
  const labels = {
    failed: { who: "Account", value: "Attempts", when: "Last seen" },
    locked: { who: "Account", value: "Locked until", when: "" },
    mfa: { who: "Account", value: "Enrolled", when: "" },
    sessions: { who: "Account", value: "Client IP", when: "Last seen" },
  } as const;
  return labels[kind][col];
}

function postureDetailValue(kind: SecurityDetail["kind"], row: SecurityDetailRow) {
  switch (kind) {
    case "failed":
      return row.attempts ?? 0;
    case "locked":
      return row.locked_until ? new Date(row.locked_until).toLocaleString() : "—";
    case "mfa":
      return "none";
    case "sessions":
      return row.ip ?? "—";
  }
}

/// Where a drill-down continues once it outgrows the panel. The list page
/// behind each link owns filtering, pagination and export — the panel's job is
/// to answer "what is this number", not to become a second list screen.
function postureDetailLink(kind: SecurityDetail["kind"]): string | null {
  switch (kind) {
    case "failed":
      return "/audit-logs?action=auth.login_failed";
    case "locked":
    case "mfa":
      return "/directory";
    case "sessions":
      return "/directory";
  }
}

function postureDetailLinkLabel(kind: SecurityDetail["kind"]): string {
  switch (kind) {
    case "failed":
      return "Open in Audit logs";
    case "locked":
    case "mfa":
      return "Open Directory";
    case "sessions":
      return "Open Directory";
  }
}

function postureDetailWhen(_kind: SecurityDetail["kind"], row: SecurityDetailRow) {
  const iso = row.last_seen ?? row.last_seen_at ?? null;
  return iso ? new Date(iso).toLocaleString() : "—";
}

const postureTiles = computed(() => {
  const s = security.value;
  return [
    {
      key: "failed",
      eyebrow: "Failed sign-ins",
      value: fmt(s?.failed_logins_7d),
      meta: "last 7 days",
      warn: (s?.failed_logins_7d ?? 0) > 0,
      kind: "failed" as SecurityDetail["kind"],
    },
    {
      key: "locked",
      eyebrow: "Locked accounts",
      value: fmt(s?.locked_accounts),
      meta: "cooling down",
      warn: (s?.locked_accounts ?? 0) > 0,
      kind: "locked" as SecurityDetail["kind"],
    },
    {
      key: "mfa",
      eyebrow: "MFA coverage",
      value: `${fmt(s?.mfa_enabled_users)} / ${fmt(s?.users_active)}`,
      meta: "active users with a second factor",
      warn: false,
      kind: "mfa" as SecurityDetail["kind"],
    },
    {
      key: "sessions",
      eyebrow: "Active sessions",
      value: fmt(s?.active_sessions),
      meta: "unexpired dashboard sessions",
      warn: false,
      kind: "sessions" as SecurityDetail["kind"],
    },
  ];
});

interface PostureChip {
  key: string;
  label: string;
  tone: "success" | "info" | "warning" | "danger";
}

const postureChips = computed<PostureChip[]>(() => {
  const s = security.value;
  if (!s) return [];
  const chips: PostureChip[] = [
    s.mfa_required_global
      ? { key: "mfa", label: "MFA enforced", tone: "success" }
      : { key: "mfa", label: "MFA optional", tone: "info" },
    s.password_max_age_days > 0
      ? { key: "maxage", label: `password max age ${s.password_max_age_days}d`, tone: "info" }
      : { key: "maxage", label: "password max age off", tone: "info" },
    s.captcha_enabled
      ? { key: "captcha", label: "CAPTCHA on", tone: "success" }
      : { key: "captcha", label: "CAPTCHA off", tone: "warning" },
    s.audit_chain_rows > 0
      ? { key: "chain", label: `audit chain ${s.audit_chain_rows} rows`, tone: "success" }
      : { key: "chain", label: "audit chain empty", tone: "info" },
  ];
  if ((s.must_change_password ?? 0) > 0) {
    chips.push({
      key: "pending",
      label: `${s.must_change_password} awaiting password change`,
      tone: "warning",
    });
  }
  return chips;
});

// --- directory sync conflicts ----------------------------------------------
// A small event feed, only when something is waiting; the sync page owns the
// decisions themselves.
const syncConflicts = ref(0);
const syncConflictItems = ref<DirectoryConflict[]>([]);

async function loadConflicts() {
  try {
    const list = await listDirectoryConflicts();
    syncConflictItems.value = [...list.conflicts].sort(
      (a, b) => new Date(b.last_seen_at).getTime() - new Date(a.last_seen_at).getTime(),
    );
    syncConflicts.value = list.conflicts.length;
  } catch {
    // The Overview must load for admins of instances without sync configured;
    // a failed probe simply shows nothing.
    syncConflictItems.value = [];
    syncConflicts.value = 0;
  }
}

/** Plain words for why an upstream entry is waiting for a decision. */
function conflictReason(c: DirectoryConflict): string {
  switch (c.kind) {
    case "duplicate_in_run":
      return `two upstream entries claim the same ${c.field}`;
    case "linked_change":
      return "the linked upstream identity changed";
    default:
      return `new entry — the ${c.field} "${c.value}" is already in use`;
  }
}

/** Relative age of a conflict, from its last sync sighting. */
function conflictAge(iso: string): string {
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

onMounted(async () => {
  void load();
  try {
    clients.value = await listClients();
  } catch {
    // Non-fatal: the filter dropdown just stays with the default options.
  }
  if (auth.isAdmin) {
    readGuideDismissed();
    void loadGuide();
    void loadConflicts();
  }
});

watch(clientFilter, () => {
  void load();
});

// --- stat card definitions (semantic hue + glyph per identity) ---
interface StatCard {
  key: string;
  eyebrow: string;
  value: string;
  meta: string;
  icon: Component;
  /** Semantic accent in the pastel band: indigo=people, violet=authority, amber=ops, green=apps. */
  hue: string;
  to?: string;
}

const statCards = computed<StatCard[]>(() => [
  {
    key: "users",
    eyebrow: "Users",
    value: fmt(stats.value?.users_total),
    meta: loading.value
      ? "Total accounts"
      : `${stats.value?.users_active ?? 0} active · ${stats.value?.users_disabled ?? 0} disabled`,
    icon: Users,
    hue: "219 85% 62%",
    to: "/users",
  },
  {
    key: "admins",
    eyebrow: "Admins",
    value: fmt(stats.value?.users_admin),
    meta: "Active administrators",
    icon: ShieldCheck,
    hue: "262 80% 68%",
  },
  {
    key: "managers",
    eyebrow: "Managers",
    value: fmt(stats.value?.users_manager),
    meta: "Active managers",
    icon: UserRoundCog,
    hue: "35 95% 60%",
  },
  {
    key: "clients",
    eyebrow: "Clients",
    value: fmt(stats.value?.clients_enabled),
    meta: loading.value ? "OIDC apps" : `of ${stats.value?.clients_total ?? 0} registered apps`,
    icon: Boxes,
    hue: "152 65% 48%",
    to: "/clients",
  },
]);

function fmt(v: number | undefined): string {
  if (loading.value) return "—";
  return String(v ?? 0);
}

// --- device portrait: browser / OS glyphs ---
// Unified pastel palette: every family sits in the same lightness band
// (L 62-70) with soft saturation (S 55-70), so the whole page reads as one
// airy tone regardless of hue.
const BROWSER_COLORS: Record<string, string> = {
  Chrome: "hsl(8 85% 66%)",
  Safari: "hsl(211 90% 68%)",
  Firefox: "hsl(27 95% 66%)",
  Edge: "hsl(189 80% 58%)",
  Opera: "hsl(340 80% 68%)",
  Unknown: "hsl(215 12% 72%)",
};

const OS_ICONS: Record<string, unknown> = {
  macOS: Laptop,
  Windows: Monitor,
  iOS: Smartphone,
  Android: Smartphone,
  Linux: Terminal,
  ChromeOS: Monitor,
};

function osIcons(items: NameCount[] | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const it of items ?? []) {
    out[it.name] = OS_ICONS[baseName(it.name)] ?? FALLBACK_ICON;
  }
  return out;
}
// Same pastel band as browsers (L 62-70, soft S) for tonal consistency.
const OS_COLORS: Record<string, string> = {
  macOS: "hsl(25 80% 68%)",
  Windows: "hsl(206 85% 66%)",
  iOS: "hsl(233 85% 72%)",
  Android: "hsl(142 60% 58%)",
  Linux: "hsl(262 75% 70%)",
  ChromeOS: "hsl(190 80% 60%)",
};

const FALLBACK_ICON = MonitorSmartphone;

const BROWSER_ICONS: Record<string, unknown> = {
  Chrome: Monitor,
  Firefox: Flame,
  Safari: Compass,
  Edge: Globe,
  Opera: Globe,
};

/** Strip a trailing version ("Chrome 128" -> "Chrome") for family lookup. */
const baseName = (name: string) => name.replace(/\s+\d+(\.\d+)*$/, "");

/** Deterministic hue for families outside the fixed tables (rare long tail). */
function tailColor(name: string): string {
  let h = 0;
  for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) % 360;
  return `hsl(${h} 65% 66%)`;
}

function browserIcons(items: NameCount[] | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const it of items ?? []) {
    out[it.name] = BROWSER_ICONS[baseName(it.name)] ?? FALLBACK_ICON;
  }
  return out;
}

function browserColors(items: NameCount[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const it of items ?? []) {
    const family = baseName(it.name);
    out[it.name] = BROWSER_COLORS[family] ?? (family === "Unknown" ? BROWSER_COLORS.Unknown : tailColor(family));
  }
  return out;
}

function osColors(items: NameCount[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const it of items ?? []) {
    const family = baseName(it.name);
    out[it.name] = OS_COLORS[family] ?? (family === "Unknown" ? BROWSER_COLORS.Unknown : tailColor(family));
  }
  return out;
}

function clientLabel(id: string | null): string {
  if (!id) return "";
  return id === "(direct)" ? `${branding.name} (direct)` : id;
}

function formatShortTime(iso: string) {
  try {
    const d = new Date(iso);
    const now = Date.now();
    const diff = now - d.getTime();
    if (diff < 60_000) return "just now";
    if (diff < 3_600_000) return `${Math.floor(diff / 60_000)}m ago`;
    if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)}h ago`;
    return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  } catch {
    return iso;
  }
}
</script>

<template>
  <div class="space-y-6">
    <PageHeader
      title="Overview"
      description="Global snapshot of Signet identity and connected applications."
    >
      <template #actions>
        <UiButton
          v-if="auth.isAdmin && guideLoaded && !showGuide && !guideAllDone"
          variant="ghost"
          size="sm"
          @click="reopenGuide"
        >
          Setup guide · {{ guideDone }}/{{ guideSteps.length }}
        </UiButton>
        <label class="flex items-center gap-2 text-xs text-muted-foreground">
          <Boxes class="h-3.5 w-3.5" />
          <span class="sr-only">Filter by app</span>
          <select
            v-model="clientFilter"
            class="field-input h-8 w-auto pl-2 pr-8 text-xs"
          >
            <option v-for="opt in clientOptions" :key="opt.value || 'all'" :value="opt.value">
              {{ opt.label }}
            </option>
          </select>
        </label>
      </template>
    </PageHeader>

    <section v-if="showGuide" class="surface-card overflow-hidden">
      <div class="flex items-start justify-between gap-4 px-5 pb-5 pt-6">
        <div class="min-w-0">
          <p class="text-[10px] font-semibold uppercase tracking-[0.14em] text-primary/70">
            First-run setup
          </p>
          <h2 class="mt-1.5 text-lg font-semibold tracking-tight">
            {{ guideAllDone ? "You're all set" : "Finish setting up Signet" }}
          </h2>
          <p class="mt-1.5 max-w-2xl text-[12px] leading-relaxed text-muted-foreground">
            {{
              guideAllDone
                ? "Every required check passes. Dismiss this guide — the same checks stay available from the header."
                : "Required steps are verified against the live configuration. The guide can be dismissed once they pass."
            }}
          </p>
        </div>

        <div class="flex shrink-0 items-start gap-1">
          <div class="pr-1 text-right">
            <p
              class="text-2xl font-semibold leading-none tabular-nums"
              :class="guideAllDone ? 'text-emerald-600' : 'text-foreground'"
            >
              {{ guideDone }}<span class="text-sm font-normal text-muted-foreground/60">/{{ guideSteps.length }}</span>
            </p>
            <p class="mt-1 text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
              complete
            </p>
          </div>
          <button
            type="button"
            class="-mr-1 rounded-xl p-1.5 text-muted-foreground transition-colors hover:bg-muted/40 hover:text-foreground disabled:cursor-not-allowed disabled:opacity-40"
            :disabled="!guideCanDismiss"
            :title="
              guideCanDismiss
                ? 'Hide the setup guide'
                : 'Finish the required steps before dismissing'
            "
            @click="dismissGuide"
          >
            <X class="h-4 w-4" />
          </button>
        </div>
      </div>

      <div class="px-5">
        <div class="flex h-1 w-full gap-1">
          <span
            v-for="step in guideSteps"
            :key="step.key"
            class="h-1 flex-1 rounded-full transition-colors duration-300"
            :style="{ background: statusColor(step.status) }"
          />
        </div>
        <div
          class="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground"
        >
          <span
            v-if="guideWarnings"
            class="inline-flex items-center gap-1 font-medium text-amber-600"
          >
            <AlertTriangle class="h-3 w-3" />
            {{ guideWarnings }} needs attention
          </span>
          <span v-if="checkedLabel" class="tabular-nums">{{ checkedLabel }}</span>
          <button
            type="button"
            class="font-medium text-muted-foreground transition-colors hover:text-foreground disabled:opacity-50"
            :disabled="!guideLoaded"
            @click="recheckGuide"
          >
            Re-check
          </button>
        </div>
      </div>

      <ul class="mt-4 space-y-1 px-2 pb-1">
        <li
          v-for="(step, i) in guideSteps"
          :key="step.key"
          class="flex items-start gap-3 rounded-xl px-3 py-2.5 transition-colors"
          :class="step.status === 'warning' ? 'bg-amber-500/10' : 'hover:bg-muted/40'"
        >
          <span
            class="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-lg text-[11px] font-semibold"
            :class="
              step.status === 'done'
                ? 'bg-emerald-500/10 text-emerald-700'
                : step.status === 'warning'
                  ? 'bg-amber-500/10 text-amber-700'
                  : 'bg-muted/40 text-muted-foreground'
            "
          >
            <Check v-if="step.status === 'done'" class="h-3.5 w-3.5" />
            <AlertTriangle v-else-if="step.status === 'warning'" class="h-3.5 w-3.5" />
            <template v-else>{{ i + 1 }}</template>
          </span>

          <div class="min-w-0 flex-1">
            <div class="flex flex-wrap items-center gap-x-2 gap-y-1">
              <p class="text-[13px] font-medium">{{ step.title }}</p>
              <span
                class="chip"
                :class="
                  step.status === 'done'
                    ? 'chip-success'
                    : step.status === 'warning'
                      ? 'chip-warning'
                      : 'bg-muted/40 text-muted-foreground'
                "
              >
                {{ statusLabel(step.status) }}
              </span>
              <span
                v-if="!step.required"
                class="text-[10px] uppercase tracking-[0.06em] text-muted-foreground/60"
              >
                optional
              </span>
            </div>
            <p class="mt-0.5 text-[12px] leading-relaxed text-muted-foreground">
              {{ step.detail }}
            </p>
          </div>

          <RouterLink
            v-if="step.status !== 'done' && step.to"
            :to="step.to"
            class="group mt-0.5 inline-flex shrink-0 items-center gap-1 text-[12px] font-medium text-foreground hover:underline"
          >
            {{ step.cta }}
            <ArrowRight class="h-3 w-3 transition-transform group-hover:translate-x-0.5" />
          </RouterLink>
        </li>
      </ul>

      <div class="flex flex-wrap items-center justify-between gap-2 px-5 pb-5 pt-2">
        <p class="text-[11px] text-muted-foreground">
          <template v-if="guideCanDismiss">
            Read-only checks. You can dismiss this guide.
          </template>
          <template v-else>
            Required steps must pass before this guide can be dismissed.
          </template>
        </p>
        <UiButton
          size="sm"
          variant="secondary"
          :disabled="!guideCanDismiss"
          :title="guideCanDismiss ? 'Hide the setup guide' : 'Finish the required steps first'"
          @click="dismissGuide"
        >
          Dismiss guide
        </UiButton>
      </div>
    </section>

    <p v-if="error" class="field-error">{{ error }}</p>

    <!-- Identity cards: semantic hue + glyph, arrow marks navigable cards. -->
    <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
      <component
        :is="card.to ? RouterLink : 'div'"
        v-for="card in statCards"
        :key="card.key"
        :to="card.to"
        class="surface-card group relative block py-6 px-5"
      >
        <div class="flex items-start justify-between gap-3">
          <div class="min-w-0">
            <p class="type-eyebrow">{{ card.eyebrow }}</p>
            <p class="mt-2 text-2xl font-semibold tracking-tight tabular-nums">{{ card.value }}</p>
            <p class="type-meta mt-1.5 truncate">{{ card.meta }}</p>
          </div>
          <span
            class="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg transition-colors"
            :style="{ background: `hsl(${card.hue} / 0.12)`, color: `hsl(${card.hue})` }"
          >
            <component :is="card.icon" class="h-5 w-5" />
          </span>
        </div>
        <ArrowUpRight
          v-if="card.to"
          class="absolute right-3 top-3 h-3.5 w-3.5 text-muted-foreground/0 transition-colors group-hover:text-muted-foreground"
        />
      </component>
    </div>

    <!-- Login trend + device portrait: headers live inside each card so the
         two cards top-align and nothing floats above the right card. -->
    <section class="grid gap-4 lg:grid-cols-5">
      <div class="surface-card flex flex-col px-5 py-6 lg:col-span-3">
        <LoginTrendChart v-if="!loading && stats?.login_trend?.length" v-model="loginRange" :points="stats.login_trend" :hours="stats.login_trend_24h ?? []" />
        <div v-else-if="loading" class="flex h-[240px] items-center justify-center text-sm text-muted-foreground">
          Loading…
        </div>
        <div v-else class="flex h-[240px] items-center justify-center text-sm text-muted-foreground">
          No login trend data
        </div>
      </div>

        <div class="surface-card px-5 py-6 lg:col-span-2">
          <div class="mb-4 flex items-center justify-between gap-3">
            <h2 class="flex items-center gap-2 text-sm font-semibold tracking-tight">
              <MonitorSmartphone class="h-4 w-4 text-muted-foreground" />
              Device portrait
            </h2>
            <span class="type-meta">Last 30 days</span>
          </div>
          <div v-if="loading" class="flex h-[210px] items-center justify-center text-sm text-muted-foreground">
            Loading…
          </div>
          <div v-else class="space-y-5">
            <DonutChart
              title="Browsers"
              :icon="Compass"
              :items="stats?.browsers ?? []"
              :icons="browserIcons(stats?.browsers)"
              :colors="browserColors(stats?.browsers)"
            />
            <DonutChart
              title="Operating systems"
              :icon="Laptop"
              :items="stats?.oses ?? []"
              :icons="osIcons(stats?.oses)"
              :colors="osColors(stats?.oses)"
            />
          </div>
        </div>
    </section>

    <!-- Security posture: live counters next to the policy switches that
         explain them. Empty/quiet tiles are the good state; the chips carry
         the colour, the numbers stay neutral. -->
    <section v-if="security" class="surface-card px-5 py-6">
      <div class="mb-4 flex items-center justify-between gap-3">
        <h2 class="flex items-center gap-2 text-sm font-semibold tracking-tight">
          <ShieldCheck class="h-4 w-4 text-muted-foreground" />
          Security posture
        </h2>
        <span class="type-meta">Live</span>
      </div>
      <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <button
          v-for="tile in postureTiles"
          :key="tile.key"
          type="button"
          class="group rounded-xl bg-muted/40 px-3 py-3 text-left transition-colors hover:bg-muted"
          @click="openPostureDetail(tile.kind)"
        >
          <p class="type-eyebrow flex items-center justify-between gap-2">
            {{ tile.eyebrow }}
            <ArrowUpRight
              class="h-3 w-3 shrink-0 text-muted-foreground/0 transition-colors group-hover:text-muted-foreground"
            />
          </p>
          <p class="mt-1.5 text-xl font-semibold tracking-tight tabular-nums">
            {{ tile.value }}
          </p>
          <p class="type-meta mt-1 flex items-center gap-1.5">
            <span
              v-if="tile.warn"
              class="inline-block h-1.5 w-1.5 rounded-full bg-amber-500"
            />
            {{ tile.meta }}
          </p>
        </button>
      </div>
      <div class="mt-4 flex flex-wrap gap-2">
        <span
          v-for="chip in postureChips"
          :key="chip.key"
          class="chip"
          :class="`chip-${chip.tone}`"
        >
          {{ chip.label }}
        </span>
      </div>
    </section>

    <!-- Failed sign-ins: the accounts absorbing rejected passwords, with the
         follow-up actions an incident needs. Always rendered for
         administrators: an empty card is itself the signal ("nothing absorbing
         rejected passwords right now"). -->
    <section class="surface-card px-5 py-6">
      <div class="mb-4 flex items-center justify-between">
        <h2 class="flex items-center gap-2 text-sm font-semibold tracking-tight">
          <ShieldAlert class="h-4 w-4 text-amber-500" />
          Failed sign-ins
        </h2>
        <span class="type-meta">Last 24 hours · by account</span>
      </div>
      <div v-if="failedLogins.length === 0" class="py-8 text-center">
        <p class="text-sm text-muted-foreground">
          No failed sign-ins in the last 24 hours.
        </p>
        <p class="type-meta mt-1">
          When rejected passwords land on an account, it shows up here with
          follow-up actions.
        </p>
      </div>
      <div v-else class="grid gap-6 lg:grid-cols-[320px_1fr]">
        <DonutChart
          title="Share by account"
          :icon="ShieldAlert"
          :items="failedItems"
          layout="stacked"
        />
        <div class="overflow-x-auto">
          <table class="w-full text-left text-sm">
            <thead>
              <tr class="border-b border-border/40">
                <th class="py-2 pr-4 font-medium">Account</th>
                <th class="py-2 pr-4 text-right font-medium">Attempts</th>
                <th class="py-2 pr-4 text-right font-medium">IPs</th>
                <th class="py-2 pr-4 font-medium">Last attempt</th>
                <th class="py-2 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="a in failedLogins"
                :key="a.actor_user_id ?? a.actor_email ?? 'unknown'"
                class="border-b border-border/40 last:border-0"
              >
                <td class="py-2 pr-4 font-medium">
                  {{ a.actor_email ?? "(unknown)" }}
                </td>
                <td class="py-2 pr-4 text-right tabular-nums">{{ a.attempts }}</td>
                <td class="py-2 pr-4 text-right tabular-nums">{{ a.distinct_ips }}</td>
                <td class="py-2 pr-4 type-meta">
                  {{ new Date(a.last_seen).toLocaleString() }}
                </td>
                <td class="py-2 text-right">
                  <div class="flex justify-end gap-1">
                    <UiButton
                      variant="ghost"
                      size="sm"
                      title="Revoke all sessions for this account"
                      @click="revokeFailedAccountSessions(a)"
                    >
                      Revoke sessions
                    </UiButton>
                    <UiButton
                      variant="ghost"
                      size="sm"
                      title="Send a one-time password reset link"
                      @click="sendResetToFailedAccount(a)"
                    >
                      Reset link
                    </UiButton>
                    <UiButton
                      v-if="auth.isAdmin && a.actor_user_id"
                      variant="ghost"
                      size="sm"
                      title="Freeze this account"
                      @click="freezeFailedAccount(a)"
                    >
                      Freeze
                    </UiButton>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
          <p class="type-meta mt-2">
            Actions need the administrator role; the full event trail lives in
            Audit logs (action `auth.login_failed`).
          </p>
        </div>
      </div>
    </section>

    <!-- Per-app ranking + recent logins -->
    <section class="grid gap-4 lg:grid-cols-5">
      <div class="surface-card px-5 py-6 lg:col-span-3">
        <div class="mb-4">
          <h2 class="flex items-center gap-2 text-sm font-semibold tracking-tight">
            <Boxes class="h-4 w-4 text-muted-foreground" />
            Logins by app
          </h2>
          <p class="type-meta mt-1">
            Sign-ins per app over the last 30 days (top 10) — bar = logins, Users = unique
            accounts.
          </p>
        </div>
        <div v-if="loading" class="flex h-[240px] items-center justify-center text-sm text-muted-foreground">
          Loading…
        </div>
        <HBarRank v-else :items="stats?.by_client ?? []" :direct-label="`${branding.name} (direct)`" />
      </div>

      <div class="surface-card flex flex-col overflow-hidden lg:col-span-2">
        <div class="flex shrink-0 items-center justify-between border-b border-border/40 px-5 py-4">
          <p class="text-xs font-semibold uppercase tracking-[0.06em] text-muted-foreground">
            Recent logins
          </p>
          <RouterLink
            to="/audit-logs"
            class="text-[11px] font-medium text-muted-foreground transition-colors hover:text-foreground"
          >
            View all →
          </RouterLink>
        </div>
        <div v-if="loading" class="py-10 text-center text-sm text-muted-foreground">Loading…</div>
        <div
          v-else-if="!stats?.recent_logins?.length"
          class="flex flex-1 items-center justify-center py-10 text-center text-sm text-muted-foreground"
        >
          No login events in the last 7 days
        </div>
        <ul v-else class="max-h-[300px] divide-y divide-border/40 overflow-y-auto">
          <li v-for="(row, idx) in stats.recent_logins" :key="idx" class="px-5 py-3">
            <div class="flex items-center justify-between gap-3">
              <p class="flex min-w-0 items-center gap-2">
                <span class="flex h-6 w-6 shrink-0 items-center justify-center rounded-lg bg-muted/40 text-muted-foreground">
                  <AppWindow v-if="row.client_id && row.client_id !== '(direct)'" class="h-3 w-3" />
                  <DoorOpen v-else class="h-3 w-3" />
                </span>
                <span class="min-w-0 truncate text-xs font-medium">{{ row.actor_email || "—" }}</span>
              </p>
              <p class="whitespace-nowrap text-[11px] text-muted-foreground">
                {{ formatShortTime(row.created_at) }}
              </p>
            </div>
            <p class="mt-1 flex flex-wrap items-center gap-x-2 pl-8 font-mono text-[11px] text-muted-foreground">
              <span>{{ [row.ip, row.browser, row.os].filter(Boolean).join(" · ") || "—" }}</span>
              <span
                v-if="clientLabel(row.client_id)"
                class="rounded-lg bg-primary/10 px-2 py-px font-sans text-[10px] font-medium not-italic text-primary"
              >
                {{ clientLabel(row.client_id) }}
              </span>
            </p>
          </li>
        </ul>
        <div class="shrink-0 border-t border-border/40 px-5 py-3.5 text-center">
          <RouterLink
            to="/audit-logs"
            class="text-[11px] font-medium text-muted-foreground transition-colors hover:text-foreground"
          >
            Open audit logs
          </RouterLink>
        </div>
      </div>
    </section>

    <!-- Directory sync has entries waiting for a decision: a small event
         feed at the foot of the page — newest first, three visible — while
         the sync page stays the one place decisions are made. -->
    <section v-if="syncConflicts > 0" class="surface-card px-5 py-6">
      <div class="mb-4 flex items-center justify-between gap-3">
        <h2 class="flex items-center gap-2 text-sm font-semibold tracking-tight">
          <AlertTriangle class="h-4 w-4 shrink-0 text-amber-600" />
          Directory sync
          <span class="chip chip-warning tabular-nums">
            {{ syncConflicts }} {{ syncConflicts === 1 ? "decision" : "decisions" }} waiting
          </span>
        </h2>
        <RouterLink
          to="/directory-sync"
          class="flex shrink-0 items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
        >
          Review
          <ArrowRight class="h-3 w-3" />
        </RouterLink>
      </div>
      <div class="space-y-1">
        <RouterLink
          v-for="c in syncConflictItems.slice(0, 3)"
          :key="c.id"
          to="/directory-sync"
          class="block rounded-xl px-2.5 py-2 transition-colors hover:bg-muted/40"
        >
          <div class="flex items-baseline justify-between gap-3">
            <p class="flex min-w-0 items-center gap-2 text-[13px] font-medium">
              <span class="h-2 w-2 shrink-0 rounded-full bg-amber-500" />
              <span class="truncate">{{ c.entry_display_name || c.entry_email }}</span>
            </p>
            <span class="shrink-0 text-[11px] tabular-nums text-muted-foreground">
              {{ conflictAge(c.last_seen_at) }}
            </span>
          </div>
          <p class="mt-0.5 truncate pl-4 text-[11px] text-muted-foreground">
            {{ conflictReason(c) }} · source {{ c.source }}
          </p>
        </RouterLink>
        <RouterLink
          v-if="syncConflicts > 3"
          to="/directory-sync"
          class="block rounded-xl px-2.5 py-2 text-[11px] text-muted-foreground transition-colors hover:bg-muted/40"
        >
          + {{ syncConflicts - 3 }} more on the Directory sync page
        </RouterLink>
      </div>
    </section>
  </div>

  <!-- Posture drill-down: the rows behind one tile's number. Read-only, in the
       shared modal recipe; the close returns to the same page state. -->
  <Teleport to="body">
    <div v-if="postureDetailKind" class="fixed inset-0 z-50 flex items-center justify-center">
      <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="closePostureDetail()" />
      <div
        ref="posturePanel"
        role="dialog"
        aria-modal="true"
        :aria-label="postureDetail?.title ?? 'Security posture detail'"
        tabindex="-1"
        class="relative z-10 mx-4 max-h-[85vh] w-full max-w-2xl overflow-y-auto surface-card p-6 focus:outline-none"
        @keydown="postureA11y.onKeydown"
        @keydown.esc="closePostureDetail()"
      >
        <div class="mb-4 flex items-center justify-between gap-3">
          <h3 class="text-[15px] font-semibold">
            {{ postureDetail?.title ?? "Security posture detail" }}
          </h3>
          <button
            type="button"
            class="inline-flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground transition-colors hover:bg-muted/40 hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/30"
            aria-label="Close"
            @click="closePostureDetail()"
          >
            <X class="h-4 w-4" />
          </button>
        </div>

        <p v-if="postureDetailError" class="field-error">{{ postureDetailError }}</p>
        <div v-else-if="postureDetailLoading" class="py-10 text-center text-sm text-muted-foreground">
          Loading…
        </div>
        <div
          v-else-if="!postureDetail?.rows.length"
          class="py-10 text-center text-sm text-muted-foreground"
        >
          Nothing here — the calm state.
        </div>
        <div v-else class="overflow-x-auto">
          <table class="w-full text-sm">
            <thead>
              <tr class="border-b border-border/40 text-left text-[11px] uppercase tracking-[0.04em] text-muted-foreground/80">
                <th class="px-5 py-2.5 font-medium">{{ postureDetailTitle(postureDetail.kind, "who") }}</th>
                <th class="px-5 py-2.5 text-right font-medium">{{ postureDetailTitle(postureDetail.kind, "value") }}</th>
                <th class="px-5 py-2.5 text-right font-medium">{{ postureDetailTitle(postureDetail.kind, "when") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="(row, idx) in postureDetail.rows"
                :key="row.session_id ?? row.user_id ?? idx"
                class="border-b border-border/40 last:border-0"
              >
                <td class="max-w-[22rem] px-5 py-3">
                  <div class="break-all text-xs font-medium">{{ row.email ?? "(unknown)" }}</div>
                  <div class="text-xs text-muted-foreground">{{ row.role ?? "" }}</div>
                </td>
                <td class="whitespace-nowrap px-5 py-3 text-right font-mono text-xs tabular-nums">
                  {{ postureDetailValue(postureDetail.kind, row) }}
                </td>
                <td class="whitespace-nowrap px-5 py-3 text-right type-meta">
                  {{ postureDetailWhen(postureDetail.kind, row) }}
                </td>
              </tr>
            </tbody>
          </table>
          <!-- The cap has to read as a fraction of the real number: "first 200"
               next to a counter saying 12,400 reads as "there are 200". -->
          <div class="mt-3 flex flex-wrap items-center justify-between gap-3 border-t border-border/40 pt-3">
            <p class="type-meta">
              {{ postureDetail.rows.length === postureDetail.total
                ? `${postureDetail.total} row${postureDetail.total === 1 ? "" : "s"}`
                : `Showing ${postureDetail.rows.length} of ${postureDetail.total}` }}
            </p>
            <RouterLink
              v-if="postureDetailLink(postureDetail.kind)"
              :to="postureDetailLink(postureDetail.kind)!"
              class="text-[11px] font-medium text-muted-foreground transition-colors hover:text-foreground"
              @click="closePostureDetail()"
            >
              {{ postureDetailLinkLabel(postureDetail.kind) }} →
            </RouterLink>
          </div>
        </div>
      </div>
    </div>
  </Teleport>
</template>
