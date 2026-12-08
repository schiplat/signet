<script setup lang="ts">
import { AtSign, Check, Copy, Download, KeyRound, Link2Off, LogOut, Power, PowerOff, ShieldCheck, Trash2, Upload, UserRound, UserRoundX } from "@lucide/vue";
import { computed, onMounted, ref, useId, watch } from "vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import UsersToolbar from "@/components/directory/UsersToolbar.vue";
import RowActionsMenu, { type RowActionItem } from "@/components/ui/RowActionsMenu.vue";
import SortableTh from "@/components/ui/SortableTh.vue";
import TablePagination from "@/components/ui/TablePagination.vue";
import UiButton from "@/components/ui/UiButton.vue";
import { buttonClass } from "@/components/ui/button";
import { useDialog } from "@/composables/useDialog";
import { useServerList } from "@/composables/useServerList";
import { confirm } from "@/lib/confirm";
import {
  USERS_EXPORT_URL,
  batchDisableUsers,
  checkEmail,
  checkPhone,
  checkUsername,
  createUser,
  deleteUser,
  disableUser,
  enableUser,
  fetchUserApps,
  fetchUserIdentities,
  forceUnlinkIdentity,
  importUsers,
  listUsers,
  resetUserMfa,
  removeGroupMember,
  resumeDirectoryUsername,
  revokeUserApp,
  revokeUserSession,
  revokeUserSessions,
  fetchUserSessions,
  sendPasswordReset,
  unlinkDirectoryAccount,
  updateUser,
  type AdminSession,
  type AdminUser,
  type AdminUserIdentity,
  type AdminUserSortKey,
  type ConnectedAppDetail,
  type ImportUserRow,
  type PublicUser,
  type UserRole,
} from "@/lib/api";
import { useAuthStore } from "@/stores/auth";

const auth = useAuthStore();

const props = withDefaults(
  defineProps<{
    /** Rendered inside Directory: no page header, compact action row. */
    embedded?: boolean;
    /** A group uuid, or "ungrouped"; absent means every user. */
    groupId?: string | null;
    includeDescendants?: boolean;
    /** Prefills the new-user form with the selected group's name. */
    groupName?: string | null;
    groupSource?: "local" | "scim" | "directory" | null;
    /** Bumped by the parent after membership writes to force a reload. */
    refreshKey?: number;
  }>(),
  {
    embedded: false,
    groupId: null,
    includeDescendants: false,
    groupName: null,
    groupSource: null,
    refreshKey: 0,
  },
);
const emit = defineEmits<{ membershipChanged: [] }>();

const showCreate = ref(false);
const editing = ref<AdminUser | null>(null);
const creating = ref(false);
const saving = ref(false);
const searchQuery = ref("");
const selected = ref<Set<string>>(new Set());
const batching = ref(false);
const importing = ref(false);
const importInput = ref<HTMLInputElement | null>(null);
const importSummary = ref<string | null>(null);
const showImport = ref(false);
const pendingFileName = ref("");
const pendingUsers = ref<ImportUserRow[] | null>(null);
const importPreview = ref<Awaited<ReturnType<typeof importUsers>> | null>(null);
const importError = ref("");

/*
 * Dialog behaviour (scroll lock, focus in/out, Tab containment) comes from the
 * shared useDialog; Escape closes all three — they are form dialogs, and the
 * backdrop click already discarded them freely. The connected-apps dialog is
 * read-only plus revoke buttons, but it is still a dismissable panel.
 */
const createPanel = ref<HTMLElement | null>(null);
const importPanel = ref<HTMLElement | null>(null);
const editPanel = ref<HTMLElement | null>(null);
const a11yCreate = useDialog(createPanel, showCreate);
const a11yImport = useDialog(importPanel, showImport);
const a11yEdit = useDialog(editPanel, editing);

/* Connected apps: which platforms this user can sign into. The row badge
 * seeds the list from the page decoration; the dialog then reads the grant
 * details (scopes, dates) and its revoke buttons update it in place. */
const appsPanel = ref<HTMLElement | null>(null);
const appsUser = ref<PublicUser | null>(null);
const a11yApps = useDialog(appsPanel, appsUser);
const appsRows = ref<ConnectedAppDetail[]>([]);
const appsLoading = ref(false);
const appsError = ref("");

async function openApps(u: AdminUser) {
  appsError.value = "";
  appsUser.value = u;
  // The rows stay empty while loading (the dialog shows Loading… then); the
  // badge title already names the platforms for an instant read.
  appsRows.value = [];
  appsLoading.value = true;
  try {
    const res = await fetchUserApps(u.id);
    appsRows.value = res.apps;
  } catch (e) {
    appsError.value = e instanceof Error ? e.message : "Failed to load apps";
  } finally {
    appsLoading.value = false;
  }
}

async function onRevokeApp(app: ConnectedAppDetail) {
  const user = appsUser.value;
  if (!user) return;
  const name = app.client_name || app.client_id;
  if (
    !(await confirm({
      title: `Revoke ${name}?`,
      message:
        `${user.email} will no longer be able to sign in to this platform, and its ` +
        `refresh tokens for them are revoked. The platform may ask them to sign in again.`,
      confirmText: "Revoke",
      danger: true,
    }))
  ) {
    return;
  }
  appsError.value = "";
  appsLoading.value = true;
  try {
    const res = await revokeUserApp(user.id, app.client_id);
    appsRows.value = res.apps;
    const row = pageItems.value.find((item) => item.id === user.id);
    if (row) row.apps = res.apps;
  } catch (e) {
    appsError.value = e instanceof Error ? e.message : "Revoke failed";
  } finally {
    appsLoading.value = false;
  }
}

/* Sessions: the live sign-ins behind the row badge. One row per signed-in
 * device — platform parsed like the audit rows, sign-in / last-seen times and
 * the client IP — with a per-device sign-out and, at the bottom, revoke-all.
 * Single-device sign-out uses the self-service semantics: the device must
 * sign in again, but no RP back-channel logout fires (that stays reserved for
 * account-wide revocation). */
const sessionsPanel = ref<HTMLElement | null>(null);
const sessionsUser = ref<AdminUser | null>(null);
const a11ySessions = useDialog(sessionsPanel, sessionsUser);
const sessionsRows = ref<AdminSession[]>([]);
const sessionsLoading = ref(false);
const sessionsRevoking = ref(false);
const sessionsRevokingId = ref<string | null>(null);
const sessionsError = ref("");
const sessionsNote = ref("");

async function openSessions(u: AdminUser) {
  sessionsError.value = "";
  sessionsNote.value = "";
  sessionsUser.value = u;
  sessionsRows.value = [];
  sessionsLoading.value = true;
  try {
    const res = await fetchUserSessions(u.id);
    sessionsRows.value = res.sessions;
    const row = pageItems.value.find((item) => item.id === u.id);
    if (row) row.active_sessions = res.sessions.length;
  } catch (e) {
    sessionsError.value = e instanceof Error ? e.message : "Failed to load sessions";
  } finally {
    sessionsLoading.value = false;
  }
}

function platformOf(s: AdminSession) {
  return [s.browser, s.os].filter(Boolean).join(" · ") || s.user_agent || "Unknown device";
}

async function onRevokeOneSession(s: AdminSession) {
  const user = sessionsUser.value;
  if (!user) return;
  if (
    !(await confirm({
      title: "Sign out this device?",
      message: `${platformOf(s)} (${s.ip || "unknown IP"}) must sign in again. Applications keep running until their access token expires.`,
      confirmText: "Sign out",
      danger: true,
    }))
  ) {
    return;
  }
  sessionsError.value = "";
  sessionsRevokingId.value = s.id;
  try {
    await revokeUserSession(user.id, s.id);
    sessionsRows.value = sessionsRows.value.filter((row) => row.id !== s.id);
    sessionsNote.value = "The device was signed out.";
    const row = pageItems.value.find((item) => item.id === user.id);
    if (row) row.active_sessions = sessionsRows.value.length;
  } catch (e) {
    sessionsError.value = e instanceof Error ? e.message : "Revoke failed";
  } finally {
    sessionsRevokingId.value = null;
  }
}

async function onRevokeAllSessions() {
  const user = sessionsUser.value;
  if (!user) return;
  if (
    !(await confirm({
      title: "Revoke all sessions?",
      message: `${user.email} is signed out everywhere and must sign in again, on every device.`,
      confirmText: "Revoke all",
      danger: true,
    }))
  ) {
    return;
  }
  sessionsError.value = "";
  sessionsRevoking.value = true;
  try {
    const res = await revokeUserSessions(user.id);
    sessionsRows.value = [];
    sessionsNote.value = `${res.revoked} session${res.revoked === 1 ? "" : "s"} revoked.`;
    const row = pageItems.value.find((item) => item.id === user.id);
    if (row) row.active_sessions = 0;
  } catch (e) {
    sessionsError.value = e instanceof Error ? e.message : "Revoke failed";
  } finally {
    sessionsRevoking.value = false;
  }
}

/* Sign-in identities: the third-party links behind the SSO column. The
 * dialog reads the full list (the row badge only carries the briefs) and
 * offers the admin force-unlink — the same last-login-method guard the
 * self-service unlink applies, and the owner always hears about it. */
const identitiesPanel = ref<HTMLElement | null>(null);
const identitiesUser = ref<AdminUser | null>(null);
const a11yIdentities = useDialog(identitiesPanel, identitiesUser);
const identityRows = ref<AdminUserIdentity[]>([]);
const identitiesLoading = ref(false);
const identitiesError = ref("");

async function openIdentities(u: AdminUser) {
  identitiesError.value = "";
  identitiesUser.value = u;
  identityRows.value = [];
  identitiesLoading.value = true;
  try {
    const res = await fetchUserIdentities(u.id);
    identityRows.value = res.identities;
  } catch (e) {
    identitiesError.value = e instanceof Error ? e.message : "Failed to load identities";
  } finally {
    identitiesLoading.value = false;
  }
}

async function onUnlinkIdentity(identity: AdminUserIdentity) {
  const user = identitiesUser.value;
  if (!user) return;
  if (
    !(await confirm({
      title: `Unlink ${identity.provider_name}?`,
      message:
        `${identity.provider_name} can no longer be used to sign in as ${user.email}. ` +
        `The user is notified. The last login method cannot be removed.`,
      confirmText: "Unlink",
      danger: true,
    }))
  ) {
    return;
  }
  identitiesError.value = "";
  identitiesLoading.value = true;
  try {
    await forceUnlinkIdentity(user.id, identity.provider_code);
    const res = await fetchUserIdentities(user.id);
    identityRows.value = res.identities;
    const row = pageItems.value.find((item) => item.id === user.id);
    if (row) row.sso_identities = res.identities.map((i) => ({
      provider_code: i.provider_code,
      display_name: i.provider_name,
      provider_type: i.provider_code,
    }));
  } catch (e) {
    identitiesError.value = e instanceof Error ? e.message : "Unlink failed";
  } finally {
    identitiesLoading.value = false;
  }
}

/* Stable field ids: the create and edit forms both have an email field, and
 * a label must point at the input in the open dialog, not the other one. */
const nu = useId();
const eu = useId();
const formEmail = ref("");
const formUsername = ref("");
const formPassword = ref("");
const formDisplayName = ref("");
const formRole = ref<UserRole>("member");
const formGroups = ref("");
const formPhone = ref("");
const formMustChangePassword = ref(false);

const editEmail = ref("");
const editUsername = ref("");
const editDisplayName = ref("");
const editRole = ref<UserRole>("member");
const editPassword = ref("");
const editStatus = ref("active");
const editMfaRequired = ref(false);
const editMustChangePassword = ref(false);
const editGroups = ref("");
const editPhone = ref("");

const roleOptions = computed(() => {
  if (auth.isAdmin) return ["admin", "manager", "member"] as UserRole[];
  return ["manager", "member"] as UserRole[];
});

const {
  page,
  pageSize,
  pageCount,
  total,
  pageItems,
  rangeLabel,
  loading,
  initialLoading,
  error,
  toggleSort,
  sortIndicator,
  reload,
} =
  useServerList<AdminUser>({
    load: async ({ q, sort, dir, limit, offset }) => {
      const { users: rows, total: matched } = await listUsers({
        q,
        sort: sort as AdminUserSortKey,
        dir,
        limit,
        offset,
        group_id: props.groupId,
        include_descendants: props.includeDescendants,
      });
      return { items: rows, total: matched };
    },
    initialSort: "created_at",
    initialDir: "desc",
    search: searchQuery,
  });

// The directory tree is the filter: a new node starts a new result set.
watch(
  () => [props.groupId, props.includeDescendants] as const,
  () => {
    page.value = 1;
    void reload();
  },
);
watch(
  () => props.refreshKey,
  () => void reload(),
);

const exportUrl = computed(() => {
  const qs = new URLSearchParams();
  if (props.groupId) qs.set("group_id", props.groupId);
  if (props.includeDescendants) qs.set("include_descendants", "true");
  const suffix = qs.toString();
  return suffix ? `${USERS_EXPORT_URL}?${suffix}` : USERS_EXPORT_URL;
});

defineExpose({ reload });

const selectableOnPage = computed(() =>
  pageItems.value.filter(
    (u) =>
      u.status === "active" &&
      u.id !== auth.user?.id &&
      (auth.isAdmin || u.role !== "admin"),
  ),
);

const allPageSelected = computed(
  () =>
    selectableOnPage.value.length > 0 &&
    selectableOnPage.value.every((u) => selected.value.has(u.id)),
);

const selectedCount = computed(() => selected.value.size);

watch(searchQuery, () => {
  selected.value = new Set();
});

const emailCheckState = ref<"idle" | "checking" | "exists" | "ok">("idle");
let emailCheckTimer: ReturnType<typeof setTimeout> | undefined;

watch(formEmail, (val) => {
  if (emailCheckTimer) clearTimeout(emailCheckTimer);
  const email = val.trim();
  if (!email || !email.includes("@")) {
    emailCheckState.value = "idle";
    return;
  }
  emailCheckState.value = "checking";
  emailCheckTimer = setTimeout(async () => {
    try {
      const { exists } = await checkEmail(email);
      emailCheckState.value = exists ? "exists" : "ok";
    } catch {
      emailCheckState.value = "idle";
    }
  }, 350);
});

const phoneCheckState = ref<"idle" | "checking" | "exists" | "ok">("idle");
let phoneCheckTimer: ReturnType<typeof setTimeout> | undefined;

watch(formPhone, (val) => {
  if (phoneCheckTimer) clearTimeout(phoneCheckTimer);
  const phone = val.trim();
  if (!phone) {
    phoneCheckState.value = "idle";
    return;
  }
  phoneCheckState.value = "checking";
  phoneCheckTimer = setTimeout(async () => {
    try {
      const { exists } = await checkPhone(phone);
      phoneCheckState.value = exists ? "exists" : "ok";
    } catch {
      phoneCheckState.value = "idle";
    }
  }, 350);
});

const editPhoneCheckState = ref<"idle" | "checking" | "exists" | "ok">("idle");
let editPhoneCheckTimer: ReturnType<typeof setTimeout> | undefined;

watch(editPhone, (val) => {
  if (editPhoneCheckTimer) clearTimeout(editPhoneCheckTimer);
  const phone = val.trim();
  const original = editing.value?.phone ?? "";
  if (!phone || phone === original) {
    editPhoneCheckState.value = "idle";
    return;
  }
  editPhoneCheckState.value = "checking";
  editPhoneCheckTimer = setTimeout(async () => {
    try {
      const { exists } = await checkPhone(phone, editing.value?.id);
      editPhoneCheckState.value = exists ? "exists" : "ok";
    } catch {
      editPhoneCheckState.value = "idle";
    }
  }, 350);
});

const usernameCheckState = ref<"idle" | "checking" | "exists" | "ok">("idle");
let usernameCheckTimer: ReturnType<typeof setTimeout> | undefined;

watch(formUsername, (val) => {
  if (usernameCheckTimer) clearTimeout(usernameCheckTimer);
  const username = val.trim();
  if (!username) {
    usernameCheckState.value = "idle";
    return;
  }
  usernameCheckState.value = "checking";
  usernameCheckTimer = setTimeout(async () => {
    try {
      const { exists } = await checkUsername(username);
      usernameCheckState.value = exists ? "exists" : "ok";
    } catch {
      usernameCheckState.value = "idle";
    }
  }, 350);
});

const editUsernameCheckState = ref<"idle" | "checking" | "exists" | "ok">("idle");
let editUsernameCheckTimer: ReturnType<typeof setTimeout> | undefined;

watch(editUsername, (val) => {
  if (editUsernameCheckTimer) clearTimeout(editUsernameCheckTimer);
  const username = val.trim();
  const original = editing.value?.username ?? "";
  if (!username || username === original) {
    editUsernameCheckState.value = "idle";
    return;
  }
  editUsernameCheckState.value = "checking";
  editUsernameCheckTimer = setTimeout(async () => {
    try {
      const { exists } = await checkUsername(username);
      editUsernameCheckState.value = exists ? "exists" : "ok";
    } catch {
      editUsernameCheckState.value = "idle";
    }
  }, 350);
});

async function refresh() {
  await reload();
  // Only the page that just came back can be checked: an id it shows as no
  // longer selectable is dropped, and selections made on other pages are left
  // alone rather than guessed about. The old version filtered against the whole
  // table, which is exactly what this list no longer holds.
  const visible = new Map(pageItems.value.map((u) => [u.id, u.status === "active"]));
  selected.value = new Set([...selected.value].filter((id) => visible.get(id) !== false));
}

onMounted(async () => {
  try {
    if (!auth.user) await auth.fetchMe();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Failed to load users";
  }
});

function canMutate(u: PublicUser) {
  if (auth.isAdmin) return true;
  return u.role !== "admin";
}

function splitGroups(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function openCreate() {
  formEmail.value = "";
  formUsername.value = "";
  formPassword.value = "";
  formDisplayName.value = "";
  formRole.value = "member";
  formGroups.value = props.groupName ?? "";
  formPhone.value = "";
  formMustChangePassword.value = false;
  emailCheckState.value = "idle";
  phoneCheckState.value = "idle";
  usernameCheckState.value = "idle";
  showCreate.value = true;
}

function openEdit(u: AdminUser) {
  editing.value = u;
  editEmail.value = u.email;
  editUsername.value = u.username ?? "";
  editDisplayName.value = u.display_name;
  editRole.value = u.role;
  editPassword.value = "";
  editStatus.value = u.status;
  editMfaRequired.value = u.mfa_required;
  editMustChangePassword.value = u.must_change_password;
  editGroups.value = (u.groups || []).join(", ");
  editPhone.value = u.phone ?? "";
  editPhoneCheckState.value = "idle";
  editUsernameCheckState.value = "idle";
}

/** Which row's email was copied last, and the timer that clears the tick. */
const copiedId = ref<string | null>(null);
let copiedTimer: ReturnType<typeof setTimeout> | undefined;

async function copyEmail(u: PublicUser) {
  try {
    await navigator.clipboard.writeText(u.email);
    copiedId.value = u.id;
    if (copiedTimer) clearTimeout(copiedTimer);
    copiedTimer = setTimeout(() => {
      copiedId.value = null;
    }, 1500);
  } catch {
    /* clipboard unavailable — nothing to tell the operator that matters */
  }
}

/** The uid line under the email copies the id, the same tick feedback. */
async function copyUid(u: PublicUser) {
  try {
    await navigator.clipboard.writeText(u.id);
    copiedId.value = u.id;
    if (copiedTimer) clearTimeout(copiedTimer);
    copiedTimer = setTimeout(() => {
      copiedId.value = null;
    }, 1500);
  } catch {
    /* clipboard unavailable */
  }
}

function toggleOne(id: string, checked: boolean) {
  const next = new Set(selected.value);
  if (checked) next.add(id);
  else next.delete(id);
  selected.value = next;
}

function togglePage(checked: boolean) {
  const next = new Set(selected.value);
  for (const u of selectableOnPage.value) {
    if (checked) next.add(u.id);
    else next.delete(u.id);
  }
  selected.value = next;
}

async function onCreate() {
  error.value = "";
  creating.value = true;
  try {
    // The first-password rule: a typed password is temporary and the backend
    // forces the first-login change; blank sends a one-time setup link instead
    // (mailed with SMTP, shown here to hand over without).
    const res = await createUser({
      email: formEmail.value,
      password: formPassword.value || undefined,
      username: formUsername.value.trim() || undefined,
      display_name: formDisplayName.value || undefined,
      role: formRole.value,
      groups: splitGroups(formGroups.value),
      phone: formPhone.value.trim() || undefined,
    });
    if (res.password_setup_link) {
      void confirm({
        title: "Copy this one-time setup link",
        message: `No SMTP relay is configured, so the link is shown here. Pass it to ${formEmail.value} over a channel you trust — it sets the account's password and expires in 30 minutes.\n\n${res.password_setup_link}`,
        confirmText: "Done",
      });
    }
    showCreate.value = false;
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Create failed";
  } finally {
    creating.value = false;
  }
}

async function onSaveEdit() {
  if (!editing.value) return;
  error.value = "";
  saving.value = true;
  try {
    await updateUser(editing.value.id, {
      email: editEmail.value,
      username: editUsername.value.trim(),
      display_name: editDisplayName.value,
      role: editRole.value,
      status: editStatus.value,
      password: editPassword.value || undefined,
      mfa_required: editMfaRequired.value,
      must_change_password: editMustChangePassword.value,
      groups: splitGroups(editGroups.value),
      phone: editPhone.value.trim(),
    });
    editing.value = null;
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Update failed";
  } finally {
    saving.value = false;
  }
}

/**
 * How an authority that froze an account is shown.
 *
 * The label answers "who did this to my user", which is the first question at
 * the list level; the title adds what it would take to release it, which is the
 * second. `directory` is deliberately generic — which source it is belongs on
 * the directory page, and a per-row lookup would be a query per user.
 */
function heldBy(u: PublicUser, by: PublicUser["disabled_by"][number]) {
  switch (by) {
    case "local":
      return { label: "admin", title: "Frozen by an administrator — Unfreeze clears this" };
    case "directory":
      return {
        label: "directory",
        title:
          "Disabled by directory sync because the account was missing upstream. " +
          "It comes back when the source lists it again" +
          (u.local_disabled ? ", and after the local freeze is cleared" : ""),
      };
    default:
      return {
        label: "scim",
        title: "Disabled by the SCIM client. Only that client can re-activate it",
      };
  }
}

async function onDisable(u: PublicUser) {
  error.value = "";
  try {
    await disableUser(u.id);
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Disable failed";
  }
}

async function onEnable(u: PublicUser) {
  error.value = "";
  try {
    await enableUser(u.id);
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Enable failed";
  }
}

async function onResetMfa(u: PublicUser) {
  if (
    !(await confirm({
      title: "Reset MFA?",
      message: `The authenticator and recovery codes for "${u.email}" will be cleared. They will have to set up 2FA again on next sign-in.`,
      confirmText: "Reset MFA",
      danger: true,
    }))
  ) {
    return;
  }
  error.value = "";
  try {
    await resetUserMfa(u.id);
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Reset MFA failed";
  }
}

async function onDelete(u: PublicUser) {
  if (
    !(await confirm({
      title: "Delete user?",
      message: `"${u.email}" will be permanently removed. This cannot be undone.`,
      confirmText: "Delete",
      danger: true,
    }))
  ) {
    return;
  }
  error.value = "";
  try {
    await deleteUser(u.id);
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Delete failed";
  }
}

function openImport() {
  importError.value = "";
  importPreview.value = null;
  pendingUsers.value = null;
  pendingFileName.value = "";
  if (importInput.value) importInput.value.value = "";
  showImport.value = true;
}

function closeImport() {
  showImport.value = false;
  importError.value = "";
  importPreview.value = null;
  pendingUsers.value = null;
  if (importInput.value) importInput.value.value = "";
}

async function onImportFile(event: Event) {
  importError.value = "";
  importPreview.value = null;
  pendingUsers.value = null;
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  if (!file) return;
  pendingFileName.value = file.name;

  importing.value = true;
  try {
    let parsed: unknown;
    try {
      parsed = JSON.parse(await file.text());
    } catch {
      importError.value = "The file is not valid JSON";
      return;
    }
    // Accept either a bare array or `{ users: [...] }`.
    const users = Array.isArray(parsed)
      ? parsed
      : (parsed as { users?: unknown }).users;
    if (!Array.isArray(users)) {
      importError.value = 'Expected a JSON array of users, or {"users": [...]}';
      return;
    }
    if (users.length === 0) {
      importError.value = "The file contains no users";
      return;
    }
    // Validate the whole batch first: dry_run runs every gate server-side and
    // writes nothing, so a bad file is caught before any account changes.
    const preview = await importUsers(users as ImportUserRow[], false, true);
    if (preview.errors.length) {
      importError.value =
        `${preview.errors.length} problem row(s) found; nothing was written. ` +
        preview.errors
          .slice(0, 5)
          .map((e) => `row ${e.row}: ${e.error}`)
          .join("; ");
      return;
    }
    pendingUsers.value = users as ImportUserRow[];
    importPreview.value = preview;
  } catch (e) {
    importError.value = e instanceof Error ? e.message : "Import preview failed";
  } finally {
    importing.value = false;
    if (importInput.value) importInput.value.value = "";
  }
}

async function commitImport() {
  if (!pendingUsers.value) return;
  importError.value = "";
  importing.value = true;
  try {
    const res = await importUsers(pendingUsers.value, false);
    importSummary.value = `Created ${res.created.length}, skipped ${res.skipped.length}, failed ${res.errors.length}`;
    if (res.errors.length) {
      error.value = res.errors
        .slice(0, 5)
        .map((e) => `row ${e.row}: ${e.error}`)
        .join("; ");
    }
    closeImport();
    await refresh();
  } catch (e) {
    importError.value = e instanceof Error ? e.message : "Import failed";
  } finally {
    importing.value = false;
  }
}

// Row actions: Edit stays inline (frequent); the rest live in the menu.
function rowActions(u: PublicUser): RowActionItem[] {
  if (!canMutate(u)) return [];
  const admin = u as AdminUser;
  const items: RowActionItem[] = [];
  if (u.status === "active" && u.id !== auth.user?.id) {
    items.push({ key: "disable", label: "Freeze", icon: PowerOff });
  }
  if (u.status === "disabled" && u.can_enable) {
    items.push({ key: "enable", label: "Unfreeze", icon: Power });
  }
  // "Revoke sessions" lives behind the Sessions count badge — one entry point.
  if (auth.isAdmin && u.totp_enabled) {
    items.push({ key: "reset-mfa", label: "Reset 2FA", icon: ShieldCheck });
  }
  // The credential path for an administrator target: `PUT` refuses to set an
  // admin's password (a directly set password is impersonation), so the menu
  // offers the one-time link instead.
  if (auth.isAdmin && u.role === "admin" && u.id !== auth.user?.id && u.status === "active") {
    items.push({
      key: "send-reset",
      label: "Send password reset link",
      icon: KeyRound,
      title: "The administrator sets their own password through the link",
    });
  }
  // Directory links live in the menu: unlinking hands the account back to
  // local administration, and the username exception is undone the same way.
  if (auth.isAdmin && admin.directory_sources?.length) {
    for (const code of admin.directory_sources) {
      items.push({
        key: `unlink-${code}`,
        label: `Unlink from ${code}`,
        icon: Link2Off,
        title: "The account keeps its current values; they become locally editable",
      });
      if (admin.directory_username_unmanaged) {
        items.push({
          key: `resume-username-${code}`,
          label: `Use the directory username (${code})`,
          icon: AtSign,
          title: "Writes the directory's username again from the next sync",
        });
      }
    }
  }
  if (
    props.groupId &&
    props.groupId !== "ungrouped" &&
    props.groupSource === "local" &&
    canMutate(u)
  ) {
    items.push({
      key: "remove-group",
      label: "Remove from this group",
      icon: UserRoundX,
    });
  }
  if (auth.canDeleteUsers && u.id !== auth.user?.id) {
    items.push({
      key: "delete",
      label: "Delete",
      icon: Trash2,
      danger: true,
      separator: true,
    });
  }
  return items;
}

function onRowAction(u: PublicUser, key: string) {
  if (key === "disable") void onDisable(u);
  else if (key === "enable") void onEnable(u);
  else if (key === "reset-mfa") void onResetMfa(u);
  else if (key === "send-reset") void onSendPasswordReset(u);
  else if (key === "delete") void onDelete(u);
  else if (key === "remove-group") void onRemoveFromGroup(u);
  else if (key.startsWith("unlink-")) void onUnlink(u, key.slice("unlink-".length));
  else if (key.startsWith("resume-username-"))
    void onResumeUsername(u, key.slice("resume-username-".length));
}

/// The credential path for an administrator target: a one-time link the admin
/// sets their own password through. With SMTP the link is mailed; without it
/// this dialog is the delivery channel, so the text has to be copyable.
async function onSendPasswordReset(u: PublicUser) {
  if (
    !(await confirm({
      title: "Send password reset link?",
      message: `A one-time link that sets a new password for "${u.email}" will be generated. It expires in 30 minutes; generating a new one retires the old link.`,
      confirmText: "Send",
    }))
  ) {
    return;
  }
  error.value = "";
  try {
    const res = await sendPasswordReset(u.id);
    if (res.notified) {
      void confirm({
        title: "Reset link sent",
        message: `A one-time link was emailed to ${u.email}. It expires in 30 minutes.`,
        confirmText: "Done",
      });
    } else if (res.link) {
      void confirm({
        title: "Copy this one-time link",
        message: `No SMTP relay is configured, so the link is shown here. Pass it to ${u.email} over a channel you trust — it sets the account's password and expires in 30 minutes.\n\n${res.link}`,
        confirmText: "Done",
      });
    }
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Sending the reset link failed";
  }
}

async function onUnlink(u: PublicUser, code: string) {
  if (
    !(await confirm({
      title: "Unlink from directory?",
      message: `${u.display_name} keeps the values the sync last wrote, and they become locally editable. The next sync reports the directory entry again as needing a decision.`,
      confirmText: "Unlink",
      danger: true,
    }))
  ) {
    return;
  }
  error.value = "";
  try {
    await unlinkDirectoryAccount(u.id, code);
    await reload();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Unlink failed";
  }
}

async function onResumeUsername(u: PublicUser, code: string) {
  if (
    !(await confirm({
      title: "Use the directory username?",
      message: `From the next sync, ${code} writes the directory's username again. If it is still taken by another account, the conflict comes back.`,
      confirmText: "Use directory username",
    }))
  ) {
    return;
  }
  error.value = "";
  try {
    await resumeDirectoryUsername(u.id, code);
    await reload();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Could not resume the directory username";
  }
}

async function onRemoveFromGroup(u: PublicUser) {
  if (!props.groupId) return;
  error.value = "";
  try {
    await removeGroupMember(props.groupId, u.id);
    await reload();
    emit("membershipChanged");
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Remove from group failed";
  }
}

async function onBatchDisable() {
  if (selectedCount.value === 0) return;
  if (
    !(await confirm({
      title: "Freeze selected users?",
      message: `${selectedCount.value} account(s) will be frozen and signed out.`,
      confirmText: "Freeze",
      danger: true,
    }))
  ) {
    return;
  }
  error.value = "";
  batching.value = true;
  try {
    await batchDisableUsers([...selected.value]);
    selected.value = new Set();
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Batch disable failed";
  } finally {
    batching.value = false;
  }
}
</script>

<template>
  <div class="space-y-6">
    <PageHeader
      v-if="!embedded"
      title="Users"
      description="Manage Signet accounts. Freeze/edit for staff; delete is admin-only."
    >
      <template #actions>
        <UsersToolbar
          :selected-count="selectedCount"
          :batching="batching"
          :export-url="exportUrl"
          @freeze="onBatchDisable"
          @import-json="openImport"
          @create="openCreate"
        />
      </template>
    </PageHeader>

    <p v-if="error" class="field-error">{{ error }}</p>
    <p v-if="importSummary" class="type-meta text-[12px]">{{ importSummary }}</p>

    <div
      v-if="initialLoading"
      class="py-12 text-center text-sm text-muted-foreground"
    >
      Loading…
    </div>
    <div
      v-else
      class="surface-card overflow-hidden transition-opacity"
      :class="loading ? 'opacity-60' : ''"
    >
      <div
        class="flex flex-wrap items-center justify-between gap-2 border-b border-border/40 px-5 py-3"
      >
        <input
          v-model="searchQuery"
          type="search"
          placeholder="Search users…"
          class="field-input h-8 w-full max-w-xs px-3 text-xs"
        />
        <UsersToolbar
          v-if="embedded"
          :selected-count="selectedCount"
          :batching="batching"
          :export-url="exportUrl"
          @freeze="onBatchDisable"
          @import-json="openImport"
          @create="openCreate"
        />
      </div>

      <div
        v-if="total === 0 && !searchQuery.trim()"
        class="flex flex-col items-center justify-center py-16 text-muted-foreground"
      >
        <UserRound class="mb-3 h-10 w-10 text-muted-foreground/20" />
        <p class="text-sm">No users</p>
      </div>
      <div
        v-else-if="pageItems.length === 0"
        class="px-5 py-12 text-center text-sm text-muted-foreground"
      >
        No users match “{{ searchQuery }}”
      </div>
      <template v-else>
          <div class="overflow-x-auto">
            <table class="w-full text-[13px]">
              <thead>
                <tr class="border-b border-border/40">
                  <th class="w-10 px-5 py-2.5 text-left">
                    <input
                      type="checkbox"
                      class="rounded"
                      :checked="allPageSelected"
                      :disabled="selectableOnPage.length === 0"
                      @change="togglePage(($event.target as HTMLInputElement).checked)"
                    />
                  </th>
                  <SortableTh
                    label="Email"
                    column="email"
                    :indicator="sortIndicator('email')"
                    @toggle="toggleSort"
                  />
                  <SortableTh
                    label="Name"
                    column="display_name"
                    :indicator="sortIndicator('display_name')"
                    @toggle="toggleSort"
                  />
                  <SortableTh
                    label="Role"
                    column="role"
                    :indicator="sortIndicator('role')"
                    @toggle="toggleSort"
                  />
                  <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                    MFA
                  </th>
                  <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                    SSO
                  </th>
                  <th class="px-5 py-2.5 text-center text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                    Apps
                  </th>
                  <th class="px-5 py-2.5 text-center text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                    Sessions
                  </th>
                  <SortableTh
                    label="Status"
                    column="status"
                    :indicator="sortIndicator('status')"
                    @toggle="toggleSort"
                  />
                  <th class="px-5 py-2.5 text-right text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="u in pageItems"
                  :key="u.id"
                  :class="
                    u.status === 'disabled'
                      ? 'border-b border-border/40 text-muted-foreground last:border-0 hover:bg-destructive/10'
                      : 'border-b border-border/40 last:border-0 hover:bg-muted/40'
                  "
                >
                  <td class="px-5 py-3">
                    <input
                      type="checkbox"
                      class="rounded"
                      :disabled="
                        u.status !== 'active' || u.id === auth.user?.id || !canMutate(u)
                      "
                      :checked="selected.has(u.id)"
                      @change="toggleOne(u.id, ($event.target as HTMLInputElement).checked)"
                    />
                  </td>
                  <td
                    class="px-5 py-3 font-semibold"
                    :class="u.status === 'disabled' && 'line-through decoration-destructive/40'"
                  >
                    <span class="inline-flex items-center gap-1.5">
                      {{ u.email }}
                      <span
                        v-if="u.email_verified"
                        class="ml-1 align-middle text-[10px] text-muted-foreground"
                        title="Email verified"
                      >✓</span>
                      <button
                        type="button"
                        class="rounded-lg p-1 text-muted-foreground/60 transition-colors hover:bg-muted/40 hover:text-foreground"
                        :title="copiedId === u.id ? 'Copied' : 'Copy email'"
                        :aria-label="copiedId === u.id ? 'Copied' : 'Copy email'"
                        @click="copyEmail(u)"
                      >
                        <Check v-if="copiedId === u.id" class="h-3.5 w-3.5 text-primary" />
                        <Copy v-else class="h-3.5 w-3.5" />
                      </button>
                    </span>
                    <!-- The login alias (second way to sign in, next to the
                         email). Only shown when it actually says something
                         the email does not. -->
                    <div
                      v-if="u.username && u.username !== u.email.split('@')[0]"
                      class="truncate text-[11px] font-normal text-muted-foreground"
                      :title="`username: ${u.username}`"
                    >
                      username: {{ u.username }}
                    </div>
                    <!-- The immutable id (used by SCIM, OIDC `sub`, audit
                         lookups). monospace + truncated so a full UUID does
                         not stretch the column; full value on hover. -->
                    <div
                      class="cursor-pointer truncate font-mono text-[10px] text-muted-foreground/70 hover:text-foreground"
                      :title="`id: ${u.id}${copiedId === u.id ? ' (copied)' : ''} — click to copy`"
                      role="button"
                      tabindex="0"
                      @click.stop="copyUid(u)"
                      @keydown.enter.stop="copyUid(u)"
                    >
                      id: {{ u.id }}
                    </div>
                    <span
                      v-if="u.status === 'disabled'"
                      class="ml-2 align-middle text-[10px] font-semibold uppercase tracking-[0.06em] text-destructive"
                    >
                      Frozen
                    </span>
                  </td>
                  <td class="px-5 py-3 text-xs">{{ u.display_name }}</td>
                  <td class="px-5 py-3 text-xs">{{ u.role }}</td>
                  <td class="px-5 py-3 text-xs">
                    <span
                      v-if="u.totp_enabled"
                      class="chip chip-info"
                      title="TOTP authenticator bound"
                    >
                      Enabled
                    </span>
                    <span
                      v-else-if="u.mfa_required"
                      class="chip chip-warning"
                      title="MFA required by policy"
                    >
                      Required
                    </span>
                    <span v-else class="text-muted-foreground">Off</span>
                  </td>
                  <td class="px-5 py-3 text-xs">
                    <div
                      v-if="u.provisioned_via === 'sso_jit' || u.sso_identities.length"
                      class="flex flex-wrap items-center gap-1"
                    >
                      <span
                        v-if="u.provisioned_via === 'sso_jit'"
                        class="chip chip-info"
                        title="Account was created by SSO JIT provisioning"
                      >
                        SSO origin
                      </span>
                      <!-- One entry point per action: the chips open the
                           identities dialog where unlinking lives. -->
                      <button
                        v-if="u.sso_identities.length"
                        type="button"
                        class="inline-flex flex-wrap items-center gap-1 rounded-lg transition-colors hover:opacity-80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/30"
                        :title="`Linked ${u.sso_identities.map((i) => i.display_name).join(', ')}. Click to manage.`"
                        @click="openIdentities(u)"
                      >
                        <span
                          v-for="i in u.sso_identities"
                          :key="i.provider_code"
                          class="inline-flex items-center rounded-lg bg-muted/40 px-1.5 py-0.5 text-[11px] font-medium text-foreground"
                        >
                          {{ i.display_name }}
                        </span>
                      </button>
                      <span
                        v-if="!u.has_password && u.sso_identities.length"
                        class="text-[10px] text-muted-foreground"
                        title="No local password set"
                      >
                        SSO-only
                      </span>
                    </div>
                    <span v-else class="text-muted-foreground">—</span>
                  </td>
                  <td class="px-5 py-3 text-center">
                    <button
                      v-if="u.apps.length"
                      type="button"
                      class="inline-flex min-w-7 justify-center rounded-lg bg-muted/40 px-1.5 py-0.5 text-[11px] font-semibold tabular-nums text-foreground transition-colors hover:bg-muted"
                      :title="`Connected platforms: ${u.apps.map((a) => a.client_name || a.client_id).join(', ')}. Click for details.`"
                      @click="openApps(u)"
                    >
                      {{ u.apps.length }}
                    </button>
                    <span v-else class="text-muted-foreground/70">—</span>
                  </td>
                  <td class="px-5 py-3 text-center">
                    <button
                      v-if="(u.active_sessions ?? 0) > 0 && canMutate(u)"
                      type="button"
                      class="inline-flex min-w-7 justify-center rounded-lg bg-muted/40 px-1.5 py-0.5 text-[11px] font-semibold tabular-nums text-foreground transition-colors hover:bg-muted"
                      :title="`${u.active_sessions} active session${u.active_sessions === 1 ? '' : 's'}. Click to manage.`"
                      @click="openSessions(u)"
                    >
                      {{ u.active_sessions }}
                    </button>
                    <span
                      v-else-if="(u.active_sessions ?? 0) > 0"
                      class="inline-flex min-w-7 justify-center rounded-lg bg-muted/40 px-1.5 py-0.5 text-[11px] font-semibold tabular-nums text-muted-foreground"
                      :title="`${u.active_sessions} active session${u.active_sessions === 1 ? '' : 's'}`"
                    >
                      {{ u.active_sessions }}
                    </span>
                    <span v-else class="text-muted-foreground/70">—</span>
                  </td>
                  <td class="px-5 py-3 text-xs">
                    <div v-if="u.status === 'disabled'" class="flex flex-wrap items-center gap-1">
                      <span
                        v-for="by in u.disabled_by"
                        :key="by"
                        class="chip chip-danger"
                        :title="heldBy(u, by).title"
                      >
                        {{ heldBy(u, by).label }}
                      </span>
                      <span
                        v-if="!u.can_enable"
                        class="text-[10px] text-muted-foreground"
                        title="Only the authority that froze the account can release it"
                      >
                        upstream
                      </span>
                    </div>
                    <span v-else class="text-foreground">{{ u.status }}</span>
                  </td>
                  <td class="whitespace-nowrap px-5 py-3 text-right align-middle">
                    <div class="flex items-center justify-end gap-1">
                    <UiButton
                      v-if="canMutate(u)"
                      variant="ghost"
                      size="sm"
                      class="text-[13px] font-normal"
                      @click="openEdit(u)"
                    >
                      Edit
                    </UiButton>
                    <!-- An Unfreeze that an upstream would override is not
                         offered: it returns 200, changes nothing, and the only
                         thing the operator learns is that the button lies. The
                         hold stays visible inline — it is state, not an action. -->
                    <span
                      v-if="u.status === 'disabled' && canMutate(u) && !u.can_enable"
                      class="text-[13px] text-muted-foreground"
                      :title="`Disabled by ${u.disabled_by.join(', ')} — releasing the local hold would not bring the account back`"
                    >
                      Held upstream
                    </span>
                    <RowActionsMenu
                      v-if="rowActions(u).length"
                      :items="rowActions(u)"
                      label="More actions"
                      @select="(key) => onRowAction(u, key)"
                    />
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <TablePagination
            v-model:page="page"
            v-model:page-size="pageSize"
            :total="total"
            :page-count="pageCount"
            :range-label="rangeLabel"
          />
        </template>
    </div>

    <Teleport to="body">
      <div
        v-if="showCreate"
        class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4 sm:items-center"
      >
        <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="showCreate = false" />
        <div
          ref="createPanel"
          role="dialog"
          aria-modal="true"
          aria-label="New User"
          tabindex="-1"
          class="relative z-10 my-auto w-full max-w-md max-h-[calc(100dvh-2rem)] overflow-y-auto overscroll-contain surface-card p-6 focus:outline-none"
          @keydown="a11yCreate.onKeydown"
          @keydown.esc="showCreate = false"
        >
          <h3 class="mb-5 text-[15px] font-semibold">New User</h3>
          <form class="space-y-4" @submit.prevent="onCreate">
            <div>
              <label :for="`${nu}-email`" class="mb-1 block text-[12px] font-medium">Email <span class="text-red-500">*</span></label>
              <input :id="`${nu}-email`" v-model="formEmail" type="email" required class="field-input" />
              <p v-if="emailCheckState === 'exists'" class="mt-1 text-[11px] text-red-500">
                This email is already registered.
              </p>
              <p v-else-if="emailCheckState === 'checking'" class="mt-1 text-[11px] text-muted-foreground">
                Checking…
              </p>
            </div>
            <div>
              <label :for="`${nu}-username`" class="mb-1 block text-[12px] font-medium">Username</label>
              <input :id="`${nu}-username`" v-model="formUsername" class="field-input" placeholder="Optional login name" />
              <p v-if="usernameCheckState === 'exists'" class="mt-1 text-[11px] text-red-500">
                This username is already taken.
              </p>
              <p v-else-if="usernameCheckState === 'checking'" class="mt-1 text-[11px] text-muted-foreground">
                Checking…
              </p>
            </div>
            <div>
              <label :for="`${nu}-display-name`" class="mb-1 block text-[12px] font-medium">Display name</label>
              <input :id="`${nu}-display-name`" v-model="formDisplayName" class="field-input" />
            </div>
            <div>
              <label :for="`${nu}-phone`" class="mb-1 block text-[12px] font-medium">Phone</label>
              <input :id="`${nu}-phone`" v-model="formPhone" class="field-input" placeholder="e.g. +86 138 0000 0000" />
              <p v-if="phoneCheckState === 'exists'" class="mt-1 text-[11px] text-red-500">
                This phone is already registered.
              </p>
              <p v-else-if="phoneCheckState === 'checking'" class="mt-1 text-[11px] text-muted-foreground">
                Checking…
              </p>
            </div>
            <div>
              <label :for="`${nu}-password`" class="mb-1 block text-[12px] font-medium">Password</label>
              <input
                :id="`${nu}-password`"
                v-model="formPassword"
                type="password"
                minlength="10"
                placeholder="Leave blank to send a one-time setup link"
                title="10+ characters with upper, lower case and a digit"
                class="field-input"
              />
              <p class="type-meta mt-1">
                {{
                  formPassword
                    ? "Temporary: the user must change it at first login."
                    : "Recommended — the user sets their own password through a one-time link."
                }}
              </p>
            </div>
            <label v-if="formPassword" class="flex items-start gap-2 text-sm opacity-70">
              <input v-model="formMustChangePassword" type="checkbox" class="mt-0.5 rounded" disabled />
              <span>
                <span class="block text-[12px] font-medium">Require password change</span>
                <span class="type-meta">Always on for a password you set — it is temporary.</span>
              </span>
            </label>
            <div>
              <label :for="`${nu}-role`" class="mb-1 block text-[12px] font-medium">Role</label>
              <select :id="`${nu}-role`" v-model="formRole" class="field-input">
                <option v-for="r in roleOptions" :key="r" :value="r">{{ r }}</option>
              </select>
            </div>
            <div>
              <label :for="`${nu}-groups`" class="mb-1 block text-[12px] font-medium">Groups</label>
              <input
                :id="`${nu}-groups`"
                v-model="formGroups"
                placeholder="comma-separated, e.g. eng, ops"
                class="field-input"
              />
            </div>
            <div class="mt-6 flex justify-end gap-3 border-t border-border/40 pt-5">
              <UiButton type="button" variant="ghost" size="sm" @click="showCreate = false">Cancel</UiButton>
              <UiButton
                type="submit"
                size="sm"
                :disabled="creating || emailCheckState === 'exists' || phoneCheckState === 'exists' || usernameCheckState === 'exists'"
              >
                {{ creating ? "Creating…" : "Create" }}
              </UiButton>
            </div>
          </form>
        </div>
      </div>
    </Teleport>

    <Teleport to="body">
      <div
        v-if="showImport"
        class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4 sm:items-center"
      >
        <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="closeImport" />
        <div
          ref="importPanel"
          role="dialog"
          aria-modal="true"
          aria-label="Import users from JSON"
          tabindex="-1"
          class="relative z-10 my-auto w-full max-w-md max-h-[calc(100dvh-2rem)] overflow-y-auto overscroll-contain surface-card p-6 focus:outline-none"
          @keydown="a11yImport.onKeydown"
          @keydown.esc="closeImport"
        >
          <h3 class="mb-5 text-[15px] font-semibold">Import users from JSON</h3>

          <div class="space-y-3">
            <div>
              <p class="mb-1 block text-[12px] font-medium">1. Get the template</p>
              <p class="type-meta mb-2">
                Only <span class="font-medium text-foreground">email</span> is
                required; <code class="rounded-lg bg-muted/40 px-1 py-0.5 text-[11px]">username</code>,
                <code class="rounded-lg bg-muted/40 px-1 py-0.5 text-[11px]">display_name</code>,
                <code class="rounded-lg bg-muted/40 px-1 py-0.5 text-[11px]">role</code>
                (member/manager/admin),
                <code class="rounded-lg bg-muted/40 px-1 py-0.5 text-[11px]">groups</code>,
                <code class="rounded-lg bg-muted/40 px-1 py-0.5 text-[11px]">phone</code> and
                <code class="rounded-lg bg-muted/40 px-1 py-0.5 text-[11px]">password</code>
                are optional. Omit password for a passwordless (SSO/reset) account.
              </p>
              <a
                href="/users-import-template.json"
                download
                :class="buttonClass('secondary', 'sm')"
              >
                <Download class="h-4 w-4" />
                Download template
              </a>
            </div>

            <div>
              <p class="mb-1 block text-[12px] font-medium">2. Upload the filled-in file</p>
              <input
                ref="importInput"
                type="file"
                accept="application/json,.json"
                class="hidden"
                @change="onImportFile"
              />
              <UiButton
                type="button"
                variant="secondary"
                size="sm"
                :disabled="importing"
                @click="importInput?.click()"
              >
                <Upload class="h-4 w-4" />
                Choose JSON file…
              </UiButton>
              <span v-if="pendingFileName" class="ml-2 text-[12px] text-muted-foreground">
                {{ pendingFileName }}
              </span>
            </div>
          </div>

          <p v-if="importError" class="field-error mt-4">{{ importError }}</p>

          <div
            v-if="importPreview"
            class="mt-4 surface-inset p-3 text-[12px]"
          >
            Preview OK — would create
            {{ importPreview.created.length }}<template v-if="importPreview.updated.length">,
            update {{ importPreview.updated.length }}</template><template v-if="importPreview.skipped.length">,
            skip {{ importPreview.skipped.length }}</template>.
            Nothing is written until you confirm.
          </div>

          <div class="mt-6 flex justify-end gap-3 border-t border-border/40 pt-5">
            <UiButton type="button" variant="ghost" size="sm" @click="closeImport">
              Cancel
            </UiButton>
            <UiButton
              type="button"
              size="sm"
              :disabled="!importPreview || importing"
              @click="commitImport"
            >
              {{ importing ? "Working…" : "Import" }}
            </UiButton>
          </div>
        </div>
      </div>
    </Teleport>

    <Teleport to="body">
      <div
        v-if="editing"
        class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4 sm:items-center"
      >
        <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="editing = null" />
        <div
          ref="editPanel"
          role="dialog"
          aria-modal="true"
          aria-label="Edit User"
          tabindex="-1"
          class="relative z-10 my-auto w-full max-w-md max-h-[calc(100dvh-2rem)] overflow-y-auto overscroll-contain surface-card p-6 focus:outline-none"
          @keydown="a11yEdit.onKeydown"
          @keydown.esc="editing = null"
        >
          <h3 class="mb-5 text-[15px] font-semibold">Edit User</h3>
          <form class="space-y-4" @submit.prevent="onSaveEdit">
            <div>
              <label :for="`${eu}-email`" class="mb-1 block text-[12px] font-medium">Email</label>
              <input :id="`${eu}-email`" v-model="editEmail" type="email" required class="field-input" />
            </div>
            <div>
              <label :for="`${eu}-username`" class="mb-1 block text-[12px] font-medium">Username</label>
              <input :id="`${eu}-username`" v-model="editUsername" class="field-input" placeholder="Optional login name" />
              <!-- The directory link carries a username exception (a separate
                   account, or "keep current username"): this field is the way
                   to end the blank state, and the sync will not overwrite it. -->
              <p
                v-if="editing?.directory_username_unmanaged"
                class="type-meta mt-1 text-amber-700"
              >
                The directory does not manage this account's username — set it here when
                wanted, and the sync leaves it alone.
              </p>
              <p v-if="editUsernameCheckState === 'exists'" class="mt-1 text-[11px] text-red-500">
                This username is already taken.
              </p>
              <p v-else-if="editUsernameCheckState === 'checking'" class="mt-1 text-[11px] text-muted-foreground">
                Checking…
              </p>
            </div>
            <div>
              <label :for="`${eu}-display-name`" class="mb-1 block text-[12px] font-medium">Display name</label>
              <input :id="`${eu}-display-name`" v-model="editDisplayName" required class="field-input" />
            </div>
            <div>
              <label :for="`${eu}-phone`" class="mb-1 block text-[12px] font-medium">Phone</label>
              <input :id="`${eu}-phone`" v-model="editPhone" class="field-input" placeholder="e.g. +86 138 0000 0000" />
              <p v-if="editPhoneCheckState === 'exists'" class="mt-1 text-[11px] text-red-500">
                This phone is already registered.
              </p>
              <p v-else-if="editPhoneCheckState === 'checking'" class="mt-1 text-[11px] text-muted-foreground">
                Checking…
              </p>
            </div>
            <div>
              <label :for="`${eu}-role`" class="mb-1 block text-[12px] font-medium">Role</label>
              <select :id="`${eu}-role`" v-model="editRole" class="field-input">
                <option v-for="r in roleOptions" :key="r" :value="r">{{ r }}</option>
              </select>
            </div>
            <div>
              <label :for="`${eu}-status`" class="mb-1 block text-[12px] font-medium">Status</label>
              <select :id="`${eu}-status`" v-model="editStatus" class="field-input">
                <option value="active">active</option>
                <option value="disabled">frozen</option>
              </select>
              <!-- Saving after an upstream freeze is not a no-op — it clears
                   the local hold — but it does not un-freeze the account, and
                   saying so here is the difference between that and a bug. -->
              <p
                v-if="editing && !editing.can_enable"
                class="type-meta mt-1 text-amber-700"
              >
                Held by {{ editing.disabled_by.join(" + ") }}: choosing active clears the
                local freeze only, and the account stays frozen until that authority lets go.
              </p>
            </div>
            <label class="flex items-start gap-2 text-sm">
              <input v-model="editMfaRequired" type="checkbox" class="mt-0.5 rounded" />
              <span>
                <span class="block text-[12px] font-medium">Require MFA</span>
                <span class="type-meta">Force authenticator setup on next login if not enabled</span>
              </span>
            </label>
            <label class="flex items-start gap-2 text-sm">
              <input v-model="editMustChangePassword" type="checkbox" class="mt-0.5 rounded" />
              <span>
                <span class="block text-[12px] font-medium">Require password change</span>
                <span class="type-meta">Force this user to set a new password on next login</span>
              </span>
            </label>
            <div>
              <label :for="`${eu}-groups`" class="mb-1 block text-[12px] font-medium">Groups</label>
              <input
                :id="`${eu}-groups`"
                v-model="editGroups"
                placeholder="comma-separated, e.g. eng, ops"
                class="field-input"
              />
            </div>
            <div v-if="editing.role !== 'admin'">
              <label :for="`${eu}-password`" class="mb-1 block text-[12px] font-medium">New password</label>
              <input
                :id="`${eu}-password`"
                v-model="editPassword"
                type="password"
                minlength="10"
                placeholder="Leave blank to keep"
                title="10+ characters with upper, lower case and a digit"
                class="field-input"
              />
            </div>
            <div v-else class="notice notice-warning text-xs">
              Administrators set their own password through a one-time reset link
              (row menu: <span class="font-medium">Send password reset link</span>).
            </div>
            <div class="mt-6 flex justify-end gap-3 border-t border-border/40 pt-5">
              <UiButton type="button" variant="ghost" size="sm" @click="editing = null">Cancel</UiButton>
              <UiButton type="submit" size="sm" :disabled="saving || editPhoneCheckState === 'exists' || editUsernameCheckState === 'exists'">
                {{ saving ? "Saving…" : "Save" }}
              </UiButton>
            </div>
          </form>
        </div>
      </div>
    </Teleport>
    <Teleport to="body">
      <div
        v-if="appsUser"
        class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4 sm:items-center"
      >
        <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="appsUser = null" />
        <div
          ref="appsPanel"
          role="dialog"
          aria-modal="true"
          :aria-label="`Connected apps of ${appsUser.email}`"
          tabindex="-1"
          class="surface-card relative z-10 my-auto max-h-[calc(100dvh-2rem)] w-full max-w-lg overflow-y-auto overscroll-contain p-6 focus:outline-none"
          @keydown="a11yApps.onKeydown"
          @keydown.esc="appsUser = null"
        >
          <h3 class="text-[15px] font-semibold">Connected apps</h3>
          <p class="type-meta mb-4 mt-1">{{ appsUser.email }}</p>
          <p v-if="appsError" class="field-error mb-3">{{ appsError }}</p>
          <p
            v-if="appsLoading"
            class="py-6 text-center text-sm text-muted-foreground"
          >
            Loading…
          </p>
          <p
            v-else-if="appsRows.length === 0"
            class="py-6 text-center text-sm text-muted-foreground"
          >
            No connected platforms — this user has not granted any application.
          </p>
          <ul v-else class="space-y-2">
            <li
              v-for="app in appsRows"
              :key="app.client_id"
              class="flex items-center justify-between gap-3 rounded-xl bg-muted/40 px-3 py-2"
            >
              <div class="min-w-0">
                <p class="truncate text-[13px] font-medium">
                  {{ app.client_name || app.client_id }}
                  <span
                    v-if="!app.enabled"
                    class="chip chip-warning ml-1 align-middle"
                    title="The platform is disabled - sign-in is refused despite the grant"
                  >
                    Platform off
                  </span>
                </p>
                <p class="type-meta truncate text-[11px]">
                  Granted {{ new Date(app.granted_at).toLocaleDateString() }}
                  <template v-if="app.scopes.length"> · {{ app.scopes.join(" ") }}</template>
                </p>
              </div>
              <UiButton
                variant="ghost"
                size="sm"
                class="shrink-0 text-destructive hover:bg-destructive/10"
                :disabled="appsLoading"
                @click="onRevokeApp(app)"
              >
                Revoke
              </UiButton>
            </li>
          </ul>
          <div class="mt-6 flex justify-end border-t border-border/40 pt-5">
            <UiButton variant="secondary" size="sm" @click="appsUser = null">Close</UiButton>
          </div>
        </div>
      </div>
    </Teleport>
    <Teleport to="body">
      <div
        v-if="sessionsUser"
        class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4 sm:items-center"
      >
        <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="sessionsUser = null" />
        <div
          ref="sessionsPanel"
          role="dialog"
          aria-modal="true"
          :aria-label="`Sessions of ${sessionsUser.email}`"
          tabindex="-1"
          class="surface-card relative z-10 my-auto max-h-[calc(100dvh-2rem)] w-full max-w-2xl overflow-y-auto overscroll-contain p-6 focus:outline-none"
          @keydown="a11ySessions.onKeydown"
          @keydown.esc="sessionsUser = null"
        >
          <h3 class="text-[15px] font-semibold">Sessions</h3>
          <p class="type-meta mb-4 mt-1">{{ sessionsUser.email }}</p>
          <p v-if="sessionsError" class="field-error mb-3">{{ sessionsError }}</p>
          <p
            v-if="sessionsLoading"
            class="py-6 text-center text-sm text-muted-foreground"
          >
            Loading…
          </p>
          <p
            v-else-if="sessionsRows.length === 0"
            class="py-6 text-center text-sm text-muted-foreground"
          >
            {{ sessionsNote || "No active sessions — the account is signed in nowhere." }}
          </p>
          <div v-else class="overflow-x-auto">
            <table class="w-full text-[13px]">
              <thead>
                <tr class="border-b border-border/40">
                  <th class="px-3 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                    Platform
                  </th>
                  <th class="px-3 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                    Signed in
                  </th>
                  <th class="px-3 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                    Last seen
                  </th>
                  <th class="px-3 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                    Client IP
                  </th>
                  <th class="px-3 py-2.5 text-right text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="s in sessionsRows"
                  :key="s.id"
                  class="border-b border-border/40 last:border-0 hover:bg-muted/40"
                >
                  <td class="max-w-[14rem] px-3 py-3">
                    <div class="truncate font-medium">{{ platformOf(s) }}</div>
                    <div class="truncate font-mono text-[10px] text-muted-foreground/70" :title="s.user_agent ?? ''">
                      {{ s.user_agent || "—" }}
                    </div>
                  </td>
                  <td class="whitespace-nowrap px-3 py-3 text-xs tabular-nums text-muted-foreground">
                    {{ new Date(s.created_at).toLocaleString() }}
                  </td>
                  <td class="whitespace-nowrap px-3 py-3 text-xs tabular-nums text-muted-foreground">
                    {{ new Date(s.last_seen_at).toLocaleString() }}
                  </td>
                  <td class="whitespace-nowrap px-3 py-3 font-mono text-xs">
                    {{ s.ip || "—" }}
                  </td>
                  <td class="whitespace-nowrap px-3 py-3 text-right">
                    <UiButton
                      variant="ghost"
                      size="sm"
                      class="text-destructive hover:bg-destructive/10"
                      :disabled="sessionsRevokingId === s.id || sessionsRevoking"
                      @click="onRevokeOneSession(s)"
                    >
                      <LogOut class="h-3.5 w-3.5" />
                      Sign out
                    </UiButton>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <p v-if="sessionsNote && sessionsRows.length" class="type-meta mt-2 text-xs">
            {{ sessionsNote }}
          </p>
          <div class="mt-6 flex justify-between border-t border-border/40 pt-5">
            <UiButton
              variant="ghost"
              size="sm"
              class="text-destructive hover:bg-destructive/10"
              :disabled="sessionsRevoking || sessionsRows.length === 0"
              @click="onRevokeAllSessions"
            >
              <LogOut class="h-3.5 w-3.5" />
              Revoke all sessions
            </UiButton>
            <UiButton variant="secondary" size="sm" @click="sessionsUser = null">Close</UiButton>
          </div>
        </div>
      </div>
    </Teleport>
    <Teleport to="body">
      <div
        v-if="identitiesUser"
        class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-4 sm:items-center"
      >
        <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="identitiesUser = null" />
        <div
          ref="identitiesPanel"
          role="dialog"
          aria-modal="true"
          :aria-label="`Sign-in identities of ${identitiesUser.email}`"
          tabindex="-1"
          class="surface-card relative z-10 my-auto max-h-[calc(100dvh-2rem)] w-full max-w-lg overflow-y-auto overscroll-contain p-6 focus:outline-none"
          @keydown="a11yIdentities.onKeydown"
          @keydown.esc="identitiesUser = null"
        >
          <h3 class="text-[15px] font-semibold">Sign-in identities</h3>
          <p class="type-meta mb-4 mt-1">{{ identitiesUser.email }}</p>
          <p v-if="identitiesError" class="field-error mb-3">{{ identitiesError }}</p>
          <p
            v-if="identitiesLoading"
            class="py-6 text-center text-sm text-muted-foreground"
          >
            Loading…
          </p>
          <p
            v-else-if="identityRows.length === 0"
            class="py-6 text-center text-sm text-muted-foreground"
          >
            No third-party identities — this account signs in with local credentials only.
          </p>
          <ul v-else class="space-y-2">
            <li
              v-for="identity in identityRows"
              :key="identity.provider_code"
              class="flex items-center justify-between gap-3 rounded-xl bg-muted/40 px-3 py-2"
            >
              <div class="min-w-0">
                <p class="truncate text-[13px] font-medium">{{ identity.provider_name }}</p>
                <p class="type-meta truncate text-[11px]">
                  Linked {{ new Date(identity.linked_at).toLocaleDateString() }}
                  <template v-if="identity.email"> · {{ identity.email }}</template>
                </p>
              </div>
              <UiButton
                variant="ghost"
                size="sm"
                class="shrink-0 text-destructive hover:bg-destructive/10"
                :disabled="identitiesLoading"
                @click="onUnlinkIdentity(identity)"
              >
                <Link2Off class="h-3.5 w-3.5" />
                Unlink
              </UiButton>
            </li>
          </ul>
          <div class="mt-6 flex justify-end border-t border-border/40 pt-5">
            <UiButton variant="secondary" size="sm" @click="identitiesUser = null">Close</UiButton>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>
