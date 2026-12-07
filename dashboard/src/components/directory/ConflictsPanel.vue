<script setup lang="ts">
import {
  ChevronDown,
  ChevronRight,
  CircleAlert,
  Copy,
  Undo2,
  X,
} from "@lucide/vue";
import { computed, onMounted, ref } from "vue";
import UiButton from "@/components/ui/UiButton.vue";
import { useDialog } from "@/composables/useDialog";
import {
  ignoreDirectoryConflict,
  keepDirectoryUsername,
  linkDirectoryConflict,
  listDirectoryConflicts,
  listIgnoredDirectoryEntries,
  separateDirectoryConflict,
  undoDirectoryConflict,
  unignoreDirectoryEntry,
  type DirectoryConflict,
  type IgnoredDirectoryEntry,
} from "@/lib/api";

/**
 * "Needs attention" — the sync's open problems and the decisions that close
 * them. Hidden entirely when there is nothing to decide, so the sync page
 * looks the same as before on a quiet instance.
 *
 * The component owns its data and exposes `reload`, which the sync page calls
 * after a run finishes so the panel reflects what that run found.
 */

const props = defineProps<{ onDecision?: () => void }>();

const conflicts = ref<DirectoryConflict[]>([]);
const ignoredCount = ref(0);
const loading = ref(true);
const error = ref("");
const busyId = ref<string | null>(null);

async function reload() {
  error.value = "";
  try {
    const data = await listDirectoryConflicts();
    conflicts.value = data.conflicts;
    ignoredCount.value = data.ignored_count;
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Failed to load conflicts";
  } finally {
    loading.value = false;
  }
}
onMounted(reload);
defineExpose({ reload });

/** `open` problems first, then the ones waiting for their confirming run. */
const ordered = computed(() =>
  [...conflicts.value].sort((a, b) => {
    if (a.status !== b.status) return a.status === "open" ? -1 : 1;
    return a.first_seen_at < b.first_seen_at ? -1 : 1;
  }),
);

/** Why the entry is held: one line, the owner named as a person. */
function blockedLine(c: DirectoryConflict): string {
  const what = c.field === "email" ? "Email" : "Username";
  const value = c.kind === "duplicate_in_run" ? c.value : `“${c.value}”`;
  if (c.kind === "duplicate_in_run") {
    return `${what} ${value} is used by two entries in the directory`;
  }
  if (c.kind === "linked_change") {
    return `${what} ${value} is taken by another account`;
  }
  const holder = c.owner ? personLine(c.owner) : "another account";
  return `${what} ${value} is already used by ${holder}`;
}

function personLine(o: { display_name: string; email: string }): string {
  return o.display_name && o.display_name !== o.email
    ? `${o.display_name} (${o.email})`
    : o.email;
}

// ── Review dialog ──────────────────────────────────────────────────────────

const review = ref<DirectoryConflict | null>(null);
const reviewError = ref("");
const panelEl = ref<HTMLElement | null>(null);
const showPanel = computed(() => review.value !== null);
const a11y = useDialog(panelEl, showPanel);

function openReview(c: DirectoryConflict) {
  reviewError.value = "";
  review.value = c;
}

function closeReview() {
  review.value = null;
}

async function decide(
  c: DirectoryConflict,
  action: "link" | "separate" | "keep_username" | "ignore",
) {
  busyId.value = c.id;
  reviewError.value = "";
  try {
    if (action === "link") await linkDirectoryConflict(c.id);
    else if (action === "separate") await separateDirectoryConflict(c.id);
    else if (action === "keep_username") await keepDirectoryUsername(c.id);
    else await ignoreDirectoryConflict(c.id);
    review.value = null;
    await reload();
    props.onDecision?.();
  } catch (e) {
    reviewError.value = e instanceof Error ? e.message : "The decision was not saved";
  } finally {
    busyId.value = null;
  }
}

async function onUndo(c: DirectoryConflict) {
  busyId.value = c.id;
  error.value = "";
  try {
    await undoDirectoryConflict(c.id);
    await reload();
    props.onDecision?.();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Could not undo the decision";
  } finally {
    busyId.value = null;
  }
}

/** Status label: what the row is waiting for. */
function statusLine(c: DirectoryConflict): string {
  if (c.status !== "pending") return "";
  if (c.action === "link") return "Link pending";
  if (c.action === "separate") return "Separate account pending";
  if (c.action === "keep_username") return "Keep username pending";
  return "Decision pending";
}

/** Why a closed decision is closed, for the footer list. */
function closedReasons(c: DirectoryConflict): { label: string; reason: string }[] {
  if (c.status === "pending") return [];
  const rows: { label: string; reason: string }[] = [];
  const add = (label: string, reason: string | null) => {
    if (reason !== null) rows.push({ label, reason });
  };
  add("Link accounts", c.options.link);
  add("Create separate account", c.options.separate);
  add("Keep username", c.options.keep_username);
  add("Ignore entry", c.options.ignore);
  return rows;
}

// ── Ignored list ───────────────────────────────────────────────────────────

const ignored = ref<IgnoredDirectoryEntry[]>([]);
const showIgnored = ref(false);
const ignoredLoading = ref(false);

async function toggleIgnored() {
  showIgnored.value = !showIgnored.value;
  if (showIgnored.value && ignored.value.length === 0) {
    ignoredLoading.value = true;
    try {
      ignored.value = await listIgnoredDirectoryEntries();
    } finally {
      ignoredLoading.value = false;
    }
  }
}

async function onStopIgnoring(entry: IgnoredDirectoryEntry) {
  ignoredLoading.value = true;
  error.value = "";
  try {
    await unignoreDirectoryEntry(entry.id);
    ignored.value = await listIgnoredDirectoryEntries();
    ignoredCount.value = ignored.value.length;
    showIgnored.value = ignored.value.length > 0;
    props.onDecision?.();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Could not remove the entry";
  } finally {
    ignoredLoading.value = false;
  }
}

async function onCopyDetails(c: DirectoryConflict) {
  const details = [
    `Source: ${c.source} (${c.source_kind})`,
    `External id: ${c.external_id}`,
    c.external_dn ? `DN: ${c.external_dn}` : null,
    `Email: ${c.entry_email}`,
    c.entry_username ? `Username: ${c.entry_username}` : null,
    `Display name: ${c.entry_display_name}`,
    `Blocked: ${blockedLine(c)}`,
  ]
    .filter(Boolean)
    .join("\n");
  try {
    await navigator.clipboard.writeText(details);
  } catch {
    // Clipboard access is a convenience, not a promise.
  }
}
</script>

<template>
  <section
    v-if="!loading && (ordered.length > 0 || ignoredCount > 0)"
    class="surface-card"
    aria-labelledby="sync-conflicts-heading"
  >
    <div class="border-b border-border/40 px-6 py-4">
      <h2 id="sync-conflicts-heading" class="flex items-center gap-2 text-sm font-semibold">
        <CircleAlert class="h-4 w-4 text-amber-600" />
        Needs attention
      </h2>
      <p class="type-meta mt-1">
        {{ ordered.length }} {{ ordered.length === 1 ? "entry needs" : "entries need" }} a decision
        before it can be synced. Nothing has been changed.
      </p>
    </div>

    <p v-if="error" class="field-error mx-6 mt-4">{{ error }}</p>

    <table v-if="ordered.length" class="w-full text-sm">
      <thead>
        <tr
          class="border-b border-border/40 text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80"
        >
          <th scope="col" class="py-2.5 pl-6 pr-3 text-left font-medium">From the directory</th>
          <th scope="col" class="px-3 py-2.5 text-left font-medium">Why it is blocked</th>
          <th scope="col" class="px-3 py-2.5 text-left font-medium">First seen</th>
          <th scope="col" class="py-2.5 pl-3 pr-6 text-right font-medium">Action</th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="c in ordered"
          :key="c.id"
          class="border-b border-border/40 last:border-0 hover:bg-muted/40"
        >
          <td class="py-3 pl-6 pr-3 align-top">
            <div class="flex items-center gap-2">
              <span class="font-medium">{{ c.entry_display_name }}</span>
              <!-- The sync source: conflicts from several sources share this
                   panel, so every row names its own. -->
              <span class="chip chip-info" :title="`Sync source: ${c.source}`">
                {{ c.source }}
              </span>
            </div>
            <div class="type-meta">{{ c.entry_email }}</div>
          </td>
          <td class="px-3 py-3 align-top">
            <div>{{ blockedLine(c) }}</div>
            <div
              v-if="c.status === 'pending'"
              class="notice notice-success mt-1 inline-flex items-center gap-1.5 text-xs"
            >
              {{ statusLine(c) }}
            </div>
          </td>
          <td class="type-meta px-3 py-3 align-top whitespace-nowrap">
            {{ new Date(c.first_seen_at).toLocaleDateString() }}
          </td>
          <td class="py-3 pl-3 pr-6 text-right align-top">
            <div class="inline-flex items-center gap-2">
              <UiButton
                v-if="c.status === 'pending'"
                variant="ghost"
                size="sm"
                :disabled="busyId === c.id"
                @click="onUndo(c)"
              >
                <Undo2 class="h-3.5 w-3.5" />
                Undo
              </UiButton>
              <UiButton
                v-else
                size="sm"
                :disabled="busyId === c.id"
                @click="openReview(c)"
              >
                Review…
              </UiButton>
            </div>
          </td>
        </tr>
      </tbody>
    </table>

    <div v-if="ignoredCount > 0 || ignored.length" class="border-t border-border/40 px-6 py-3">
      <button
        class="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
        @click="toggleIgnored"
      >
        <ChevronRight v-if="!showIgnored" class="h-3.5 w-3.5" />
        <ChevronDown v-else class="h-3.5 w-3.5" />
        {{ ignoredCount }} {{ ignoredCount === 1 ? "entry" : "entries" }} ignored
      </button>
      <table v-if="showIgnored" class="mt-2 w-full text-sm">
        <tbody>
          <tr v-for="entry in ignored" :key="entry.id" class="border-t border-border/40">
            <td class="py-2 pr-3 align-top">
              <div class="flex items-center gap-2">
                <span class="font-medium">{{ entry.entry_display_name }}</span>
                <span class="chip chip-info" :title="`Sync source: ${entry.source}`">
                  {{ entry.source }}
                </span>
              </div>
              <div class="type-meta">{{ entry.entry_email }}</div>
            </td>
            <td class="py-2 text-right align-top">
              <UiButton
                variant="ghost"
                size="sm"
                :disabled="ignoredLoading"
                @click="onStopIgnoring(entry)"
              >
                Stop ignoring
              </UiButton>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>

  <!-- Review dialog: the upstream entry beside the account holding the value. -->
  <Teleport to="body">
    <div v-if="review" class="fixed inset-0 z-50 flex items-center justify-center">
      <div class="absolute inset-0 bg-black/30 backdrop-blur-sm" @click="closeReview" />
      <div
        ref="panelEl"
        role="dialog"
        aria-modal="true"
        :aria-label="`Review directory entry ${review.entry_display_name}`"
        tabindex="-1"
        class="relative z-10 mx-4 max-h-[90vh] w-full max-w-3xl overflow-y-auto surface-card p-6 focus:outline-none"
        @keydown="a11y.onKeydown"
        @keydown.esc="closeReview"
      >
        <div class="mb-4 flex items-center justify-between">
          <h2 class="text-base font-semibold">Is this the same person?</h2>
          <button
            class="rounded-xl p-1.5 text-muted-foreground transition-colors hover:bg-muted/40 hover:text-foreground"
            type="button"
            aria-label="Close"
            @click="closeReview"
          >
            <X class="h-4 w-4" />
          </button>
        </div>

        <p class="type-meta mb-4">{{ blockedLine(review) }}.</p>

        <div class="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div class="surface-inset p-4">
            <p class="type-label mb-2">From the directory · {{ review.source }}</p>
            <p class="text-sm font-semibold">{{ review.entry_display_name }}</p>
            <p class="type-meta">{{ review.entry_email }}</p>
            <p v-if="review.entry_username" class="type-meta">
              Username {{ review.entry_username }}
            </p>
            <p class="type-meta mt-2">
              External id {{ review.external_id }}
              <template v-if="review.external_dn">
                <br />DN {{ review.external_dn }}
              </template>
            </p>
            <p class="type-meta mt-2">
              First seen {{ new Date(review.first_seen_at).toLocaleString() }}
              <br />
              Last seen {{ new Date(review.last_seen_at).toLocaleString() }}
            </p>
          </div>
          <div class="surface-inset p-4">
            <p class="type-label mb-2">Already in Signet</p>
            <template v-if="review.owner">
              <p class="text-sm font-semibold">{{ review.owner.display_name }}</p>
              <p class="type-meta">{{ review.owner.email }}</p>
              <p v-if="review.owner.username" class="type-meta">
                Username {{ review.owner.username }}
              </p>
              <p class="type-meta">
                {{ review.owner.role }} · {{ review.owner.status }}
              </p>
            </template>
            <p v-else class="type-meta">
              {{
                review.kind === "duplicate_in_run"
                  ? "Another entry of the same run carries this value."
                  : "The account holding this value could not be loaded; sync again."
              }}
            </p>
          </div>
        </div>

        <p v-if="reviewError" class="field-error mt-4">{{ reviewError }}</p>

        <!-- Consequences, above the buttons they belong to. -->
        <div v-if="review.options.link === null" class="notice notice-info mt-4 text-sm">
          <p class="font-medium">Linking hands the account to the directory:</p>
          <ul class="mt-1 list-inside list-disc">
            <li v-if="review.source_kind === 'ldap'">Sign-in uses the directory password</li>
            <li>Email, name and groups follow the directory</li>
            <li>The account is disabled if the entry leaves the directory</li>
          </ul>
        </div>

        <p v-if="review.status === 'pending'" class="notice notice-warning mt-4 text-sm">
          {{ statusLine(review) }} — undoing it lets you choose another.
        </p>

        <!-- The separate consequences sit beside the link ones: either choice
             is applied by the next run, and the account it creates is unlike a
             linked one in ways the operator has to act on. -->
        <div v-if="review.options.separate === null" class="notice notice-info mt-4 text-sm">
          <p class="font-medium">A separate account starts without a username:</p>
          <ul class="mt-1 list-inside list-disc">
            <li>
              The shared username stays with the existing account; this one signs in with
              {{ review.entry_email }}
            </li>
            <li>
              The directory never writes its username, so set one later on the Directory page
              (Edit → Username) if it is wanted
            </li>
            <li>Its email, name and groups still follow the directory</li>
          </ul>
        </div>

        <div class="mt-6 flex flex-wrap items-center justify-end gap-3 border-t border-border/40 pt-5">
          <button
            class="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
            type="button"
            @click="onCopyDetails(review)"
          >
            <Copy class="h-3.5 w-3.5" />
            Copy entry details
          </button>
          <div class="flex flex-1" />
          <UiButton
            v-if="review.options.ignore === null"
            variant="ghost"
            :disabled="busyId === review.id"
            @click="decide(review, 'ignore')"
          >
            Ignore entry
          </UiButton>
          <UiButton
            v-if="review.options.separate === null"
            variant="ghost"
            :disabled="busyId === review.id"
            @click="decide(review, 'separate')"
          >
            Create separate account
          </UiButton>
          <UiButton
            v-if="review.options.keep_username === null"
            variant="ghost"
            :disabled="busyId === review.id"
            @click="decide(review, 'keep_username')"
          >
            Keep current username
          </UiButton>
          <UiButton
            v-if="review.options.link === null"
            :disabled="busyId === review.id"
            @click="decide(review, 'link')"
          >
            Link accounts
          </UiButton>
        </div>

        <!-- The decisions that are closed, explained rather than hidden: a
             missing button must say why it is missing. -->
        <div v-if="closedReasons(review).length" class="surface-inset mt-4 p-3">
          <p class="type-label mb-2">Decisions not available</p>
          <dl class="space-y-1.5">
            <div v-for="row in closedReasons(review)" :key="row.label" class="text-xs">
              <dt class="inline font-medium">{{ row.label }}:</dt>
              <dd class="inline text-muted-foreground"> {{ row.reason }}</dd>
            </div>
          </dl>
        </div>
      </div>
    </div>
  </Teleport>
</template>
