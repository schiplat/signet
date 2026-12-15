<script setup lang="ts">
import {
  AppWindow,
  BookUser,
  KeyRound,
  Link2,
  MonitorSmartphone,
  ScrollText,
  Search,
  Send,
  UserRound,
  Waypoints,
} from "@lucide/vue";
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { useRouter, type RouteLocationRaw } from "vue-router";
import { globalSearch, type SearchResult } from "@/lib/api";
import { useAuthStore } from "@/stores/auth";

/*
 * The top-bar ⌘K search: a jump list, never a report. The server answers with
 * the types it actually searched (`searched`) and the chips render from that,
 * so a missing type reads as a permission, not an error. Members never see
 * the box at all — their searchable surface is their own two pages.
 */
const router = useRouter();
const auth = useAuthStore();

const MIN_QUERY_LEN = 2;

/** The searchable universe, in backend `searched` order. Admin-only types are
 *  absent from every response a manager gets. */
const TYPES = [
  { key: "user", label: "Users", adminOnly: false, icon: UserRound },
  { key: "group", label: "Groups", adminOnly: false, icon: BookUser },
  { key: "client", label: "Apps", adminOnly: false, icon: AppWindow },
  { key: "device", label: "Devices", adminOnly: false, icon: MonitorSmartphone },
  { key: "consent", label: "Consents", adminOnly: false, icon: KeyRound },
  { key: "audit", label: "Audit", adminOnly: false, icon: ScrollText },
  { key: "provider", label: "Providers", adminOnly: true, icon: Link2 },
  { key: "webhook", label: "Webhooks", adminOnly: true, icon: Send },
  { key: "source", label: "Sources", adminOnly: true, icon: Waypoints },
] as const;

const labelFor = (key: string) => TYPES.find((t) => t.key === key)?.label ?? key;

/** Placeholder and the pre-search hint name the types this caller can search
 *  (admin sees all nine); `searched` is empty before the first query, so the
 *  role decides — the 2-character contract is never loosened just to fetch
 *  the scope. */
const scopeLabels = computed(() =>
  (auth.isAdmin ? [...TYPES] : TYPES.filter((t) => !t.adminOnly)).map((t) =>
    t.label.toLowerCase(),
  ),
);

const placeholder = computed(() => `Search ${scopeLabels.value.slice(0, 3).join(", ")}…`);

const q = ref("");
const open = ref(false);
const loading = ref(false);
const failed = ref(false);
const searched = ref<string[]>([]);
const results = ref<SearchResult[]>([]);
const selected = ref(-1);
const activeType = ref<string | null>(null);

const inputEl = ref<HTMLInputElement | null>(null);
const rootEl = ref<HTMLElement | null>(null);

let timer: ReturnType<typeof setTimeout> | undefined;
let seq = 0;

async function runSearch(term: string) {
  const mine = ++seq;
  loading.value = true;
  try {
    const out = await globalSearch(term, activeType.value ? [activeType.value] : undefined);
    if (mine !== seq) return; // a newer query already answered
    failed.value = false;
    searched.value = out.searched;
    results.value = out.results;
    selected.value = out.results.length ? 0 : -1;
  } catch {
    if (mine !== seq) return;
    failed.value = true;
    searched.value = [];
    results.value = [];
    selected.value = -1;
  } finally {
    if (mine === seq) loading.value = false;
  }
}

watch(q, () => {
  clearTimeout(timer);
  const term = q.value.trim();
  if (term.length < MIN_QUERY_LEN) {
    searched.value = [];
    results.value = [];
    selected.value = -1;
    return;
  }
  timer = setTimeout(() => runSearch(term), 250);
});

// Narrowing by type re-runs at once — the term is already debounced.
watch(activeType, () => {
  const term = q.value.trim();
  if (term.length >= MIN_QUERY_LEN) void runSearch(term);
});

/** Jump mapping: the one place that knows where a hit lands. Signet has no
 *  detail routes, so every hit deep-links into its list page's filter — the
 *  page reads `?q=` and shows everything matching the needle, not just the
 *  one row that was clicked. */
function targetFor(r: SearchResult): RouteLocationRaw {
  const needle = q.value.trim();
  switch (r.type) {
    case "user":
      return { name: "directory", query: needle ? { q: needle } : undefined };
    case "group":
      // The tree is the Directory page's filter: a group hit selects the group
      // itself, not a user-name search.
      return { name: "directory", query: { group: r.id } };
    case "client":
      return { name: "clients", query: { q: needle } };
    case "device":
      return { name: "devices", query: { q: needle } };
    case "consent":
      return { name: "consents", query: { q: needle } };
    case "audit":
      return { name: "audit-logs", query: { q: needle } };
    case "provider":
      return { name: "providers", query: { q: needle } };
    case "webhook":
      return { name: "webhooks", query: { q: needle } };
    case "source":
      return { name: "directory-sync", query: { q: needle } };
    default:
      return { name: "overview" };
  }
}

function jump(r: SearchResult) {
  // Resolve the target while `q` still holds the needle — clearing the box
  // first left `targetFor` with an empty search term (`?q=`).
  const target = targetFor(r);
  open.value = false;
  q.value = "";
  results.value = [];
  searched.value = [];
  activeType.value = null;
  void router.push(target);
}

function close() {
  open.value = false;
  inputEl.value?.blur();
}

function onInputBlur() {
  // Let a click on a result land first (mousedown → jump runs before blur's
  // DOM update); closing on the next tick keeps that race harmless.
  setTimeout(() => {
    if (!rootEl.value?.contains(document.activeElement)) open.value = false;
  }, 0);
}

function onDocClick(e: MouseEvent) {
  if (open.value && rootEl.value && !rootEl.value.contains(e.target as Node)) {
    open.value = false;
  }
}

function onDocKeydown(e: KeyboardEvent) {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    open.value = true;
    inputEl.value?.focus();
  }
}

function onInputKeydown(e: KeyboardEvent) {
  if (e.key === "ArrowDown") {
    e.preventDefault();
    if (results.value.length) selected.value = Math.min(selected.value + 1, results.value.length - 1);
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    selected.value = Math.max(selected.value - 1, 0);
  } else if (e.key === "Enter") {
    const hit = results.value[selected.value];
    if (hit) jump(hit);
  } else if (e.key === "Escape") {
    close();
  }
}

onMounted(() => {
  document.addEventListener("click", onDocClick);
  document.addEventListener("keydown", onDocKeydown);
});
onUnmounted(() => {
  clearTimeout(timer);
  document.removeEventListener("click", onDocClick);
  document.removeEventListener("keydown", onDocKeydown);
});

const adminOnlyLabels = TYPES.filter((t) => t.adminOnly).map((t) => t.label);
</script>

<template>
  <div ref="rootEl" class="relative w-full max-w-xs" role="search">
    <Search
      class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground"
    />
    <input
      ref="inputEl"
      v-model="q"
      type="text"
      class="field-input h-8 w-full py-0 pl-8 pr-12 text-xs"
      :placeholder="placeholder"
      :aria-expanded="open"
      aria-label="Global search"
      autocomplete="off"
      @focus="open = true"
      @blur="onInputBlur"
      @keydown="onInputKeydown"
    />
    <kbd
      class="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 rounded-lg border border-border/40 bg-muted/40 px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground"
    >⌘K</kbd>

    <div
      v-if="open"
      class="surface-overlay absolute left-0 right-0 top-full z-50 mt-1.5 overflow-hidden"
      role="listbox"
      aria-label="Search results"
    >
      <!-- Scope chips: rendered from `searched`, so what the caller may search
           is always on the table — a missing type is a permission, not a bug. -->
      <div class="flex flex-wrap items-center gap-1 border-b border-border/40 px-3 py-2">
        <button
          type="button"
          class="rounded-lg px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide transition-colors"
          :class="!activeType ? 'bg-muted text-foreground' : 'text-muted-foreground hover:bg-muted/40'"
          @click="activeType = null"
        >
          All
        </button>
        <button
          v-for="key in searched"
          :key="key"
          type="button"
          class="rounded-lg px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide transition-colors"
          :class="activeType === key ? 'bg-muted text-foreground' : 'text-muted-foreground hover:bg-muted/40'"
          @click="activeType = key"
        >
          {{ labelFor(key) }}
        </button>
      </div>

      <!-- Not searching yet: state the scope so the panel is never a blank box. -->
      <p
        v-if="q.trim().length < MIN_QUERY_LEN"
        class="px-3 py-6 text-center text-xs text-muted-foreground"
      >
        Type at least {{ MIN_QUERY_LEN }} characters — searching
        {{ scopeLabels.join(", ") }}
      </p>

      <p
        v-else-if="failed && !loading"
        class="px-3 py-6 text-center text-xs text-muted-foreground"
      >
        Search failed — try again.
      </p>

      <p
        v-else-if="results.length === 0 && !loading"
        class="px-3 py-6 text-center text-xs text-muted-foreground"
      >
        No matches for “{{ q.trim() }}”. You can search:
        {{ searched.map(labelFor).join(", ") || "nothing here" }}
        <span v-if="!auth.isAdmin">
          · {{ adminOnlyLabels.join(", ") }} are admin-only</span>
      </p>

      <p
        v-else-if="loading && results.length === 0"
        class="px-3 py-6 text-center text-xs text-muted-foreground"
      >
        Searching…
      </p>

      <ul v-else class="max-h-96 overflow-y-auto py-1">
        <li v-for="(r, i) in results" :key="`${r.type}:${r.id}:${i}`">
          <button
            type="button"
            role="option"
            :aria-selected="i === selected"
            class="flex w-full items-center gap-2.5 px-3 py-2 text-left transition-colors"
            :class="i === selected ? 'bg-muted text-foreground' : 'hover:bg-muted/40'"
            @mousedown.prevent="jump(r)"
            @mousemove="selected = i"
          >
            <component
              :is="TYPES.find((t) => t.key === r.type)?.icon ?? Search"
              class="h-3.5 w-3.5 flex-none text-muted-foreground"
            />
            <span class="min-w-0 flex-1">
              <span class="block truncate text-sm">{{ r.label }}</span>
              <span v-if="r.sub" class="type-meta block truncate">{{ r.sub }}</span>
            </span>
            <span class="flex-none text-[11px] uppercase tracking-wide text-muted-foreground">
              {{ labelFor(r.type) }}
            </span>
          </button>
        </li>
      </ul>
    </div>
  </div>
</template>
