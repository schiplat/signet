<script setup lang="ts">
import { KeyRound, RefreshCw, Search, Trash2 } from "@lucide/vue";
import { computed, onMounted, ref, watch } from "vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import TablePagination from "@/components/ui/TablePagination.vue";
import UiButton from "@/components/ui/UiButton.vue";
import {
  fetchAdminConsents,
  revokeUserApp,
  type AdminConsent,
} from "@/lib/api";
import { confirm } from "@/lib/confirm";

/**
 * Cross-user access review: every account→application grant in the tenant.
 * The per-user surface lives on the Directory row; this answers "who has
 * authorized this app" — what a client incident needs. Revoking here is the
 * same withdraw an administrator performs from the user's detail.
 */

const loading = ref(true);
const error = ref("");

const items = ref<AdminConsent[]>([]);
const total = ref(0);
const page = ref(1);
const pageSize = ref(50);
const searchQuery = ref("");
const busyKey = ref<string | null>(null);
let searchTimer: ReturnType<typeof setTimeout> | null = null;

const pageCount = computed(() => Math.max(1, Math.ceil(total.value / pageSize.value)));
const rangeLabel = computed(() => {
  if (total.value === 0) return "0 grants";
  const start = (page.value - 1) * pageSize.value + 1;
  const end = Math.min(page.value * pageSize.value, total.value);
  return `${start}–${end} of ${total.value}`;
});

async function reload() {
  error.value = "";
  try {
    const res = await fetchAdminConsents({
      page: page.value,
      page_size: pageSize.value,
      q: searchQuery.value.trim() || undefined,
    });
    items.value = res.items;
    total.value = res.total;
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Failed to load consents";
  } finally {
    loading.value = false;
  }
}

function onSearchInput() {
  if (searchTimer) clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    page.value = 1;
    void reload();
  }, 250);
}

watch([page, pageSize], () => {
  void reload();
});
onMounted(reload);

async function onRevoke(c: AdminConsent) {
  if (
    !(await confirm({
      title: "Withdraw authorization?",
      message: `${c.user_email}'s grant to "${c.client_name}" is removed and its outstanding refresh tokens for them are revoked.`,
      confirmText: "Withdraw",
      danger: true,
    }))
  ) {
    return;
  }
  busyKey.value = `${c.user_id}:${c.client_id}`;
  error.value = "";
  try {
    await revokeUserApp(c.user_id, c.client_id);
    await reload();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Withdraw failed";
  } finally {
    busyKey.value = null;
  }
}

function formatDate(iso: string) {
  return new Date(iso).toLocaleString();
}
</script>

<template>
  <div class="space-y-6">
    <PageHeader
      title="Consents"
      description="Every account-to-application authorization across the tenant, with the scopes each app was granted. Admin only."
    />

    <p v-if="error" class="field-error">{{ error }}</p>

    <div
      class="surface-card overflow-hidden transition-opacity"
      :class="loading ? 'opacity-60' : ''"
    >
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-border/40 px-5 py-3">
        <label class="relative block w-full max-w-xs">
          <Search class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <input
            v-model="searchQuery"
            type="search"
            placeholder="Search user, application…"
            class="field-input h-8 w-full pl-9 text-xs"
            @input="onSearchInput"
          />
        </label>
        <UiButton variant="ghost" size="icon" class="h-8 w-8" title="Refresh" @click="reload">
          <RefreshCw class="h-3.5 w-3.5" />
        </UiButton>
      </div>

      <div
        v-if="total === 0"
        class="flex flex-col items-center justify-center py-16 text-muted-foreground"
      >
        <KeyRound class="mb-3 h-10 w-10 text-muted-foreground/20" />
        <p class="text-sm">No authorizations</p>
        <p class="type-meta mt-1 text-[11px]">
          Grants appear when users consent to an application's scopes.
        </p>
      </div>
      <template v-else>
        <div class="overflow-x-auto">
          <table class="w-full text-[13px]">
            <thead>
              <tr class="border-b border-border/40">
                <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  User
                </th>
                <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  Application
                </th>
                <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  Scopes
                </th>
                <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  Granted
                </th>
                <th class="px-5 py-2.5 text-right text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="c in items"
                :key="`${c.user_id}:${c.client_id}`"
                class="border-b border-border/40 last:border-0 hover:bg-muted/40"
              >
                <td class="px-5 py-3">
                  <div class="font-medium">{{ c.user_email }}</div>
                  <div class="cursor-pointer truncate font-mono text-[10px] text-muted-foreground/70" :title="c.user_id">
                    {{ c.user_id }}
                  </div>
                </td>
                <td class="px-5 py-3">
                  <div class="font-medium">{{ c.client_name }}</div>
                  <div class="truncate font-mono text-[10px] text-muted-foreground/70" :title="c.client_id">
                    {{ c.client_id }}
                  </div>
                </td>
                <td class="max-w-[18rem] px-5 py-3">
                  <div class="truncate font-mono text-[11px] text-muted-foreground" :title="c.scopes">
                    {{ c.scopes || "—" }}
                  </div>
                </td>
                <td class="whitespace-nowrap px-5 py-3 text-xs tabular-nums text-muted-foreground">
                  {{ formatDate(c.granted_at) }}
                </td>
                <td class="whitespace-nowrap px-5 py-3 text-right">
                  <UiButton
                    variant="ghost"
                    size="sm"
                    class="text-[13px] font-normal"
                    :disabled="busyKey === `${c.user_id}:${c.client_id}`"
                    @click="onRevoke(c)"
                  >
                    <Trash2 class="h-3.5 w-3.5 text-destructive" />
                    Withdraw
                  </UiButton>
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
  </div>
</template>
