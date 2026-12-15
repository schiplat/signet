<script setup lang="ts">
import { MonitorSmartphone, RefreshCw, Search, Trash2 } from "@lucide/vue";
import { computed, onMounted, ref, watch } from "vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import HighlightText from "@/components/ui/HighlightText.vue";
import TablePagination from "@/components/ui/TablePagination.vue";
import UiButton from "@/components/ui/UiButton.vue";
import {
  fetchAdminDevices,
  revokeAdminDevice,
  type AdminDeviceGrant,
} from "@/lib/api";
import { confirm } from "@/lib/confirm";
import { useQuerySeed } from "@/composables/useQuerySeed";

/**
 * Device authorizations across the tenant: the device-flow ceremonies people
 * approved (or are still deciding on). Pending rows are the user's own
 * decision — the admin value here is visibility plus a revoke for incident
 * response; revoking an approved grant also kills the refresh tokens minted
 * through it.
 */

const loading = ref(true);
const error = ref("");

const items = ref<AdminDeviceGrant[]>([]);
const total = ref(0);
const page = ref(1);
const pageSize = ref(50);
const statusFilter = ref("");
const searchQuery = ref("");
// Seeded from `?q=`; the server filters on the same three columns the global
// search matched, so the jump lands on the rows it promised.
useQuerySeed(searchQuery, () => {
  page.value = 1;
  void reload();
});
const busyId = ref<string | null>(null);
let searchTimer: ReturnType<typeof setTimeout> | null = null;

const pageCount = computed(() => Math.max(1, Math.ceil(total.value / pageSize.value)));
const rangeLabel = computed(() => {
  if (total.value === 0) return "0 devices";
  const start = (page.value - 1) * pageSize.value + 1;
  const end = Math.min(page.value * pageSize.value, total.value);
  return `${start}–${end} of ${total.value}`;
});

async function reload() {
  error.value = "";
  try {
    const res = await fetchAdminDevices({
      page: page.value,
      page_size: pageSize.value,
      status: statusFilter.value || undefined,
      q: searchQuery.value.trim() || undefined,
    });
    items.value = res.items;
    total.value = res.total;
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Failed to load devices";
  } finally {
    loading.value = false;
  }
}

watch([page, pageSize, statusFilter], () => {
  void reload();
});
onMounted(reload);

function onStatusChange() {
  page.value = 1;
}

function onSearchInput() {
  if (searchTimer) clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    page.value = 1;
    void reload();
  }, 250);
}

async function onRevoke(d: AdminDeviceGrant) {
  const who = d.user_email ? ` for ${d.user_email}` : "";
  if (
    !(await confirm({
      title: "Revoke device grant?",
      message: `"${d.client_name}"${who} loses access granted through this device sign-in. Its refresh tokens are revoked too.`,
      confirmText: "Revoke",
      danger: true,
    }))
  ) {
    return;
  }
  busyId.value = d.id;
  error.value = "";
  try {
    await revokeAdminDevice(d.id);
    await reload();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "Revoke failed";
  } finally {
    busyId.value = null;
  }
}

function statusChipClass(status: AdminDeviceGrant["status"]) {
  return status === "approved"
    ? "chip chip-success"
    : status === "pending"
      ? "chip chip-warning"
      : "chip bg-muted/40 text-muted-foreground";
}

function formatDate(iso: string) {
  return new Date(iso).toLocaleString();
}
</script>

<template>
  <div class="space-y-6">
    <PageHeader
      description="Sign-in grants across the tenant: CLI tools, TVs and other hardware people approved through the device flow. Admin only."
    />

    <p v-if="error" class="field-error">{{ error }}</p>

    <div
      class="surface-card overflow-hidden transition-opacity"
      :class="loading ? 'opacity-60' : ''"
    >
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-border/40 px-5 py-3">
        <div class="flex min-w-0 flex-wrap items-center gap-2">
          <label class="relative block w-full max-w-xs">
            <Search class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <input
              v-model="searchQuery"
              type="search"
              placeholder="Search app, user…"
              class="field-input h-8 w-full pl-9 text-xs"
              @input="onSearchInput"
            />
          </label>
          <label class="flex items-center gap-2 text-xs text-muted-foreground">
            Status
            <select v-model="statusFilter" class="field-input h-8 w-auto py-1 pl-2 pr-8 text-xs" @change="onStatusChange">
              <option value="">All</option>
              <option value="pending">Pending</option>
              <option value="approved">Approved</option>
              <option value="denied">Denied</option>
            </select>
          </label>
        </div>
        <UiButton variant="ghost" size="icon" class="h-8 w-8" title="Refresh" @click="reload">
          <RefreshCw class="h-3.5 w-3.5" />
        </UiButton>
      </div>

      <div
        v-if="total === 0"
        class="flex flex-col items-center justify-center py-16 text-muted-foreground"
      >
        <MonitorSmartphone class="mb-3 h-10 w-10 text-muted-foreground/20" />
        <p v-if="searchQuery.trim()" class="text-sm">
          No device sign-ins match “{{ searchQuery.trim() }}”
        </p>
        <template v-else>
          <p class="text-sm">No device sign-ins</p>
          <p class="type-meta mt-1 text-[11px]">
            Devices appear here when someone approves a device-flow sign-in at /device.
          </p>
        </template>
      </div>
      <template v-else>
        <div class="overflow-x-auto">
          <table class="data-table">
            <thead>
              <tr>
                <th>
                  Application
                </th>
                <th>
                  Approved by
                </th>
                <th>
                  Status
                </th>
                <th>
                  Scopes
                </th>
                <th>
                  Requested
                </th>
                <th>
                  Expires
                </th>
                <th class="text-right">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="d in items"
                :key="d.id"
                class="hover:bg-muted/40"
              >
                <td>
                  <div class="font-medium"><HighlightText :text="d.client_name" :query="searchQuery" /></div>
                  <div class="truncate font-mono text-[11px] text-muted-foreground/70" :title="d.client_id">
                    <HighlightText :text="d.client_id" :query="searchQuery" />
                  </div>
                </td>
                <td class="text-xs">
                  <span v-if="d.user_email"><HighlightText :text="d.user_email" :query="searchQuery" /></span>
                  <span v-else class="text-muted-foreground">— awaiting decision</span>
                </td>
                <td>
                  <span :class="statusChipClass(d.status)">{{ d.status }}</span>
                </td>
                <td class="max-w-[16rem]">
                  <div class="truncate font-mono text-[11px] text-muted-foreground" :title="d.scope">
                    {{ d.scope || "—" }}
                  </div>
                </td>
                <td class="whitespace-nowrap text-xs tabular-nums text-muted-foreground">
                  {{ formatDate(d.created_at) }}
                </td>
                <td class="whitespace-nowrap text-xs tabular-nums text-muted-foreground">
                  {{ formatDate(d.expires_at) }}
                </td>
                <td class="whitespace-nowrap text-right">
                  <UiButton
                    v-if="d.status !== 'denied'"
                    variant="ghost"
                    size="sm"
                    class="text-sm font-normal"
                    :disabled="busyId === d.id"
                    @click="onRevoke(d)"
                  >
                    <Trash2 class="h-3.5 w-3.5 text-destructive" />
                    Revoke
                  </UiButton>
                  <span v-else class="text-xs text-muted-foreground">—</span>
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
