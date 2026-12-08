<script setup lang="ts">
import { MonitorSmartphone, RefreshCw, Trash2 } from "@lucide/vue";
import { computed, onMounted, ref, watch } from "vue";
import PageHeader from "@/components/ui/PageHeader.vue";
import TablePagination from "@/components/ui/TablePagination.vue";
import UiButton from "@/components/ui/UiButton.vue";
import {
  fetchAdminDevices,
  revokeAdminDevice,
  type AdminDeviceGrant,
} from "@/lib/api";
import { confirm } from "@/lib/confirm";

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
const busyId = ref<string | null>(null);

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
      title="Devices"
      description="Device sign-in grants across the tenant: CLI tools, TVs and other devices people approved through the device flow. Admin only."
    />

    <p v-if="error" class="field-error">{{ error }}</p>

    <div
      class="surface-card overflow-hidden transition-opacity"
      :class="loading ? 'opacity-60' : ''"
    >
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-border/40 px-5 py-3">
        <label class="flex items-center gap-2 text-xs text-muted-foreground">
          Status
          <select v-model="statusFilter" class="field-input h-8 w-auto py-1 pl-2 pr-8 text-xs" @change="onStatusChange">
            <option value="">All</option>
            <option value="pending">Pending</option>
            <option value="approved">Approved</option>
            <option value="denied">Denied</option>
          </select>
        </label>
        <UiButton variant="ghost" size="icon" class="h-8 w-8" title="Refresh" @click="reload">
          <RefreshCw class="h-3.5 w-3.5" />
        </UiButton>
      </div>

      <div
        v-if="total === 0"
        class="flex flex-col items-center justify-center py-16 text-muted-foreground"
      >
        <MonitorSmartphone class="mb-3 h-10 w-10 text-muted-foreground/20" />
        <p class="text-sm">No device sign-ins</p>
        <p class="type-meta mt-1 text-[11px]">
          Devices appear here when someone approves a device-flow sign-in at /device.
        </p>
      </div>
      <template v-else>
        <div class="overflow-x-auto">
          <table class="w-full text-[13px]">
            <thead>
              <tr class="border-b border-border/40">
                <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  Application
                </th>
                <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  Approved by
                </th>
                <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  Status
                </th>
                <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  Scopes
                </th>
                <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  Requested
                </th>
                <th class="px-5 py-2.5 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  Expires
                </th>
                <th class="px-5 py-2.5 text-right text-[11px] font-medium uppercase tracking-[0.04em] text-muted-foreground/80">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="d in items"
                :key="d.id"
                class="border-b border-border/40 last:border-0 hover:bg-muted/40"
              >
                <td class="px-5 py-3">
                  <div class="font-medium">{{ d.client_name }}</div>
                  <div class="truncate font-mono text-[10px] text-muted-foreground/70" :title="d.client_id">
                    {{ d.client_id }}
                  </div>
                </td>
                <td class="px-5 py-3 text-xs">
                  <span v-if="d.user_email">{{ d.user_email }}</span>
                  <span v-else class="text-muted-foreground">— awaiting decision</span>
                </td>
                <td class="px-5 py-3">
                  <span :class="statusChipClass(d.status)">{{ d.status }}</span>
                </td>
                <td class="max-w-[16rem] px-5 py-3">
                  <div class="truncate font-mono text-[11px] text-muted-foreground" :title="d.scope">
                    {{ d.scope || "—" }}
                  </div>
                </td>
                <td class="whitespace-nowrap px-5 py-3 text-xs tabular-nums text-muted-foreground">
                  {{ formatDate(d.created_at) }}
                </td>
                <td class="whitespace-nowrap px-5 py-3 text-xs tabular-nums text-muted-foreground">
                  {{ formatDate(d.expires_at) }}
                </td>
                <td class="whitespace-nowrap px-5 py-3 text-right">
                  <UiButton
                    v-if="d.status !== 'denied'"
                    variant="ghost"
                    size="sm"
                    class="text-[13px] font-normal"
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
