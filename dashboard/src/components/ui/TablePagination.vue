<script setup lang="ts">
import { computed } from "vue";
import { PAGE_SIZE_OPTIONS } from "@/composables/useClientPagination";

const page = defineModel<number>("page", { required: true });
const pageSize = defineModel<number>("pageSize", { required: true });

const props = defineProps<{
  total: number;
  pageCount: number;
  rangeLabel: string;
}>();

/*
 * Numbered page buttons between Prev and Next: first page, a window around
 * the current one, last page, with `…` gaps — so a jump to page 10 of 20 is
 * one click instead of nine Nexts. Seven pages or fewer lay out flat with no
 * gaps; anything longer shows at most five numbers plus the two ends.
 */
const pages = computed<(number | "…")[]>(() => {
  const count = props.pageCount;
  const current = page.value;
  if (count <= 7) {
    return Array.from({ length: count }, (_, i) => i + 1);
  }
  const out: (number | "…")[] = [1];
  const lo = Math.max(2, current - 2);
  const hi = Math.min(count - 1, current + 2);
  if (lo > 2) out.push("…");
  for (let p = lo; p <= hi; p++) out.push(p);
  if (hi < count - 1) out.push("…");
  out.push(count);
  return out;
});
</script>

<template>
  <div
    v-if="total > 0"
    class="flex flex-col gap-2.5 border-t border-border/40 px-5 py-2.5 sm:flex-row sm:items-center sm:justify-between sm:gap-3"
  >
    <p class="shrink-0 text-[11px] text-muted-foreground">{{ rangeLabel }}</p>
    <div
      class="flex w-full min-w-0 flex-wrap items-center justify-between gap-2 sm:w-auto sm:flex-nowrap sm:justify-end sm:gap-3"
    >
      <label class="flex shrink-0 items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
        <span class="hidden sm:inline">Per page</span>
        <span class="sm:hidden">Rows</span>
        <select
          v-model.number="pageSize"
          class="field-input h-8 w-auto min-w-[3.75rem] py-1 pl-2 pr-8 text-xs"
        >
          <option v-for="n in PAGE_SIZE_OPTIONS" :key="n" :value="n">{{ n }}</option>
        </select>
      </label>
      <div class="flex shrink-0 flex-wrap items-center gap-0.5 sm:gap-1">
        <button
          class="inline-flex items-center justify-center rounded-xl px-2 py-1 text-[11px] font-medium transition-colors sm:px-2.5"
          :class="
            page <= 1
              ? 'cursor-default text-muted-foreground/40'
              : 'text-muted-foreground hover:bg-muted/40 hover:text-foreground'
          "
          :disabled="page <= 1"
          @click="page = page - 1"
        >
          Prev
        </button>
        <template v-for="(p, i) in pages" :key="`${p}-${i}`">
          <span
            v-if="p === '…'"
            class="min-w-7 px-1 text-center text-[11px] tabular-nums text-muted-foreground/70"
            aria-hidden="true"
          >
            …
          </span>
          <button
            v-else
            class="inline-flex min-w-7 items-center justify-center rounded-xl px-2 py-1 text-[11px] font-medium tabular-nums transition-colors"
            :class="
              p === page
                ? 'bg-muted text-foreground'
                : 'text-muted-foreground hover:bg-muted/40 hover:text-foreground'
            "
            :aria-current="p === page ? 'page' : undefined"
            :aria-label="`Page ${p}`"
            @click="page = p"
          >
            {{ p }}
          </button>
        </template>
        <button
          class="inline-flex items-center justify-center rounded-xl px-2 py-1 text-[11px] font-medium transition-colors sm:px-2.5"
          :class="
            page >= pageCount
              ? 'cursor-default text-muted-foreground/40'
              : 'text-muted-foreground hover:bg-muted/40 hover:text-foreground'
          "
          :disabled="page >= pageCount"
          @click="page = page + 1"
        >
          Next
        </button>
      </div>
    </div>
  </div>
</template>
