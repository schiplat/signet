<script setup lang="ts">
import { ChevronRight } from "@lucide/vue";
import { computed } from "vue";
import { useRoute } from "vue-router";
import { sidebarSectionFor } from "@/components/layout/navEntries";

/*
 * The page header names the location: the trail is always the first row
 * (`section › page`), both segments resolved from the same nav source the
 * rail renders. The top bar carries no page name — this is its only home.
 * `title` overrides the closing segment for future detail pages, and `#meta`
 * holds status chips that sit tight against the name instead of a new row.
 */
const props = defineProps<{
  /** Overrides the closing trail segment (e.g. "Job #42" over the page name). */
  title?: string;
  description?: string;
}>();

const route = useRoute();

const section = computed(() => sidebarSectionFor(route.name));
const pageName = computed(() => {
  const matched = route.matched[route.matched.length - 1];
  return (matched?.meta?.title as string) || "";
});
const closing = computed(() => props.title || pageName.value);
</script>

<template>
  <div class="flex flex-wrap items-end justify-between gap-4">
    <div class="min-w-0 space-y-1">
      <nav aria-label="Breadcrumb">
        <p class="flex items-center gap-1.5 truncate text-sm font-medium tracking-tight">
          <span v-if="section" class="type-meta flex-none">{{ section }}</span>
          <ChevronRight
            v-if="section"
            class="h-3 w-3 flex-none text-muted-foreground/60"
            aria-hidden="true"
          />
          <span class="truncate text-foreground">{{ closing }}</span>
          <slot name="meta" />
        </p>
      </nav>
      <p v-if="description" class="type-meta truncate">{{ description }}</p>
    </div>
    <div v-if="$slots.actions" class="flex shrink-0 items-center gap-2">
      <slot name="actions" />
    </div>
  </div>
</template>
