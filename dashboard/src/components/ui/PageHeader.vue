<script setup lang="ts">
// The top bar already carries the page name (the breadcrumb line), so this
// component describes instead of naming: one type-meta line plus the page's
// actions, on one row. Titles never repeat the top bar's words.
defineProps<{
  description?: string;
}>();
</script>

<template>
  <div
    v-if="description || $slots.actions"
    class="flex flex-wrap items-center justify-between gap-4"
  >
    <p v-if="description" class="type-meta min-w-0 flex-1">{{ description }}</p>
    <div v-if="$slots.actions" class="flex shrink-0 items-center gap-2">
      <slot name="actions" />
    </div>
  </div>
</template>
