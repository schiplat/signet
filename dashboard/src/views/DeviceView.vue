<script setup lang="ts">
import { computed, ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import BrandLogo from "@/components/ui/BrandLogo.vue";
import { useBrandingStore } from "@/stores/branding";
import UiButton from "@/components/ui/UiButton.vue";
import {
  confirmDevice,
  fetchDevicePending,
  type DevicePending,
} from "@/lib/api";
import { useAuthStore } from "@/stores/auth";

/**
 * Device Authorization Grant (RFC 8628) verification page. The CLI/TV shows a
 * short code; the user types it here (or follows the QR-deep link) and makes
 * the call. Signed in is a precondition: a code is only ever bound to the
 * session that approved it.
 */

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const branding = useBrandingStore();

const codeInput = ref(
  typeof route.query.user_code === "string" ? route.query.user_code : "",
);
const pending = ref<DevicePending | null>(null);
const checking = ref(false);
const deciding = ref(false);
const outcome = ref<"approved" | "denied" | null>(null);
const error = ref("");

function codeFromInput(): string {
  return codeInput.value.trim();
}

async function lookup() {
  const code = codeFromInput();
  if (!code) return;
  checking.value = true;
  error.value = "";
  pending.value = null;
  outcome.value = null;
  try {
    pending.value = await fetchDevicePending(code);
  } catch (e) {
    error.value = e instanceof Error ? e.message : "This code could not be found.";
  } finally {
    checking.value = false;
  }
}

async function decide(allow: boolean) {
  const code = codeFromInput();
  if (!code) return;
  deciding.value = true;
  error.value = "";
  try {
    const res = await confirmDevice(code, allow);
    outcome.value = res.status === "approved" ? "approved" : "denied";
    pending.value = null;
  } catch (e) {
    error.value = e instanceof Error ? e.message : "The decision could not be saved.";
  } finally {
    deciding.value = false;
  }
}

const scopeList = computed(() =>
  (pending.value?.scope ?? "").split(" ").filter(Boolean),
);
const signedIn = computed(() => auth.isAuthenticated);
</script>

<template>
  <div class="flex min-h-screen items-center justify-center bg-background px-4">
    <div class="w-full max-w-sm space-y-6">
      <div class="space-y-1 text-center">
        <div class="mb-3 flex justify-center">
          <BrandLogo size-class="h-10 w-10" />
        </div>
        <h1 class="text-lg font-semibold tracking-tight">{{ branding.name }}</h1>
        <p class="type-meta">Device sign-in request</p>
      </div>

      <!-- Not signed in: sign in first, then return to verify the code. -->
      <div v-if="!signedIn" class="surface-card space-y-4 p-6 text-center">
        <p class="text-sm">
          Sign in first, then come back to this page to approve the device.
        </p>
        <UiButton
          class="w-full justify-center"
          @click="
            router.push({
              path: '/login',
              query: { return_to: route.fullPath },
            })
          "
        >
          Sign in
        </UiButton>
      </div>

      <template v-else>
        <!-- The user-entered code (when the URL carries no code). -->
        <div v-if="!outcome" class="surface-card space-y-4 p-6">
          <div class="space-y-1.5">
            <label class="type-label" for="device-code">Device code</label>
            <input
              id="device-code"
              v-model="codeInput"
              class="field-input font-mono tracking-[0.2em] uppercase"
              placeholder="XXXX-XXXX"
              autocomplete="off"
              @keydown.enter="lookup"
            />
            <p class="type-meta">
              Enter the code shown on the device asking for access.
            </p>
          </div>
          <UiButton
            class="w-full justify-center"
            :disabled="checking || !codeFromInput()"
            @click="lookup"
          >
            {{ checking ? "Checking…" : "Continue" }}
          </UiButton>
          <p v-if="error" class="field-error">{{ error }}</p>
        </div>

        <!-- Confirm: who wants access to what. -->
        <div v-else-if="pending" class="surface-card space-y-5 p-6">
          <div class="text-center">
            <p class="text-sm">
              <span class="font-semibold">{{ pending.client_name }}</span>
              is asking to access your account.
            </p>
          </div>
          <div class="surface-inset p-3">
            <p class="type-label text-[10px]">Requested scopes</p>
            <ul class="mt-1.5 space-y-1">
              <li v-for="s in scopeList" :key="s" class="font-mono text-xs">
                {{ s }}
              </li>
            </ul>
          </div>
          <p class="notice notice-warning text-xs">
            Approving lets this device obtain tokens as you. Only approve if the
            code came from a device you control.
          </p>
          <div class="flex gap-3">
            <UiButton class="flex-1 justify-center" variant="ghost" :disabled="deciding" @click="decide(false)">
              Deny
            </UiButton>
            <UiButton class="flex-1 justify-center" :disabled="deciding" @click="decide(true)">
              {{ deciding ? "Working…" : "Approve" }}
            </UiButton>
          </div>
          <p v-if="error" class="field-error">{{ error }}</p>
        </div>

        <!-- Result. -->
        <div v-else class="surface-card space-y-3 p-6 text-center">
          <p class="text-sm font-medium">
            {{
              outcome === "approved"
                ? "Approved. Return to your device - it will finish signing in."
                : "Denied. The device will be told the request was refused."
            }}
          </p>
          <p class="type-meta text-xs">You can close this page.</p>
        </div>
      </template>
    </div>
  </div>
</template>
