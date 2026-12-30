import { createRouter, createWebHistory } from "vue-router";
import AppShell from "@/layouts/AppShell.vue";
import { useAuthStore } from "@/stores/auth";
import { useBrandingStore } from "@/stores/branding";

// Views are lazy-loaded per route: the dashboard ships inside the IdP binary,
// and the first paint should not wait on the Settings page's 2,000 lines any
// more than on the directory sync page. AppShell stays eager — it is the
// chrome every signed-in page renders through, so deferring it would only add
// a second round trip before first paint.
const LoginView = () => import("@/views/LoginView.vue");
const SetupView = () => import("@/views/SetupView.vue");
const ResetPasswordView = () => import("@/views/ResetPasswordView.vue");
const SignupView = () => import("@/views/SignupView.vue");
const SignupConfirmView = () => import("@/views/SignupConfirmView.vue");
const ConsentView = () => import("@/views/ConsentView.vue");
const DeviceView = () => import("@/views/DeviceView.vue");
const ActivityView = () => import("@/views/ActivityView.vue");
const MyAppsView = () => import("@/views/MyAppsView.vue");
const OverviewView = () => import("@/views/OverviewView.vue");
const DirectoryView = () => import("@/views/DirectoryView.vue");
const ClientsView = () => import("@/views/ClientsView.vue");
const ProvidersView = () => import("@/views/ProvidersView.vue");
const DevicesView = () => import("@/views/DevicesView.vue");
const ConsentsView = () => import("@/views/ConsentsView.vue");
const AuditLogsView = () => import("@/views/AuditLogsView.vue");
const SettingsView = () => import("@/views/SettingsView.vue");
const WebhooksView = () => import("@/views/WebhooksView.vue");
const DirectorySyncView = () => import("@/views/DirectorySyncView.vue");

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: "/login",
      name: "login",
      component: LoginView,
      meta: { public: true },
    },
    {
      path: "/setup",
      name: "setup",
      component: SetupView,
      meta: { public: true, title: "Setup" },
    },
    {
      path: "/reset-password",
      name: "reset-password",
      component: ResetPasswordView,
      meta: { public: true },
    },
    {
      path: "/signup",
      name: "signup",
      component: SignupView,
      meta: { public: true, title: "Sign up" },
    },
    {
      path: "/signup/confirm",
      name: "signup-confirm",
      component: SignupConfirmView,
      meta: { public: true, title: "Confirm sign-up" },
    },
    {
      path: "/consent",
      name: "consent",
      component: ConsentView,
      meta: { public: true },
    },
    {
      // Device-flow verification. meta.public keeps the SPA guard from
      // bouncing to login: the page itself renders a sign-in prompt and the
      // user comes back with the code still in the URL.
      path: "/device",
      name: "device",
      component: DeviceView,
      meta: { public: true, title: "Device sign-in" },
    },
    {
      path: "/",
      component: AppShell,
      children: [
        {
          path: "",
          // Static redirect: staff land on the overview, non-staff are bounced
          // to /activity by the beforeEach guard (which runs after fetchMe
          // loads the authenticated user). A redirect function here would run
          // before auth is loaded and always see isStaff === false.
          redirect: "/overview",
        },
        {
          path: "activity",
          name: "activity",
          component: ActivityView,
          meta: { title: "My security" },
        },
        {
          // No staff meta: self-service application registration is available
          // to every signed-in user, like GitHub's developer settings.
          path: "my-apps",
          name: "my-apps",
          component: MyAppsView,
          meta: { title: "My apps" },
        },
        {
          path: "overview",
          name: "overview",
          component: OverviewView,
          meta: { title: "Overview", staff: true },
        },
        {
          path: "users",
          redirect: "/directory",
        },
        {
          path: "groups",
          redirect: "/directory",
        },
        {
          path: "directory",
          name: "directory",
          component: DirectoryView,
          meta: { title: "Directory", staff: true },
        },
        {
          path: "clients",
          name: "clients",
          component: ClientsView,
          meta: { title: "Applications", staff: true },
        },
        {
          path: "providers",
          name: "providers",
          component: ProvidersView,
          meta: { title: "Providers", admin: true },
        },
        {
          path: "devices",
          name: "devices",
          component: DevicesView,
          meta: { title: "Devices", staff: true },
        },
        {
          path: "consents",
          name: "consents",
          component: ConsentsView,
          meta: { title: "Consents", staff: true },
        },
        {
          path: "audit-logs",
          name: "audit-logs",
          component: AuditLogsView,
          meta: { title: "Audit logs", staff: true },
        },
        {
          path: "settings",
          name: "settings",
          component: SettingsView,
          meta: { title: "Settings", admin: true },
        },
        {
          // Webhooks are the outbound side of the audit trail, so they live
          // next to Audit logs. The old /integrations URL (webhooks + SCIM +
          // WebAuthn in one page) redirects: SCIM now sits with the other
          // provisioning path (Directory sync) and WebAuthn is deployment
          // identity in Settings.
          path: "integrations",
          redirect: "/webhooks",
        },
        {
          path: "webhooks",
          name: "webhooks",
          component: WebhooksView,
          meta: { title: "Webhooks", admin: true },
        },
        {
          path: "directory-sync",
          name: "directory-sync",
          component: DirectorySyncView,
          meta: { title: "Directory sync", admin: true },
        },
      ],
    },
  ],
});

router.beforeEach(async (to) => {
  const auth = useAuthStore();
  if (!auth.loaded) {
    await auth.fetchMe();
  }

  if (auth.isAuthenticated) {
    if (to.path === "/login" || to.path === "/setup") {
      return { path: auth.isStaff ? "/overview" : "/activity" };
    }
    if (to.meta.public) return true;
    if (to.meta.admin && !auth.isAdmin) {
      return { path: auth.isStaff ? "/overview" : "/activity" };
    }
    if (to.meta.staff && !auth.isStaff) {
      return { path: "/activity" };
    }
    return true;
  }

  // Not authenticated: first-run setup takes precedence over login.
  const needsSetup = await auth.loadSetupStatus();
  if (needsSetup) {
    return to.path === "/setup" ? true : { path: "/setup" };
  }

  if (to.meta.public) {
    return to.path === "/setup" ? { path: "/login" } : true;
  }

  return { path: "/login", query: { return_to: to.fullPath } };
});

router.afterEach((to) => {
  const branding = useBrandingStore();
  const pageTitle = typeof to.meta.title === "string" ? to.meta.title : "";
  document.title = pageTitle ? `${pageTitle} · ${branding.name}` : branding.name;
});
