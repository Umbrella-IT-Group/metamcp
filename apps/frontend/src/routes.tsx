/**
 * The pages of the static build. Which paths are pages, and which need a
 * session, comes from the list the server reads too (@repo/zod-types).
 */
import { classifyPage, LOCALE, type PageRoute } from "@repo/zod-types";
import {
  Component,
  type ComponentType,
  type ReactNode,
  useEffect,
} from "react";
import { Toaster } from "sonner";

import AccessPage from "@/app/[locale]/(sidebar)/access/page";
import AccessGroupsPage from "@/app/[locale]/(sidebar)/access-groups/page";
import ApiKeysPage from "@/app/[locale]/(sidebar)/api-keys/page";
import EndpointsPage from "@/app/[locale]/(sidebar)/endpoints/page";
import SidebarLayout from "@/app/[locale]/(sidebar)/layout";
import LiveLogsPage from "@/app/[locale]/(sidebar)/live-logs/page";
import McpServerDetailPage from "@/app/[locale]/(sidebar)/mcp-servers/[uuid]/page";
import McpServersPage from "@/app/[locale]/(sidebar)/mcp-servers/page";
import NamespaceDetailPage from "@/app/[locale]/(sidebar)/namespaces/[uuid]/page";
import NamespacesPage from "@/app/[locale]/(sidebar)/namespaces/page";
import OAuthClientsPage from "@/app/[locale]/(sidebar)/oauth-clients/page";
import RootPage from "@/app/[locale]/(sidebar)/page";
import SettingsPage from "@/app/[locale]/(sidebar)/settings/page";
import ConsentPage from "@/app/[locale]/consent/page";
import CorsErrorPage from "@/app/[locale]/cors-error/page";
import LoginPage from "@/app/[locale]/login/page";
import RegisterPage from "@/app/[locale]/register/page";
import OAuthCallbackPage from "@/app/fe-oauth/callback/page";
import { ThemeProvider } from "@/components/providers/theme-provider";
import { TRPCProvider } from "@/components/providers/trpc-provider";
import { authClient } from "@/lib/auth-client";
import {
  navigate,
  NotFoundError,
  ParamsContext,
  usePathname,
} from "@/lib/navigation.vite";

import { signedOutRedirect } from "./guard";

// Every route in the shared list has to be here, or this does not type-check.
const PAGES: Record<PageRoute, { Page: ComponentType; sidebar?: boolean }> = {
  "/": { Page: RootPage, sidebar: true },
  "/mcp-servers": { Page: McpServersPage, sidebar: true },
  "/mcp-servers/:uuid": { Page: McpServerDetailPage, sidebar: true },
  "/namespaces": { Page: NamespacesPage, sidebar: true },
  "/namespaces/:uuid": { Page: NamespaceDetailPage, sidebar: true },
  "/endpoints": { Page: EndpointsPage, sidebar: true },
  "/api-keys": { Page: ApiKeysPage, sidebar: true },
  "/oauth-clients": { Page: OAuthClientsPage, sidebar: true },
  "/settings": { Page: SettingsPage, sidebar: true },
  "/access": { Page: AccessPage, sidebar: true },
  "/access-groups": { Page: AccessGroupsPage, sidebar: true },
  "/live-logs": { Page: LiveLogsPage, sidebar: true },
  "/consent": { Page: ConsentPage },
  "/login": { Page: LoginPage },
  "/register": { Page: RegisterPage },
  "/cors-error": { Page: CorsErrorPage },
};

function NotFound() {
  return (
    <div className="flex min-h-screen items-center justify-center gap-4">
      <h1 className="text-2xl font-medium">404</h1>
      <p className="text-sm">This page could not be found.</p>
    </div>
  );
}

class PageBoundary extends Component<
  { children: ReactNode },
  { error: unknown }
> {
  state: { error: unknown } = { error: null };

  static getDerivedStateFromError(error: unknown) {
    return { error };
  }

  render() {
    if (this.state.error instanceof NotFoundError) return <NotFound />;
    if (this.state.error) {
      return (
        <p role="alert" className="p-4 text-sm">
          Something went wrong on this page. Reload to try again.
        </p>
      );
    }
    return this.props.children;
  }
}

function CurrentPage() {
  const pathname = usePathname();
  const page = classifyPage(pathname);

  useEffect(() => {
    // Read again here: the path alone decides what this does.
    const current = classifyPage(pathname);
    if (current?.kind === "add-locale") {
      navigate(current.to + window.location.search, { replace: true });
    }
    if (current?.kind !== "protected") return;

    let left = false;
    signedOutRedirect(
      () => authClient.getSession(),
      current.bare,
      window.location.search,
    )
      .then((to) => {
        if (to && !left) navigate(to, { replace: true });
      })
      .catch((error) => console.error("Session check failed:", error));
    return () => {
      left = true;
    };
  }, [pathname]);

  if (page?.kind === "callback") return <OAuthCallbackPage />;
  if (page?.kind === "add-locale") return null;
  if (!page || page.kind === "unknown") return <NotFound />;

  const { Page, sidebar } = PAGES[page.route];
  // Keyed by the path, so each address starts its page afresh. The sidebar
  // stays outside the key and keeps its state from page to page.
  const content = (
    <PageBoundary key={pathname}>
      <ParamsContext value={{ locale: LOCALE, ...page.params }}>
        <Page />
      </ParamsContext>
    </PageBoundary>
  );

  return (
    <div lang={LOCALE}>
      {sidebar ? <SidebarLayout>{content}</SidebarLayout> : content}
    </div>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <TRPCProvider>
        <CurrentPage />
        <Toaster richColors position="top-right" closeButton />
      </TRPCProvider>
    </ThemeProvider>
  );
}
