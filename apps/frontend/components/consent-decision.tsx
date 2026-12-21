import { Button } from "@/components/ui/button";

/** The fields the backend's /oauth/consent/info returns for the screen. */
export interface ConsentInfo {
  client_id: string;
  client_name: string;
  redirect_uri: string;
  scope: string;
  /**
   * Only for a client identified by a published metadata document: the host
   * that document was fetched from. Absent for every other client.
   */
  client_id_host?: string;
  /**
   * Only for a self-registered client: the age of its registration, the address
   * it registered from, and who approved it. Absent for every other client.
   */
  registered_seconds_ago?: number;
  registered_from_ip?: string | null;
  approval?: "administrator" | "automatic" | null;
}

/** "3 minutes ago": whole units, rounded down. */
function timeAgo(seconds: number): string {
  const [unit, size] =
    seconds >= 86400
      ? (["day", 86400] as const)
      : seconds >= 3600
        ? (["hour", 3600] as const)
        : seconds >= 60
          ? (["minute", 60] as const)
          : (["second", 1] as const);
  return new Intl.RelativeTimeFormat("en").format(
    -Math.floor(seconds / size),
    unit,
  );
}

/** The hosts the backend's isLoopbackRedirectUri treats as this machine. */
function isLoopbackCallback(uri: string): boolean {
  try {
    return ["localhost", "127.0.0.1", "[::1]"].includes(new URL(uri).hostname);
  } catch {
    return false;
  }
}

/** The registration sentence for each way a client was approved. */
const REGISTERED_KEYS = {
  administrator: "auth:consentRegisteredByAdministrator",
  automatic: "auth:consentRegisteredAutomatically",
  unknown: "auth:consentRegistered",
} as const;

export interface ConsentDecisionProps {
  info: ConsentInfo;
  /** The signed authorization request the decision posts back. */
  areq: string;
  /** The deployment's organization name (lib/branding), for the warning. */
  orgName: string;
  t: (key: string, params?: Record<string, string | number>) => string;
}

/**
 * The consent screen's request details, warning and Approve/Deny form.
 *
 * Kept free of hooks so it renders on its own in a test. The warning sits
 * directly above the Approve button on purpose: it is the last thing read
 * before approving. It says who supplied the application name and callback
 * (whoever started the request, unverified), what approving grants (that
 * application acts as you), and that nobody from the organization asks anyone
 * to approve or to hand over a code, which is how a consent phish is phrased.
 * Every value from the request is rendered as React text, never as HTML.
 *
 * The form is a plain HTML POST, not a fetch: the backend answers with a 302
 * to the client's redirect_uri (or the loopback code page), and only a real
 * top-level form submission lets the browser follow it. It also carries the
 * double-submit cookie on a same-site POST, which SameSite=Lax permits and a
 * cross-site page cannot reproduce.
 */
export function ConsentDecision({
  info,
  areq,
  orgName,
  t,
}: ConsentDecisionProps) {
  const age = info.registered_seconds_ago;
  // A registration this new, or one no administrator looked at, is what a
  // sign-in somebody else started tends to look like.
  const standsOut =
    (age !== undefined && age < 3600) || info.approval === "automatic";

  return (
    <>
      <div className="space-y-3 rounded-md border p-4 text-sm">
        <div className="space-y-1">
          <p className="text-base font-medium break-words">
            {info.client_name}
          </p>
          <p className="text-xs text-muted-foreground">
            {t("auth:consentClientNameNote")}
          </p>
          {/*
            A client identified by a published metadata document also says
            where that document came from. That is all it adds: it states a
            fact about the address and does not vouch for the client, so the
            unverified-name note above and the whole warning below stay as
            they are. Never worded as "verified".
          */}
          {info.client_id_host ? (
            <p className="text-xs text-muted-foreground break-all">
              {t("auth:consentClientDetailsPublishedBy", {
                host: info.client_id_host,
              })}
            </p>
          ) : null}
          {age !== undefined ? (
            <p
              id="consent-registration"
              className={
                standsOut
                  ? "rounded-md border border-destructive/40 bg-destructive/10 p-2 font-medium break-words"
                  : "text-xs text-muted-foreground break-words"
              }
            >
              {t(REGISTERED_KEYS[info.approval ?? "unknown"], {
                age: timeAgo(age),
                address:
                  info.registered_from_ip || t("auth:consentUnknownAddress"),
              })}
            </p>
          ) : null}
        </div>
        <div className="space-y-1">
          <span className="text-muted-foreground">
            {t("auth:consentRedirectLabel")}
          </span>
          <p className="font-mono text-xs break-all">{info.redirect_uri}</p>
        </div>
        <div className="flex justify-between gap-4">
          <span className="text-muted-foreground">
            {t("auth:consentScopeLabel")}
          </span>
          <span className="font-mono">{info.scope}</span>
        </div>
      </div>

      <div
        id="consent-warning"
        role="note"
        className="space-y-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm"
      >
        <p className="font-medium">{t("auth:consentWarning")}</p>
        <p>{t("auth:consentSuppliedBy")}</p>
        <p>{t("auth:consentActsAsYou")}</p>
        <p className="font-medium">{t("auth:consentNoSharing", { orgName })}</p>
        {isLoopbackCallback(info.redirect_uri) ? (
          <p className="font-medium">{t("auth:consentErrorPageAddress")}</p>
        ) : null}
      </div>

      <form
        method="POST"
        action="/oauth/authorize/decision"
        className="space-y-3"
      >
        <input type="hidden" name="areq" value={areq} />
        <Button
          type="submit"
          name="decision"
          value="approve"
          className="w-full"
        >
          {t("auth:consentApprove")}
        </Button>
        <Button
          type="submit"
          name="decision"
          value="deny"
          variant="outline"
          className="w-full"
        >
          {t("auth:consentDeny")}
        </Button>
      </form>
    </>
  );
}
