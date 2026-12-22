/**
 * Whether a page request carries a session, asked of better-auth in this
 * process. It only decides between a page and the sign-in redirect; every data
 * call is checked again where it is served.
 */
import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

export function createSessionCheck(
  handler: (request: Request) => Promise<Response>,
  appUrl: string,
) {
  const url = new URL("/api/auth/get-session", appUrl);

  return async (cookie: string | undefined): Promise<boolean> => {
    try {
      const response = await handler(
        new Request(url, { headers: cookie ? { cookie } : {} }),
      );
      if (!response.ok) {
        logger.warn(`Page session check answered ${response.status}`);
        return false;
      }
      return (await response.json()) !== null;
    } catch (error) {
      // Signed out is the safe answer: the visitor is sent to sign in.
      logger.error("Page session check failed:", describeDbError(error));
      return false;
    }
  };
}
