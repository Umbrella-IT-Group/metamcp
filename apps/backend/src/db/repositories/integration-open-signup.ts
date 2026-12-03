/**
 * Open self-service signup in the shared test database, for the integration
 * suites that create their fixture accounts through the real better-auth
 * sign-up route.
 *
 * WHY THE SUITES NEED IT. A missing `DISABLE_SIGNUP` / `DISABLE_SSO_SIGNUP` row
 * reads as CLOSED, and a freshly migrated database has neither row, so a
 * sign-up fixture is refused unless the suite says otherwise. Writing the
 * explicit `false` is the same decision an install makes to keep signup open
 * (see UPGRADING.md), made once per suite in `beforeAll`. The rows are left in
 * place: every suite that needs them writes them again, and a suite that
 * asserts the closed gate sets its own state first.
 *
 * Never imported by `src/index.ts`, so tsup never bundles it.
 */
import { sql } from "drizzle-orm";

type Db = (typeof import("../index"))["db"];

export async function openSignupForFixtures(db: Db): Promise<void> {
  for (const key of ["DISABLE_SIGNUP", "DISABLE_SSO_SIGNUP"]) {
    await db.execute(
      sql`insert into config (id, value, description)
          values (${key}, 'false', 'integration fixture: signup open')
          on conflict (id) do update set value = 'false'`,
    );
  }
}
