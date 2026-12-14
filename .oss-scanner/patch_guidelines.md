# How we would like patches made

## Size and scope of a fix

- As narrow as the fault allows: change the faulty function or check, with no refactoring and no renames. If the same defect clearly repeats in a sibling code path, fix those sites in the same patch and say so.
- Fail closed. When the safe choice is to refuse, refuse with the same generic response the neighbouring code uses, so the fix does not add an oracle or change the error shape for callers.
- Do not change public routes, response shapes, database migrations or environment variable names unless the fix cannot be made without it. If it can't, say so in the patch description.
- Do not edit `pnpm-lock.yaml`, the Dockerfiles or the workflow files, and do not bump dependency versions.

## Code style

- TypeScript, matching the file you are editing: the same import style, naming, error handling and logging calls (`logger` from `@/utils/logger`). ESM only.
- Comments only where the reason is not obvious from the code. When a check exists for a security reason, a one or two line comment giving the reason is welcome, because someone may later be tempted to remove it.
- Format with Prettier (`pnpm exec prettier --write <changed files>`) and keep imports sorted the way `eslint-plugin-simple-import-sort` expects. Do not reformat lines you did not change.
- Keep the type checker clean: `pnpm check-types` must pass.
- Use pnpm for every command. Do not add a dependency for a small fix.

## Tests

- Add a regression test next to the code under test, in the same directory, as `<name>.test.ts`, using Vitest (`describe`, `it`, `expect`) in the style of the neighbouring tests. The test should fail without the fix and pass with it.
- Unit tests must not need a network or a database. Tests that need PostgreSQL belong in the existing `*.integration.test.ts` files and are gated on `TEST_DATABASE_URL`.
- Mock a module with `vi.mock` over `importOriginal()` instead of replacing the whole module, so new exports stay available.
- Run the affected package before you finish: `pnpm -C apps/backend test` or `pnpm -C apps/frontend test`. The workspace packages must be built first (`pnpm --filter @repo/zod-types build && pnpm --filter @repo/trpc build`).

## Branch and commit message

- Against the `umbrella` branch.
- Conventional Commits, subject at most 72 characters, imperative mood, no trailing period, for example `fix(oauth): reject refresh tokens after revocation`.
- In the body, say what was wrong, why the fix is sufficient, and how it was tested. Do not include secrets or real hostnames.
