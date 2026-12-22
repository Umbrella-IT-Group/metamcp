// Pages, components and hooks take routing from here, not from the framework.
// Import it as `@/lib/navigation`: a build swaps it by that exact specifier.
// No "use client": the locale layout calls notFound() on the server.
export { default as Link } from "next/link";
export {
  notFound,
  useParams,
  usePathname,
  useRouter,
  useSearchParams,
} from "next/navigation";
