import type { ReactNode } from "react";
import { Link } from "react-router";
import { Logo } from "@/components/layout/AppShell";
import type { ApiError } from "@/services/api";

export function AuthCard({ title, children, footer }: { title: string; children: ReactNode; footer?: ReactNode }) {
  return (
    <div className="flex min-h-dvh flex-col items-center justify-center bg-canvas px-4 py-10">
      <Link to="/" className="mb-6"><Logo /></Link>
      <main className="w-full max-w-md rounded-card border border-line bg-surface p-6 sm:p-7"><h1 className="mb-5">{title}</h1>{children}</main>
      {footer && <p className="mt-5 text-sm text-muted">{footer}</p>}
    </div>
  );
}
export function FormError({ error }: { error: ApiError | null | undefined }) {
  if (!error) return null;
  return <div role="alert" className="rounded-control border border-critical/50 bg-critical/14 px-3 py-2 text-sm">{error.message}{error.retryAfter ? ` Try again in ${error.retryAfter > 90 ? `${Math.ceil(error.retryAfter / 60)} minutes` : `${error.retryAfter} seconds`}.` : ""}</div>;
}
export const LINK = "text-accent underline-offset-4 hover:underline";
