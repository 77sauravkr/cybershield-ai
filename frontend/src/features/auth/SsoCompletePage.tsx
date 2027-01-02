import { useEffect, useState } from "react";
import { Navigate } from "react-router";
import { SkeletonBlock } from "@/components/ui/status";
import { useSession } from "@/stores/session";
import { RETURN_TO } from "./StepUp";

/** Back to where a fresh sign-in was asked for. Only a path of this site. */
export function returnPath(): string {
  const path = sessionStorage.getItem(RETURN_TO) ?? "";
  return /^\/(?![/\\])/.test(path) ? path : "/dashboard";
}

/** The identity provider sends people here; the refresh cookie set on the way turns into a session. */
export default function SsoCompletePage() {
  const { status, boot } = useSession();
  const [next] = useState(returnPath);
  useEffect(() => { sessionStorage.removeItem(RETURN_TO); void boot(); }, [boot]);
  if (status === "ready") return <Navigate to={next} replace />;
  if (status === "anonymous") return <Navigate to="/login?sso_error=SSO_STATE_INVALID" replace />;
  return <SkeletonBlock className="mx-auto max-w-md pt-40" />;
}
