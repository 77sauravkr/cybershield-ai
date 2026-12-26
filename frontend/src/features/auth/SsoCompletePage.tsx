import { useEffect } from "react";
import { Navigate } from "react-router";
import { SkeletonBlock } from "@/components/ui/status";
import { useSession } from "@/stores/session";

/** The identity provider sends people here; the refresh cookie set on the way turns into a session. */
export default function SsoCompletePage() {
  const { status, boot } = useSession();
  useEffect(() => { void boot(); }, [boot]);
  if (status === "ready") return <Navigate to="/dashboard" replace />;
  if (status === "anonymous") return <Navigate to="/login?sso_error=SSO_STATE_INVALID" replace />;
  return <SkeletonBlock className="mx-auto max-w-md pt-40" />;
}
