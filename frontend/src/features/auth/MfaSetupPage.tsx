import { useNavigate } from "react-router";
import { useSession } from "@/stores/session";
import { AuthCard, LINK } from "./AuthCard";
import { MfaSetup } from "./MfaSetup";

export default function MfaSetupPage() {
  const navigate = useNavigate();
  const signOut = useSession((s) => s.signOut);
  return (
    <AuthCard title="Set up two-step verification" footer={<button type="button" className={LINK} onClick={() => void signOut().finally(() => navigate("/login"))}>Sign out</button>}>
      <p className="mb-4 text-sm">Your role can change security settings, so a second step is required.</p>
      <MfaSetup onDone={() => navigate("/dashboard", { replace: true })} />
    </AuthCard>
  );
}
