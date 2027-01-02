import { useAct } from "@/hooks/useApi";
import { patch } from "@/services/api";
import { useSession } from "@/stores/session";
import type { Organisation } from "@/types";

export function useSave(o: Organisation) {
  const reload = useSession((s) => s.reload);
  return useAct((body: object) => patch(`/organizations/${o.id}`, body), { quiet: true, refresh: [`/organizations/${o.id}`], done: "Settings saved.", onSuccess: () => void reload().catch(() => undefined) });
}
