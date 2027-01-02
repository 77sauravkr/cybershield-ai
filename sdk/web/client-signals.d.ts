export interface AppSignals { remote_access_active?: boolean; screen_share_active?: boolean; accessibility_overlay?: boolean }
export interface ClientSignals extends Required<AppSignals> { typing_cadence_var: number | null; account_number_pasted: boolean; automation_detected: boolean }
export interface Options { root?: Document | HTMLElement; accountField?: string; now?: () => number }
export function watchClient(options?: Options): { read(app?: AppSignals): ClientSignals; stop(): void };
