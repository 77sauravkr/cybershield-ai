import { useState } from "react";
import { Input } from "@/components/ui/controls";

export function PasswordInput({ value, onChange, label = "Password", error, fresh }: { value: string; onChange: (v: string) => void; label?: string; error?: string; fresh?: boolean }) {
  const [shown, setShown] = useState(false);
  return (
    <div className="relative">
      <Input label={label} type={shown ? "text" : "password"} value={value} onChange={(e) => onChange(e.target.value)} required minLength={fresh ? 12 : undefined} autoComplete={fresh ? "new-password" : "current-password"} error={error} hint={fresh ? "At least 12 characters. A few unrelated words work well." : undefined} />
      <button type="button" aria-pressed={shown} onClick={() => setShown(!shown)} className="absolute top-0 right-0 text-xs text-accent">{shown ? "Hide" : "Show"} password</button>
    </div>
  );
}
